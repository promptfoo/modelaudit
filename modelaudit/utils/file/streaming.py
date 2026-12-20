"""Streaming analysis support for cloud-hosted model files."""

import inspect
import io
import operator
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote, urlparse

import click

if TYPE_CHECKING:
    from modelaudit.scanner_results import ScanResult
    from modelaudit.scanners.base import BaseScanner
from modelaudit.utils.helpers.evidence import format_terminal_text
from modelaudit.utils.sources.cloud_storage import (
    get_cloud_filesystem_config,
    get_fs_protocol,
)

from .detection import _has_zip_magic

_MAX_STREAM_SOURCE_PATH_DECODE_PASSES = 4
_PICKLE_SUFFIXES = frozenset({".pkl", ".pickle", ".joblib"})
_HEADER_PATTERNS = (
    b"os\nsystem",
    *b"subprocess eval exec __import__ compile globals locals builtins getattr setattr delattr".split(),
    *b"open file input raw_input execfile reload __builtin__ __builtins__".split(),
)
STREAMING_ANALYSIS_DEFAULT_MAX_BYTES = 512 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class StreamedSourceByteAccounting:
    """Internal byte accounting and source identity for trusted streamed scan items."""

    pretransferred_bytes: int = 0
    source_bytes_preaccounted: int = 0
    source_path: str | None = None
    huggingface_shard_source: str | None = None
    materialized_shard_details: dict[str, Any] | None = None

    def __post_init__(self) -> None:
        for name, value in (
            ("pretransferred_bytes", self.pretransferred_bytes),
            ("source_bytes_preaccounted", self.source_bytes_preaccounted),
        ):
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        if self.source_path is not None and (not isinstance(self.source_path, str) or not self.source_path):
            raise ValueError("source_path must be a non-empty string when provided")


def _byte_count(value: object) -> int | None:
    """Normalize sizes and caps before comparisons or EOF arithmetic can wrap."""
    if not isinstance(value, int) or isinstance(value, bool):
        return None
    size = operator.index(value)
    return size if size >= 0 else None


def resolve_streaming_max_bytes(max_bytes: object = None) -> int:
    """Return a bounded positive streaming-analysis read limit."""
    return _byte_count(max_bytes) or STREAMING_ANALYSIS_DEFAULT_MAX_BYTES


def _streaming_max_bytes_from_scanner_config(scanner: "BaseScanner", max_bytes: object = None) -> int:
    limit = _byte_count(max_bytes) or resolve_streaming_max_bytes(scanner.config.get("streaming_max_bytes"))
    for key in ("max_file_size", "max_file_read_size"):
        if cap := _byte_count(scanner.config.get(key)):
            limit = min(limit, cap)
    return limit


def _is_unproven_partial_scan_issue(issue: Any, *, known_file_size: int | None) -> bool:
    """Return whether an issue can be explained solely by a bounded prefix ending."""
    details = getattr(issue, "details", None)
    if not isinstance(details, dict):
        return False
    if details.get("tamper_type") == "oversized_frame":
        if details.get("overrun_boundary") in {"stop", "next_frame"}:
            return False
        position = details.get("position")
        frame_length = details.get("frame_length")
        if known_file_size is None:
            return True
        if (
            isinstance(position, bool)
            or not isinstance(position, int)
            or isinstance(frame_length, bool)
            or not isinstance(frame_length, int)
        ):
            return False
        frame_payload_offset = position + 9
        return frame_length <= max(known_file_size - frame_payload_offset, 0)
    if details.get("analysis_incomplete") is not True:
        return False
    return details.get("notice_code") == "parse_incomplete" or details.get("category") in {
        "parse_error",
        "short_read",
    }


def _get_streaming_filesystem_config(url: str) -> tuple[str, str, dict[str, Any]]:
    """Resolve provider URLs while retaining support for non-cloud test filesystems."""
    protocol = get_fs_protocol(url)
    if protocol not in {"s3", "gcs"}:
        return protocol, url, {}
    return get_cloud_filesystem_config(url)


def can_stream_analyze(url: str, scanner: "BaseScanner") -> bool:
    """Check if a file can be analyzed via streaming."""
    return Path(stream_source_path(url)).suffix.lower() in _PICKLE_SUFFIXES


def stream_source_path(url: str) -> str:
    """Return the decoded URL path used for scanner routing and file naming."""
    parsed = urlparse(url)
    if parsed.scheme.casefold() in {"s3", "gs", "gcs", "r2"}:
        parsed_path = parsed.path
        if parsed.query:
            parsed_path = f"{parsed_path}?{parsed.query}"
        if parsed.fragment:
            parsed_path = f"{parsed_path}#{parsed.fragment}"
        return parsed_path or url

    parsed_path = parsed.path
    for _ in range(_MAX_STREAM_SOURCE_PATH_DECODE_PASSES):
        decoded_path = unquote(parsed_path)
        if decoded_path == parsed_path:
            break
        parsed_path = decoded_path

    fallback_prefix: str | None = None
    for index, character in enumerate(parsed_path):
        if character not in "?#":
            continue
        prefix = parsed_path[:index]
        encoded_suffix = parsed_path[index + 1 :]
        if Path(prefix).suffix:
            return prefix or url
        if fallback_prefix is None and any(delimiter in encoded_suffix for delimiter in "=&;"):
            fallback_prefix = prefix
    if fallback_prefix is not None:
        return fallback_prefix or url
    return parsed_path or url


def _scan_stream_accepts_source_keyword(method: Any) -> bool:
    """Return True when a scan_stream-like method accepts `source=` explicitly or via `**kwargs`."""
    try:
        signature = inspect.signature(method)
    except (TypeError, ValueError):
        return False

    source_parameter = signature.parameters.get("source")
    if source_parameter is not None:
        return source_parameter.kind in {
            inspect.Parameter.KEYWORD_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
        }

    return any(parameter.kind == inspect.Parameter.VAR_KEYWORD for parameter in signature.parameters.values())


def _mark_streaming_analysis_incomplete(result: "ScanResult", *, header_only_fallback: bool = False) -> None:
    from modelaudit.scanner_results import INCONCLUSIVE_SCAN_OUTCOME

    result.metadata["analysis_incomplete"] = True
    result.metadata["scan_outcome"] = INCONCLUSIVE_SCAN_OUTCOME
    result.metadata.setdefault(
        "scan_outcome_message",
        "Streaming analysis incomplete; failed closed because full scanner coverage was not available.",
    )

    existing_reasons = result.metadata.get("scan_outcome_reasons")
    reasons = existing_reasons if isinstance(existing_reasons, list) else []
    if "streaming_analysis_incomplete" not in reasons:
        reasons.append("streaming_analysis_incomplete")
    if header_only_fallback and "streaming_header_only_fallback" not in reasons:
        reasons.append("streaming_header_only_fallback")
    result.metadata["scan_outcome_reasons"] = reasons


def stream_analyze_file(
    url: str,
    scanner: "BaseScanner",
    max_bytes: int | None = None,
) -> tuple["ScanResult | None", bool]:
    """Scan a bounded prefix, returning (None, False) for transport or setup failures only."""
    from modelaudit.scanner_results import Issue, IssueSeverity, ScanResult

    try:
        import fsspec
    except ImportError as e:
        raise ImportError(
            "fsspec package is required for streaming analysis. "
            "Try reinstalling modelaudit: 'pip install --force-reinstall modelaudit'"
        ) from e

    fs_protocol, fs_url, fs_args = _get_streaming_filesystem_config(url)
    fs = fsspec.filesystem(fs_protocol, **fs_args)

    try:
        reported_file_size = fs.info(fs_url).get("size")
        known_size = _byte_count(reported_file_size)
        size_disproven = False
        limit = _streaming_max_bytes_from_scanner_config(scanner, max_bytes)
        # Only a size strictly below the cap leaves room for an EOF probe.
        can_verify_eof = known_size is not None and known_size < limit
        read_size = min(limit, known_size + 1) if known_size is not None else limit
        with fs.open(fs_url, "rb") as stream:
            content = stream.read(read_size)
            if not isinstance(content, bytes):
                raise TypeError("cloud filesystem returned non-bytes content")
            if len(content) > limit:
                # A provider can ignore read(n). Keep only the admitted prefix and
                # leave coverage incomplete even if the advertised size matched.
                if known_size is not None and len(content) > known_size:
                    size_disproven = True
                    known_size = None
                content = content[:limit]
            bytes_read = len(content)
            bytes_complete = False
            if can_verify_eof and bytes_read == known_size:
                # Short reads can end exactly at a stale size. Confirm EOF.
                extra = stream.read(1)
                if not isinstance(extra, bytes):
                    raise TypeError("cloud filesystem returned non-bytes content")
                size_disproven = bool(extra)
                bytes_complete = not size_disproven
            elif known_size is not None:
                size_disproven = bytes_read > known_size
        if size_disproven:
            known_size = None

        # Create a temporary in-memory file for scanning
        temp_file = io.BytesIO(content)
        source_path = stream_source_path(url)
        temp_file.name = Path(source_path).name

        # Keep scanner calls in this frame. Nested pickle analysis can depend
        # on the caller's remaining interpreter recursion budget.
        try:
            scan_result: ScanResult | None = scanner.scan(temp_file)  # type: ignore[arg-type]
        except Exception:
            scan_result = None

        if scan_result is None:
            for method_name in ("scan_stream", "scan_bytes", "scan_fileobj"):
                if not hasattr(scanner, method_name):
                    continue
                # A lookup failure must not fall through to a less capable scanner.
                method = getattr(scanner, method_name)
                try:
                    # Both signature inspection and scanning need the original header.
                    temp_file.seek(0)
                    with_source = method_name == "scan_stream" and _scan_stream_accepts_source_keyword(method)
                    temp_file.seek(0)
                    if with_source:
                        scan_result = method(temp_file, bytes_read, source=url)
                    elif method_name == "scan_stream":
                        scan_result = method(temp_file, bytes_read)
                    else:
                        scan_result = method(temp_file)
                    break
                except Exception:
                    continue

        issues: list[Issue] = []
        metadata: dict[str, Any] = {}
        if scan_result is not None:
            issues = list(scan_result.issues)
            if not bytes_complete:
                issues = [
                    issue for issue in issues if not _is_unproven_partial_scan_issue(issue, known_file_size=known_size)
                ]
            metadata.update(scan_result.metadata)
            if not issues and metadata.get("pickle_verdict") == "suspicious":
                metadata["pickle_verdict"] = "unknown"

        elif Path(source_path).suffix.lower() in _PICKLE_SUFFIXES:
            # A header match is useful evidence, never proof of complete analysis.
            for pattern in _HEADER_PATTERNS:
                if pattern not in content:
                    continue
                name = pattern.decode("ascii")
                issues.append(
                    Issue(
                        message=f"Dangerous pattern '{name}' found in file header",
                        severity=IssueSeverity.CRITICAL,
                        location=url,
                        details={
                            "pattern": name,
                            "detection_method": "streaming_header_scan",
                            "bytes_analyzed": bytes_read,
                            "file_size": reported_file_size,
                            "analysis_complete": False,
                        },
                        type="streaming_security_check",
                        why=(
                            f"The file header contains the dangerous pattern '{name}' which "
                            "could indicate malicious code execution."
                        ),
                    )
                )

            if content.startswith(b"\x80"):  # Pickle protocol marker
                protocol_version = content[1] if len(content) > 1 else 0
                protocol_marker_only = bytes_complete and len(content) == 2 and protocol_version in {2, 3, 4, 5}
                if protocol_version >= 3 and not protocol_marker_only:
                    issues.append(
                        Issue(
                            message=f"Pickle protocol {protocol_version} detected",
                            severity=IssueSeverity.WARNING,
                            location=url,
                            details={
                                "protocol_version": protocol_version,
                                "detection_method": "streaming_protocol_check",
                            },
                            type="streaming_pickle_protocol_check",
                            why=(
                                f"This pickle file uses protocol {protocol_version} which "
                                "supports more complex operations that could be exploited."
                            ),
                        )
                    )

        # Create a result for any successful streamed read; reserve None for
        # transport/setup failures so callers can distinguish fallback from an
        # inconclusive partial analysis.
        scan_result_incomplete = bool(scan_result and scan_result.metadata.get("analysis_incomplete"))
        analysis_complete = bytes_complete and scan_result is not None and not scan_result_incomplete

        result = ScanResult(scanner_name="streaming")
        result.bytes_scanned = getattr(scan_result, "bytes_scanned", 0) or bytes_read
        result.issues = issues
        result.metadata = metadata
        result.metadata.update(
            {
                "streaming_analysis": True,
                "bytes_analyzed": bytes_read,
                "bytes_complete": bytes_complete,
                "analysis_complete": analysis_complete,
                "file_size": None if size_disproven else reported_file_size,
                "file_size_known": known_size is not None,
                "reported_file_size": reported_file_size,
                "max_bytes": limit,
            }
        )
        if not analysis_complete:
            _mark_streaming_analysis_incomplete(result, header_only_fallback=scan_result is None)
        scanner_success = bool(getattr(scan_result, "success", True))
        result.finish(success=analysis_complete and scanner_success)
        return result, analysis_complete

    except Exception as e:
        # If streaming fails, return None to fall back to regular download
        try:
            ctx = click.get_current_context(silent=True)
            if ctx and ctx.params.get("verbose"):
                click.echo(f"Streaming analysis failed: {format_terminal_text(str(e))}")
        except Exception:
            # Not in a Click context, just log silently
            pass
        return None, False


def get_streaming_preview(url: str, max_bytes: int = 1024) -> dict[str, Any] | None:
    """Get a preview of file contents for analysis."""
    try:
        import fsspec
    except ImportError:
        return None

    try:
        fs_protocol, fs_url, fs_args = _get_streaming_filesystem_config(url)
        fs = fsspec.filesystem(fs_protocol, **fs_args)

        # Read first few bytes
        with fs.open(fs_url, "rb") as f:
            header = f.read(max_bytes)

        # Analyze header
        preview = {
            "header_bytes": header[:64].hex(),
            "header_ascii": header[:64].decode("utf-8", errors="replace"),
            "detected_format": None,
        }

        # Detect file format from header
        if header.startswith(b"\x80"):
            preview["detected_format"] = "pickle"
            preview["pickle_protocol"] = header[1] if len(header) > 1 else "unknown"
        elif _has_zip_magic(header):
            preview["detected_format"] = "zip (possibly pytorch/tensorflow)"
        elif b"HDF" in header[:10]:
            preview["detected_format"] = "HDF5 (keras/tensorflow)"
        elif header.startswith(b"\x08\x01\x12\x00") or b"onnx" in header[:32].lower():
            preview["detected_format"] = "ONNX"

        return preview

    except Exception:
        return None
