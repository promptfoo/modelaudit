from __future__ import annotations

import argparse
import cProfile
import hashlib
import json
import os
import pstats
import re
import sys
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager, nullcontext
from dataclasses import asdict, dataclass
from itertools import chain
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from modelaudit.core import determine_exit_code, scan_model_directory_or_file
from modelaudit.core_results import (
    metadata_has_incomplete_coverage,
    record_details_have_incomplete_coverage,
    results_have_inconclusive_outcome,
    results_have_operational_error,
)
from modelaudit.models import FileMetadataModel, ModelAuditResultModel
from modelaudit.scanner_results import Check, CheckStatus, IssueSeverity
from modelaudit.utils.file import handlers


@dataclass(frozen=True)
class ScanProfileRecord:
    path: str
    repeat_index: int
    wall_seconds: float
    cpu_seconds: float
    bytes_scanned: int
    files_scanned: int
    checks: int
    issues: int
    success: bool


def _max_rss_bytes() -> int:
    try:
        import resource
    except ImportError:
        return 0

    max_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    if sys.platform == "darwin":
        return int(max_rss)
    return int(max_rss) * 1024


@contextmanager
def _extraction_root() -> Iterator[str]:
    # Preserve the normal prefix and filename budget for long archive entries.
    previous = tempfile.tempdir
    # CI uses this harness in the baseline checkout, which can predate the helper.
    directory = getattr(handlers, "private_scan_directory", tempfile.TemporaryDirectory)
    with directory(dir=os.path.realpath(tempfile.gettempdir())) as root:
        try:
            tempfile.tempdir = root
            yield tempfile.tempdir
        finally:
            tempfile.tempdir = previous


_TEMP_NAME = r"(?:tmp|cp_|modelaudit_(?:tar|7z)_|modelaudit-xgb-|llamafile-payload-)[a-z0-9_]{8}"


class _RecordNormalizer:
    def __init__(self, result: ModelAuditResultModel, root: str | None) -> None:
        self.root = root
        # Compressed payloads use a private cp_ directory, an optional companion
        # directory and a generated file. Archive extractors can retain real member names.
        sep = re.escape(os.sep)
        # The baseline wrote these files directly under the extraction root.
        payload = rf"{sep}cp_[a-z0-9_]{{8}}((?:{sep}tmp[a-z0-9_]{{8}}){{1,2}})"
        self.nested = re.compile(re.escape(root) + payload) if root else None
        self.generated: set[str] = set()
        if root:
            # Compressed wrappers may repeat an extraction basename without
            # the directory. Only mask names observed under this run's root.
            prefix = re.escape(json.dumps(root + os.sep)[1:-1])
            json_sep = re.escape(json.dumps(os.sep)[1:-1])
            nested = rf"cp_[a-z0-9_]{{8}}(?:{json_sep}tmp[a-z0-9_]{{8}}){{1,2}}"
            pattern = re.compile(prefix + f"({nested}|{_TEMP_NAME})")
            for record in chain(result.checks, result.issues, result.assets, result.file_metadata.values()):
                for path in pattern.findall(json.dumps(record.model_dump(), default=str)):
                    self.generated.update(re.findall(_TEMP_NAME, path))

        shards = {
            name
            for check in result.checks
            if check.name == "Sharded Model Detection" and isinstance(check.details.get("shards"), list)
            for path in check.details["shards"]
            if isinstance(path, str) and path
            # A Hugging Face snapshot pins the target blob of each symlink.
            for name in (Path(path).name, Path(os.path.realpath(path)).name)
            if name
        }
        self.pinned = None
        if shards:
            # Leave the basename and any member, offset or position intact.
            names = "|".join(map(re.escape, sorted(shards)))
            directory = r"(?:/proc/self/fd|/dev/fd)/\d+"
            if root:
                directory += "|" + re.escape(root) + r"/\.modelaudit_scan_[a-z0-9_]{8}"
            self.pinned = re.compile(rf"(?<![^\s'\"(])(?:{directory})(?=[/\\](?:{names})(?:$|[\s:#(\[/\\]))")

    def path(self, value: str) -> str:
        if self.pinned:
            value = self.pinned.sub("<pinned>", value)
        if not self.root:
            return value
        if self.nested:
            value = self.nested.sub(lambda m: "<extracted>" + re.sub(_TEMP_NAME, "<temp>", m[1]), value)
        if self.generated:
            # A real member can even have the same basename as its staging directory.
            value = re.sub(
                re.escape(self.root + os.sep) + _TEMP_NAME, lambda _: "<extracted>" + os.sep + "<temp>", value
            )
            value = re.sub(rf"(?<![/\\]){_TEMP_NAME}", lambda m: "<temp>" if m[0] in self.generated else m[0], value)
        return value.replace(self.root, "<extracted>")

    def _stable(self, value: Any, depth: int = 0) -> Any:
        # Deep manifest fields still participate in the hash without requiring
        # a recursive Python transformation of the entire document.
        if depth >= 32:
            return value
        if isinstance(value, dict):
            fields = {self.path(str(key)): self._stable(item, depth + 1) for key, item in value.items()}
            # Grouping may visit findings in a different order. Preserve duplicates.
            for key in ("findings", "scan_outcome_reasons", "nested_notices"):
                if isinstance(entries := fields.get(key), list):
                    entries.sort(key=lambda entry: json.dumps(entry, sort_keys=True, default=str))
            return fields
        if isinstance(value, (list, tuple)):
            return [self._stable(item, depth + 1) for item in value]
        if isinstance(value, (set, frozenset)):
            return sorted((self._stable(item, depth + 1) for item in value), key=str)
        return self.path(value) if isinstance(value, str) else value

    def fingerprint(self, record: BaseModel) -> str:
        # Python mode preserves deep manifest data past Pydantic's JSON depth limit.
        data = record.model_dump(exclude={"timestamp", "scan_timestamp"})
        if isinstance(record, FileMetadataModel):
            # Core appends id(path) to keep unhashable files distinct during one scan.
            digest = data.get("content_hash")
            if isinstance(digest, str) and digest.startswith("unhashable_"):
                data["content_hash"] = re.sub(r"_\d+$", "", digest)
        encoded = json.dumps(self._stable(data), sort_keys=True, default=str)
        return hashlib.sha256(encoded.encode()).hexdigest()


def _coverage_reasons(details: FileMetadataModel | dict[str, Any], depth: int = 0) -> Iterator[str]:
    if details.get("scanner_reported_failure"):
        yield "scanner_reported_failure"
    for key in ("operational_error_reason", "incomplete_reason", "coverage_gap"):
        if isinstance(reason := details.get(key), str) and reason:
            yield reason
    if metadata_has_incomplete_coverage(details):
        reasons = details.get("scan_outcome_reasons")
        entries = reasons if isinstance(reasons, (list, tuple, set, frozenset)) else (reasons,)
        codes = [details.get("scan_outcome_reason"), details.get("reason"), *entries]
        fallback = "analysis_incomplete" if details.get("analysis_incomplete") else "inconclusive"
        yield from [code for code in codes if isinstance(code, str) and code] or [fallback]
    if depth < 8:
        for key in ("findings", "details", "nested_details", "nested_notices"):
            children = details.get(key)
            if isinstance(children, dict):
                children = [children]
            if isinstance(children, (list, tuple)):
                for child in children:
                    if isinstance(child, dict):
                        if (
                            key == "nested_notices"
                            and isinstance(code := child.get("code"), str)
                            and metadata_has_incomplete_coverage(child.get("details"))
                        ):
                            yield code
                        yield from _coverage_reasons(child, depth + 1)


def _evidence(result: ModelAuditResultModel, root: str | None = None) -> dict[str, Any]:
    normalize = _RecordNormalizer(result, root)
    reasons = {
        (normalize.path(path), reason)
        for path, metadata in result.file_metadata.items()
        for reason in _coverage_reasons(metadata)
    }
    issues: list[tuple[str, ...]] = []
    failed_checks: list[tuple[str, ...]] = []
    other_records = []
    for records, target in ((result.issues, issues), (result.checks, failed_checks)):
        for record in records:
            location = normalize.path(record.location or "")
            status = record.status if isinstance(record, Check) else None
            if status != CheckStatus.SKIPPED or record_details_have_incomplete_coverage(
                record, allow_skipped_check_exemption=True
            ):
                reasons.update((location, reason) for reason in _coverage_reasons(record.details))
            fingerprint = normalize.fingerprint(record)
            if status not in (None, CheckStatus.FAILED) or record.severity not in (
                IssueSeverity.WARNING,
                IssueSeverity.CRITICAL,
            ):
                other_records.append((location, fingerprint))
                continue
            target.append(
                (
                    location,
                    record.rule_code or normalize.path(record.message),
                    record.severity.value,
                    str(record.details.get("associated_global") or ""),
                    str(record.details.get("cve_id") or ""),
                    fingerprint,
                )
            )

    return {
        "files": result.files_scanned,
        "bytes": result.bytes_scanned,
        "success": result.success,
        "exit_code": determine_exit_code(result),
        "inconclusive": results_have_inconclusive_outcome(result),
        "operational_error": results_have_operational_error(result),
        "assets": sorted(
            (normalize.path(asset.path), asset.type, normalize.fingerprint(asset)) for asset in result.assets
        ),
        "metadata": sorted(
            (normalize.path(path), normalize.fingerprint(meta)) for path, meta in result.file_metadata.items()
        ),
        "reasons": sorted(reasons),
        "findings": sorted(issues),
        "failed_checks": sorted(failed_checks),
        "other_records": sorted(other_records),
    }


def _scan_once(
    path: Path, *, repeat_index: int, cache_enabled: bool, corpus: dict[str, Any] | None = None
) -> ScanProfileRecord:
    with _extraction_root() if corpus is not None else nullcontext() as root:
        wall_start = time.perf_counter()
        cpu_start = time.process_time()
        result = scan_model_directory_or_file(str(path), cache_enabled=cache_enabled)
        wall_seconds = time.perf_counter() - wall_start
        cpu_seconds = time.process_time() - cpu_start
        if corpus is not None:
            corpus["max_rss_bytes"] = _max_rss_bytes()
            corpus["evidence"] = _evidence(result, root)
    return ScanProfileRecord(
        path=str(path),
        repeat_index=repeat_index,
        wall_seconds=wall_seconds,
        cpu_seconds=cpu_seconds,
        bytes_scanned=result.bytes_scanned,
        files_scanned=result.files_scanned,
        checks=len(result.checks),
        issues=len(result.issues),
        success=result.success,
    )


def _format_seconds(seconds: float) -> str:
    if seconds >= 1:
        return f"{seconds:.3f}s"
    return f"{seconds * 1000:.2f}ms"


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Profile ModelAudit scans with wall-clock, CPU, RSS, and cProfile.")
    parser.add_argument("paths", nargs="+", type=Path, help="Files or directories to scan.")
    parser.add_argument("--repeat", type=int, default=1, help="Number of scan repetitions per path.")
    parser.add_argument("--cache-enabled", action="store_true", help="Enable ModelAudit's scan cache during profiling.")
    parser.add_argument("--profile-out", type=Path, help="Write cProfile stats to this path.")
    parser.add_argument("--json-out", type=Path, help="Write machine-readable profile summary JSON to this path.")
    parser.add_argument("--sort", default="cumtime", help="pstats sort key for printed profile output.")
    parser.add_argument("--limit", type=int, default=25, help="Number of cProfile rows to print.")
    parser.add_argument("--no-profile-print", action="store_true", help="Suppress pstats output on stdout.")
    parser.add_argument(
        "--corpus",
        action="store_true",
        help="Measure one uncached scan without cProfile and record security evidence in JSON.",
    )
    args = parser.parse_args()
    if args.corpus and (
        len(args.paths) != 1 or args.repeat != 1 or args.cache_enabled or args.profile_out or not args.json_out
    ):
        parser.error("--corpus needs one path and --json-out, without --repeat, --cache-enabled or --profile-out")
    return args


def main() -> int:
    args = _parse_args()
    if args.repeat < 1:
        raise SystemExit("--repeat must be at least 1")

    missing_paths = [str(path) for path in args.paths if not path.exists()]
    if missing_paths:
        raise SystemExit(f"Path does not exist: {', '.join(missing_paths)}")

    corpus: dict[str, Any] | None = {} if args.corpus else None
    profiler = None if args.corpus else cProfile.Profile()
    with profiler or nullcontext():
        records = [
            _scan_once(path, repeat_index=i, cache_enabled=args.cache_enabled, corpus=corpus)
            for i in range(args.repeat)
            for path in args.paths
        ]

    if args.profile_out and profiler is not None:
        args.profile_out.parent.mkdir(parents=True, exist_ok=True)
        profiler.dump_stats(args.profile_out)

    total_wall = sum(record.wall_seconds for record in records)
    total_cpu = sum(record.cpu_seconds for record in records)
    payload = {
        "cache_enabled": args.cache_enabled,
        "repeat": args.repeat,
        **(corpus or {"max_rss_bytes": _max_rss_bytes()}),
        "total_wall_seconds": total_wall,
        "total_cpu_seconds": total_cpu,
        "records": [asdict(record) for record in records],
    }

    if args.json_out:
        _write_json(args.json_out, payload)

    print(
        f"Profiled {len(records)} scan(s): wall={_format_seconds(total_wall)}, "
        f"cpu={_format_seconds(total_cpu)}, max_rss={payload['max_rss_bytes']} bytes"
    )
    for record in records:
        print(
            f"- {record.path} repeat={record.repeat_index}: wall={_format_seconds(record.wall_seconds)}, "
            f"cpu={_format_seconds(record.cpu_seconds)}, files={record.files_scanned}, "
            f"bytes={record.bytes_scanned}, checks={record.checks}, issues={record.issues}, "
            f"success={record.success}"
        )

    if profiler is not None and not args.no_profile_print:
        pstats.Stats(profiler).sort_stats(args.sort).print_stats(args.limit)

    # The report checks scan health after both revisions have been measured.
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
