from __future__ import annotations

import argparse
import json
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class BenchmarkRecord:
    name: str
    median: float
    mean: float
    rounds: int
    extra_info: dict[str, Any]


@dataclass(frozen=True)
class ComparisonRow:
    name: str
    workload: str
    target: str
    size: str
    files: str
    baseline_median: float
    current_median: float
    delta_ratio: float
    status: str


def _load_records(path: Path) -> dict[str, BenchmarkRecord]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    records: dict[str, BenchmarkRecord] = {}
    for benchmark in payload.get("benchmarks", []):
        stats = benchmark.get("stats", {})
        fullname = benchmark.get("fullname") or benchmark.get("name")
        if not isinstance(fullname, str):
            continue
        median = float(stats.get("median", 0.0))
        mean = float(stats.get("mean", 0.0))
        rounds = int(stats.get("rounds", 0))
        extra_info = benchmark.get("extra_info", {})
        records[fullname] = BenchmarkRecord(
            name=fullname,
            median=median,
            mean=mean,
            rounds=rounds,
            extra_info=extra_info if isinstance(extra_info, dict) else {},
        )
    return records


def _format_duration(seconds: float) -> str:
    if seconds >= 1.0:
        return f"{seconds:.3f}s"
    milliseconds = seconds * 1_000
    if milliseconds >= 1.0:
        return f"{milliseconds:.2f}ms"
    microseconds = seconds * 1_000_000
    return f"{microseconds:.1f}us"


def _coerce_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    return None


def _format_bytes(size_bytes: int | None) -> str:
    if size_bytes is None:
        return "-"
    if size_bytes < 1024:
        return f"{size_bytes} B"
    if size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.1f} KiB"
    if size_bytes < 1024 * 1024 * 1024:
        return f"{size_bytes / (1024 * 1024):.1f} MiB"
    return f"{size_bytes / (1024 * 1024 * 1024):.1f} GiB"


def _string_value(record: BenchmarkRecord, key: str) -> str:
    value = record.extra_info.get(key)
    return value if isinstance(value, str) and value else "-"


def _record_context(record: BenchmarkRecord) -> tuple[str, str, str, str]:
    workload = _string_value(record, "workload")
    target = _string_value(record, "path")
    size_bytes = _coerce_int(record.extra_info.get("bytes"))
    file_count = _coerce_int(record.extra_info.get("files"))
    file_count_label = str(file_count) if file_count is not None else "-"

    return workload, target, _format_bytes(size_bytes), file_count_label


def _delta_ratio(current: float, baseline: float) -> float:
    return 0.0 if baseline == 0 else (current - baseline) / baseline


def _build_summary(
    current: dict[str, BenchmarkRecord],
    baseline: dict[str, BenchmarkRecord] | None,
    *,
    threshold: float,
    fail_on_regression: bool = False,
    fail_on_missing: bool = False,
) -> tuple[str, bool]:
    lines = ["## Performance Benchmarks", ""]

    if baseline is None:
        sorted_current = sorted(current.values(), key=lambda item: item.median, reverse=True)
        workloads = {
            workload for record in sorted_current if isinstance(workload := record.extra_info.get("workload"), str)
        }
        lines.append(f"Captured `{len(current)}` benchmark results across `{len(workloads)}` workloads.")
        if sorted_current:
            total_median = sum(record.median for record in sorted_current)
            lines.append(f"Aggregate median across all benchmarks: {_format_duration(total_median)}.")
            lines.append("")
            lines.append("Slowest benchmarks:")
            for record in sorted_current[:3]:
                workload, target, size, files = _record_context(record)
                lines.append(
                    f"- `{record.name}` at {_format_duration(record.median)} "
                    f"({workload}, {target}, size={size}, files={files})"
                )
        lines.append("")
        lines.append("| Workload | Benchmark | Target | Size | Files | Median | Mean | Rounds |")
        lines.append("| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |")

        for record in sorted_current:
            workload, target, size, files = _record_context(record)
            lines.append(
                f"| `{workload}` | `{record.name}` | `{target}` | {size} | {files} | "
                f"{_format_duration(record.median)} | {_format_duration(record.mean)} | {record.rounds} |"
            )

        return "\n".join(lines), False

    missing_from_current = sorted(baseline.keys() - current.keys())
    new_in_current = sorted(current.keys() - baseline.keys())
    rows: list[ComparisonRow] = []
    for name in sorted(current.keys() & baseline.keys()):
        baseline_record = baseline[name]
        current_record = current[name]
        delta_ratio = _delta_ratio(current_record.median, baseline_record.median)
        if delta_ratio > threshold:
            status = "regression"
        elif delta_ratio < -threshold:
            status = "improved"
        else:
            status = "stable"

        workload, target, size, files = (
            value if value != "-" else fallback
            for value, fallback in zip(_record_context(current_record), _record_context(baseline_record), strict=True)
        )
        rows.append(
            ComparisonRow(
                name=name,
                workload=workload,
                target=target,
                size=size,
                files=files,
                baseline_median=baseline_record.median,
                current_median=current_record.median,
                delta_ratio=delta_ratio,
                status=status,
            )
        )

    counts = Counter(row.status for row in rows)
    rows.sort(key=lambda row: abs(row.delta_ratio), reverse=True)
    lines.append(f"Compared `{len(rows)}` shared benchmarks with a regression threshold of `{threshold:.0%}`.")
    lines.append(
        f"Status: `{counts['regression']}` regressions, `{counts['improved']}` improved, `{counts['stable']}` stable, "
        f"`{len(new_in_current)}` new, `{len(missing_from_current)}` missing."
    )
    if rows:
        baseline_total = sum(row.baseline_median for row in rows)
        current_total = sum(row.current_median for row in rows)
        total_delta_ratio = _delta_ratio(current_total, baseline_total)
        lines.append(
            f"Aggregate shared-benchmark median: {_format_duration(baseline_total)} "
            f"-> {_format_duration(current_total)} ({total_delta_ratio:+.1%})."
        )

    for status, heading in (("regression", "Top regressions:"), ("improved", "Top improvements:")):
        top_rows = [row for row in rows if row.status == status][:3]
        if not top_rows:
            continue
        lines.extend(("", heading))
        for row in top_rows:
            lines.append(
                f"- `{row.name}` {row.delta_ratio:+.1%} "
                f"({_format_duration(row.baseline_median)} -> {_format_duration(row.current_median)}, "
                f"{row.workload}, {row.target}, size={row.size}, files={row.files})"
            )
    lines.append("")

    lines.append("| Workload | Benchmark | Target | Size | Files | Baseline | Current | Change | Status |")
    lines.append("| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- |")

    for row in rows:
        lines.append(
            f"| `{row.workload}` | `{row.name}` | `{row.target}` | {row.size} | {row.files} | "
            f"{_format_duration(row.baseline_median)} | {_format_duration(row.current_median)} | "
            f"{row.delta_ratio:+.1%} | {row.status} |"
        )

    for names, heading in ((new_in_current, "New benchmarks:"), (missing_from_current, "Missing benchmarks:")):
        if names:
            lines.extend(("", heading))
            for name in names:
                lines.append(f"- `{name}`")

    should_fail = (fail_on_regression and "regression" in counts) or (fail_on_missing and bool(missing_from_current))
    return "\n".join(lines), should_fail


def _corpus_summary(directory: Path) -> tuple[str, bool]:
    paths = [directory / f"corpus-{ref}.json" for ref in ("base", "head")]
    if missing := [path.name for path in paths if not path.is_file()]:
        return "\nMissing scan results for " + ", ".join(missing), True
    base, head = (json.loads(path.read_text(encoding="utf-8")) for path in paths)
    before, after = base["evidence"], head["evidence"]
    changes = sorted(key for key in before.keys() | after.keys() if before.get(key) != after.get(key))
    status = "Changed " + ", ".join(changes) if changes else "Matching scan evidence"
    rows = [
        "",
        "### Uncached fixture scan",
        "",
        "| Revision | Files | Warning/critical issues | Failed security checks | Wall time | Peak RSS |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    failures = []
    for label, data in (("Base", base), ("Head", head)):
        evidence = data["evidence"]
        if evidence["operational_error"] or not evidence["files"]:
            failures.append(label)
        rows.append(
            f"| {label} | {evidence['files']} | {len(evidence['findings'])} | {len(evidence['failed_checks'])} | "
            f"{_format_duration(data['total_wall_seconds'])} | {_format_bytes(data['max_rss_bytes'] or None)} |"
        )
    rows.extend(("", f"{status}. See the corpus JSON artifacts for details."))
    for label in failures:
        rows.append(f"\n{label} scan failed or scanned no files. Timing comparisons are unreliable.")
    return "\n".join(rows), "Head" in failures


def _write_summary(summary: str, summary_file: Path | None) -> None:
    print(summary)
    if summary_file is not None:
        summary_file.parent.mkdir(parents=True, exist_ok=True)
        summary_file.write_text(summary + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Summarize or compare pytest-benchmark JSON results.")
    parser.add_argument("--current", required=True, type=Path, help="Path to the current benchmark JSON file.")
    parser.add_argument("--baseline", type=Path, help="Optional path to the baseline benchmark JSON file.")
    parser.add_argument(
        "--threshold",
        type=float,
        default=0.15,
        help="Mark regressions and improvements when a benchmark median changes by more than this ratio. Default: 0.15",
    )
    parser.add_argument(
        "--summary-file",
        type=Path,
        help="Optional path to write Markdown output, such as $GITHUB_STEP_SUMMARY.",
    )
    parser.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Exit non-zero when one or more benchmarks are classified as regressions.",
    )
    parser.add_argument(
        "--fail-on-missing",
        action="store_true",
        help="Fail when a baseline benchmark is missing from the current results.",
    )
    parser.add_argument("--corpus-dir", type=Path, help="Include paired corpus-base.json and corpus-head.json results.")
    args = parser.parse_args(argv)

    current = _load_records(args.current)
    if not current:
        parser.error(f"No benchmark records found in {args.current}")

    baseline = _load_records(args.baseline) if args.baseline is not None else None
    summary, should_fail = _build_summary(
        current,
        baseline,
        threshold=args.threshold,
        fail_on_regression=args.fail_on_regression,
        fail_on_missing=args.fail_on_missing,
    )
    if args.corpus_dir:
        corpus, head_failed = _corpus_summary(args.corpus_dir)
        summary += "\n" + corpus
        should_fail |= head_failed
    _write_summary(summary, args.summary_file)
    return int(should_fail)


if __name__ == "__main__":
    raise SystemExit(main())
