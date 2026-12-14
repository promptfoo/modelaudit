# Performance Audit

Status: active maintainer guide

This file is the operating guide for ModelAudit performance work. Keep it short,
current, and decision-oriented. Historical detail belongs in PRs, benchmark
artifacts, and profiler output rather than in a growing diary here.

## What We Optimize For

Benchmarks should map to common scan shapes and real waits, not just to
convenient helper functions.

## Benchmark Design Rules

- Prefer end-to-end scan workloads over helper microbenchmarks for top-line
  release claims.
- Keep benchmark corpora deterministic, generated under `tmp_path`, and small
  enough for CI while still resembling actual user inputs.
- Tag every benchmark with `workload`, `path`, `bytes`, and `files` so the
  report explains what changed, not just which test name moved.
- Keep cache-disabled workloads and warm-cache workloads separate. Do not mix
  first-run and repeat-run timings into one number.
- Preserve security meaning in the assertions. A benchmark for malicious input
  must still prove that the malicious path is detected.
- Use lower-level benchmarks only when they protect an important scanner surface
  that would be invisible in a top-level workload.

## Checked-In Benchmark Suite

The PR benchmark lane lives in:

- `tests/benchmarks/test_scan_benchmarks.py`
- `tests/benchmarks/test_picklescan_benchmarks.py`
- `tests/test_performance_benchmarks.py` (`test_memory_usage_stability` cache-disabled guard only)
- `.github/workflows/perf.yml`
- `scripts/benchmark_report.py`

### End-To-End Scanner Workloads

| Workload                      | Corpus shape                                                                      | Why it matters                   |
| ----------------------------- | --------------------------------------------------------------------------------- | -------------------------------- |
| `single-checkpoint-preflight` | one realistic pickle checkpoint                                                   | common local pre-load scan       |
| `mixed-model-repository`      | pickle, PyTorch ZIP, manifest, license, tokenizer, nested adapter, metadata files | repo-level release scan          |
| `duplicate-heavy-registry`    | repeated model versions plus manifests and docs                                   | duplicate-heavy stored artifacts |
| `suspicious-pickle-intake`    | known-good plus direct and encoded malicious pickles                              | suspicious-upload triage         |
| `warm-cache-rescan`           | warmed repeat scan of the mixed repo                                              | repeated CI / local verification |

### Pickle Engine Workloads

| Workload                     | Why it stays                                       |
| ---------------------------- | -------------------------------------------------- |
| `clean-training-checkpoint`  | common benign pickle path                          |
| `direct-malicious-upload`    | fast-path dangerous global detection               |
| `nested-payload-review`      | encoded nested payloads remain a core bypass class |
| `padded-multi-stream-upload` | concatenated stream handling is security-sensitive |
| `chunked-upload-stream`      | streamed scans exercise a different ingestion path |

These are intentionally fewer and more meaningful than a long list of
micro-probes. Add a new checked-in benchmark only when it represents a stable,
user-relevant workload or guards a security-critical hot path.

## How To Measure

### PR Comparison Lane

The GitHub Actions performance workflow runs the benchmark suite on the PR base
and head, posts a sticky summary comment, and uploads JSON plus Markdown
artifacts. It also runs the cache-disabled retained-memory stability guard from
`tests/test_performance_benchmarks.py`; older timing-sensitive tests in that
module remain outside the PR lane. The comparative benchmark report is
advisory, while a failed retained-memory guard fails the workflow.

### Local Benchmark Run

```bash
PROMPTFOO_DISABLE_TELEMETRY=1 uv run --with pytest-benchmark pytest \
  tests/benchmarks/test_scan_benchmarks.py \
  tests/benchmarks/test_picklescan_benchmarks.py \
  --benchmark-json=/tmp/modelaudit-benchmark.json \
  -q
```

```bash
uv run python scripts/benchmark_report.py \
  --current /tmp/modelaudit-benchmark.json
```

### Compare an uncached scan

PR benchmarks also run the same copy of `scripts/profile_scan.py` against both
checkouts with the same absolute `tests/assets` path. The `--corpus` option
records wall time, CPU time and process peak RSS without cProfile overhead.
The profiler samples peak RSS before preparing the comparison.
The paired JSON artifacts preserve asset types, per-file incomplete reasons,
exit status and warning or critical findings, including duplicates, associated
pickle globals, CVE IDs and the message when a rule code is missing.
Failed security checks are counted separately since they can mirror issues
or be the only record of a finding. Both reports include SHA-256 fingerprints
of each issue, check, asset and file metadata record. The comparison ignores
record timestamps, extraction names observed under the private temporary
directory, temporary pins for reported shards, process-local IDs for files
that could not be hashed, and the order of grouped findings.
It preserves duplicates and includes nested evidence in each fingerprint.
A difference can reflect a change in wording or metadata. Inspect the original
scan results before deciding whether a detection changed.
A base-only operational error stays visible. A head operational error, empty
head scan or missing measurement fails the comparison.
Review evidence changes before interpreting times. A single run can be noisy.
The separate repeat-scan test still enforces the retained-memory limit.

### Local Profiling Run

Use `scripts/profile_scan.py` when you need to explain a result rather than just
measure it.

```bash
PROMPTFOO_DISABLE_TELEMETRY=1 uv run python scripts/profile_scan.py \
  tests/assets \
  --profile-out /tmp/modelaudit-assets.pstats \
  --json-out /tmp/modelaudit-assets.json
```

Useful larger ad hoc profiles:

- many tiny files
- duplicate-heavy directories
- large single-file models
- cache miss versus warm-cache re-scan
- pickle-heavy suspicious intake

Keep those as maintainer workflows unless they become stable enough and cheap
enough to graduate into CI.

## Current Hotspots

These are the main measured areas that still deserve attention:

1. Hash reuse across core, scanners, and cache storage for large files.
2. Source-aware pickle call-graph cache invalidation that preserves freshness
   without throwing away reusable work.
3. Path-sensitive duplicate handling, especially for directories with repeated
   identical artifacts.
4. Remaining wrapper passes around ordinary pickle scans where we can prove a
   cheap gate does not weaken detection.

## Recent Wins Worth Preserving

| Area                                   | Why it mattered                                                               |
| -------------------------------------- | ----------------------------------------------------------------------------- |
| scanner-selection reuse                | removed repeated registry and alias work in large directories                 |
| Hugging Face bookkeeping short-circuit | avoided expensive non-HF path checks on ordinary folders                      |
| nearby-license reuse                   | cut repeated sibling-directory scans                                          |
| report-scoped call-graph cache sharing | reduced repeated AST work in pickle-heavy scans                               |
| scan-scoped call-graph cache sharing   | reuses source-validated installed-source analysis across directory dispatches |
| bounded ordinary license-header reads  | removed long scans over huge non-license text files                           |
| cache-key hash reuse                   | avoided one duplicate full-file hash on cache miss                            |
| ONNX raw-buffer reuse                  | avoided rereading successful ONNX scans                                       |
| native-only pickle validation          | kept a validation path from doing full enrichment work                        |

## Decision Checklist

Before landing a performance change, record:

1. Which workload becomes faster.
2. The baseline and new benchmark result.
3. The code path that changed.
4. The failure mode if the optimization is wrong.
5. The malicious fixture that still passes.
6. The benign near-match that still stays clean.

## Backlog

Priority 1:

- unify or reuse remaining hashing passes
- extend scan-scoped call-graph reuse only with source-refresh regression coverage
- measure duplicate-aware reuse only for scanners proven path-independent

Priority 2:

- add larger archive-member workloads when archive traversal becomes a target
- record peak RSS for large-file scans, not only wall time
- add cold-start measurements for scanner families with expensive imports
- decide whether any more helper-level benchmarks justify their maintenance cost

## What Not To Do

- Do not make release claims from a single local machine without a comparable
  baseline from the same environment.
- Do not treat synthetic zero-byte directories as the main story once they have
  served their diagnostic purpose.
- Do not add microbenchmarks merely because a helper is easy to time.
- Do not optimize away a security check unless a malicious positive and benign
  near-match prove the replacement preserves behavior.
