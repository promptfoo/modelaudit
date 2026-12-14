# GitHub Actions Workflows

| Workflow                   | File                    | Triggers                                  |
| -------------------------- | ----------------------- | ----------------------------------------- |
| **Python CI**              | `test.yml`              | PRs, pushes to main, merge groups, manual |
| **Performance Benchmarks** | `perf.yml`              | PRs, pushes to main, manual dispatch      |
| **Documentation Check**    | `docs-check.yml`        | Markdown/text/RST/license changes         |
| **Docker Image CI**        | `docker-image-test.yml` | Dockerfile or Python code changes         |
| **Validate PR Title**      | `validate-pr-title.yml` | PR open/edit events                       |
| **CodeQL**                 | `codeql.yml`            | Pushes, PRs, weekly schedule, manual runs |
| **Nightly CI**             | `nightly.yml`           | Nightly, PRs editing the workflow, manual |
| **Release**                | `release-please.yml`    | Pushes to main and manual dispatch        |
| **Docker Publish**         | `docker-publish.yml`    | Published releases and manual dispatch    |

CodeQL runs the default and `security-extended` queries for Python and GitHub Actions. Pull requests from forks run the analysis without uploading results.

Every PR validates both packages’ release notes before reporting `CI Success`. Documentation-only PRs skip the code and package matrices. Release fragments alone skip Docker builds and automatic benchmarks. The documentation workflow checks formatting and links.

Code PRs test GitHub's merge ref. Both Linux (Python 3.12–3.15) and Windows (Python 3.11) split the fast suite across two runners per version. Fast tests clean up temporary directories after each passing test and retain failed cases for diagnosis. Cache and workflow changes also exercise the Darwin path monitor tests on fresh Python 3.12 coverage workers with immediate temporary directory cleanup.

Standalone package changes and workflow edits run the Python 3.11–3.15 pickle matrix. Python 3.14 and 3.15 on Intel macOS and Windows, plus Python 3.12 on Intel macOS, run the import-statement tests in a separate required job. The 3.14 job runs Cargo checks once per platform. Every Python version still builds the native extension, runs the package tests and checks the installed wheel.

macOS and Windows smoke-test native pickle and ONNX scanning on Python 3.14 and 3.15, and H5 scanning on 3.14. Linux nightly runs also install the HDF5 development libraries and the explicit `h5` extra on Python 3.15. Workflow changes trigger the full sharded root matrix. Dependency changes trigger a reduced NumPy matrix and an audit on the PR merge ref. Merge-group candidates run the audit again. The optional `run-slow-tests` label applies only to PRs.

Pushes to `main` and `merge_group` runs validate the exact integration SHA with the full sharded fast-test matrices across Linux and Windows, the dedicated Python 3.12 slow/integration lane, 10-way coverage sharding, the full NumPy compatibility lane, and the build/package lanes. Merge-group runs intentionally fail closed: they are treated as integration events instead of depending on changed-path classification to decide whether required lanes should run, so `CI Success` cannot go green from skipped or setup-only jobs on the merge queue candidate SHA.

The performance workflow compares workload-oriented benchmarks between the PR
base and head, posts a sticky summary comment on same-repo PRs, uploads JSON and
Markdown artifacts, and reports comparative regressions without blocking the
PR. It separately runs the cache-disabled retained-memory stability guard from
`tests/test_performance_benchmarks.py`, which fails the workflow if repeat scans
retain excessive memory.

## Detection quality

Fast tests check each entry in the [regression corpus](../../tests/regression_corpus.py).
Nightly CI uploads the same checks as `detection-quality.json` in the
`detection-quality` artifact, even when a case fails. To reproduce locally, run

```bash
PROMPTFOO_DISABLE_TELEMETRY=1 uv run --locked --extra all-ci --python 3.11 python -m tests.regression_corpus detection-quality.json
```

The scorecard uses static scans with caching and template rendering disabled.
Each row compares the expected and observed finding, coverage, file count and
exit code. A miss means the required critical finding or target was absent or
downgraded. An alert on a negative control counts as one false alarm, regardless
of how many warnings or critical findings it produced. Missing-shard controls
must be inconclusive both with a finding (exit 1) and without one (exit 2).

Missing `h5py` skips the H5 controls in pytest. The scorecard lists skipped
cases and errors separately. Exceptions and reported operational failures
both count as errors. Skips and errors are excluded from detection and
coverage counts. Any skip, error or mismatch fails the job. Run
`uv run pytest tests/test_regression_corpus.py -k SAMPLE` with part of a case
name to investigate. The artifact contains fixed expectations, outcomes and
elapsed seconds. It omits scan evidence. Timings are informational and counts
apply only to this curated corpus.

To add coverage, pair an attack with a benign near-match in `CASES`. Prefer
rule codes and stable detector fields. Reuse committed fixtures where possible.
