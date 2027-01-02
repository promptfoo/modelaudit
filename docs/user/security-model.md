# Security Model and Limitations

ModelAudit is a static security scanner for model artifacts. It analyzes files and metadata without loading models into serving runtimes or executing embedded model code.

## What ModelAudit is designed to catch

- Unsafe deserialization patterns in high-risk formats (for example pickle- and PyTorch-based artifacts)
- Suspicious code and command execution indicators in model payloads and metadata
- Archive abuse patterns (path traversal, symlink abuse, decompression abuse)
- Known malicious patterns and CVE-related indicators covered by existing scanner rules

## What ModelAudit does not guarantee

- It does not prove a model is safe. A clean scan means "no known indicators were found," not "risk is zero."
- It does not execute model behavior, so runtime-only backdoors and environment-triggered logic may not be visible.
- It does not replace environment hardening (sandboxing, network controls, least privilege, egress controls).
- It does not redact or mask local evidence, reports, diagnostics, logs, or cache metadata, including secrets and credentials. Raw output is intentional; see the [security policy](../../SECURITY.md#raw-local-output-no-redaction).
- Coverage depends on file format support and installed optional dependencies.

## Operational assumptions

- Artifacts may be untrusted, so scans should run in isolated CI runners or dedicated analysis environments.
- Security decisions should combine scan output with provenance checks (source trust, signatures, checksums, release process).
- High-risk findings should block promotion until reviewed and resolved.

## Hugging Face downloads

Hugging Face Hub coordinates downloads with `filelock`. ModelAudit
requires `filelock>=4.3.3`. This release prevents another local account
from using a symlink at a Unix lock path to learn whether a private file exists
when lock creation is denied. [Unix symlink fix](https://github.com/tox-dev/filelock/pull/1144)

Python 3.10 is no longer supported. Older installations that pin `filelock==3.20.3`
are vulnerable to [Unix file permission changes](https://github.com/advisories/GHSA-69hj-f68j-2879),
[concurrent locks](https://github.com/tox-dev/filelock/security/advisories/GHSA-386w-3w6q-9c53)
and [overly broad Windows permissions](https://github.com/advisories/GHSA-8mx5-7m5m-r77g).
Upgrade Python and ModelAudit. Until then, point `--cache-dir` and `HF_HUB_CACHE` to
fresh, private directories with mode `0700` on Unix or an inheritable owner-only
access control list on Windows.

## Metadata extraction safety

- `modelaudit metadata` defaults to non-deserializing extraction for untrusted inputs.
- `--trust-loaders` may deserialize model content and should only be used on trusted artifacts in isolated environments.

## Local scan policy files

- Local `.modelaudit.toml` or `pyproject.toml` policy files are not applied implicitly during scans.
- Interactive text scans may offer to trust a detected local policy file for later scans on that same config directory.
- Remembered trust is stored in the local ModelAudit cache and is invalidated automatically if the config file changes.
- CI and other non-interactive scans should use explicit configuration rather than relying on remembered local trust.

## Interpreting scan results

- `CRITICAL`: High-confidence risk indicator. Block release/use by default.
- `WARNING`: Potential risk. Require manual review.
- `INFO`: Context signal. Useful for triage and audit trails.

For dashboards and aggregate corpus scans, filter security-alert views to
`WARNING` and `CRITICAL` findings by default. INFO rows may include benign
explainability notices, budget notes, or structural context; group them by code
or keep them in an audit/detail view rather than counting each row as a blocker.
Some compatibility findings intentionally include a secondary rule-code row for
dashboards that rely on older rule identifiers; these rows carry `supporting_rule_code=true` in details and
should be excluded from primary issue counts when de-duplicating.

In a README, ModelAudit reports documented network activity and public cryptocurrency
receiving addresses as informational. JSON retains each detector's severity in the
finding details alongside the reported severity and source location. Exposed credentials,
including credentials in URLs, can still produce alerts. An incomplete scan can still
exit with code 2.

## Interpreting an incomplete scan

Check coverage alongside the findings. An incomplete scan can identify a dangerous
call and still leave other content unanalyzed. The text summary shows up to five
locations and reasons. Use `modelaudit scan --format json` with the same inputs
to inspect file metadata, checks and issues. Review the gaps before loading any
affected artifact. Keep the report private because it can include secrets.

A regular scan uses the following exit codes by default.

- `0` means no warning or critical findings and no reported coverage gap.
- `1` means security findings were reported. Coverage can still be incomplete.
- `2` means an operational error, or an unsuccessful or inconclusive scan
  without security findings. Scanning no files can also return `2`.

If files changed during analysis, rescan a stable copy including its companion
files. If a parser is missing, check the scanner's optional dependencies in a
trusted environment. Keep resource limits in place for untrusted models.

### Per-file coverage in Python

For local inputs, inspect `scan_model_directory_or_file(...).file_metadata[path]`.
The `analysis` entry identifies the primary scanner, a status, and failed checks
that can be matched to the report by name and location. An overlapping scanner
or routing probe may identify itself on the failed check. Coverage and security
findings are separate decisions.

- `none` means no format analysis ran, for example on an unknown format or policy skip.
- `partial` means a probe or scanner reported a gap. Inspect `scan_outcome_reasons`
  and the check details. An inconclusive MXNet probe establishes no format identity.
- `full` currently requires explicit completion of local SafeTensors structure
  validation with all tensor offsets and sizes checked and no failed or skipped
  checks. This describes that validation alone. It cannot establish that a model is safe.
- `unverified` means the scanner did not provide enough evidence to certify coverage.

Directory scans, streaming scans and the CLI report files skipped by the file
type filter with `status="none"`, `scanner="skipped"` and `reason="file_type_filter"`.
Reporting a skip does not change scan counts, byte totals or hashes. A scanner
can still read a filtered file as a companion to another model. A file that
reached format detection but was unrecognized can instead have `scanner="unknown"`.
Use `skip_file_types=False` to disable the ordinary directory type filter.

The default text summary lists up to five files with status `none`. An unrelated
log can be skipped without failing the scan. If a SafeTensors, PyTorch or
TensorFlow weight index names a file in `weight_map` and ModelAudit cannot
analyze it, the scan returns `success=false` and reports
`required_weights_not_analyzed`. Include the index and its weights in the same
scan. ModelAudit checks the reported files without opening paths from the index.

Keep an independent inventory. Treat absent entries or absent statuses as
unverified. Deduplication, interruption, archive members and companion files
can prevent a one-to-one mapping. A completed shard can still have
`shard_family_incomplete=true`. Require the whole family to pass before use.

### SafeTensors validation budgets

The Python API accepts `max_safetensors_tensors` (default 4,096, maximum
250,000) and `max_safetensors_json_tokens` (default 100,000, maximum 2,000,000)
as positive integer keyword arguments. Some quantized models store more than
100,000 tensors in one file and need higher values than the defaults. Increasing
either budget can increase peak memory and CPU use. The JSON token limit applies
before decoding. The reported count is the first value over the limit, so it may
be smaller than the total. The independent header byte and nesting limits still
apply.

## Recommended usage pattern

1. Scan artifacts before loading or serving them.
2. Treat `CRITICAL` findings as release blockers.
3. Keep scanner dependencies current with `modelaudit[all]`. For TensorFlow runtime-dependent paths on Python 3.11-3.12, add `modelaudit[tensorflow]`.
4. Pair scanning with provenance and runtime controls.

## Reporting gaps or misses

If you find a false negative or a false positive, report it with a reproducible sample as described in `CONTRIBUTING.md`.
For sensitive bypass details, use the private reporting flow in `SECURITY.md`.
