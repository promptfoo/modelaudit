# ModelAudit

**Secure your AI models before deployment.** Static scanner that detects malicious code, potential backdoor indicators, and security vulnerabilities in ML model files — without ever loading or executing them.

[![PyPI version](https://badge.fury.io/py/modelaudit.svg)](https://pypi.org/project/modelaudit/)
[![Python versions](https://img.shields.io/pypi/pyversions/modelaudit.svg)](https://pypi.org/project/modelaudit/)
[![Code Style: ruff](https://img.shields.io/badge/code%20style-ruff-005cd7.svg)](https://github.com/astral-sh/ruff)
[![License](https://img.shields.io/github/license/promptfoo/modelaudit)](https://github.com/promptfoo/modelaudit/blob/main/LICENSE)
[![Security policy](https://img.shields.io/badge/security-policy-brightgreen.svg)](https://github.com/promptfoo/modelaudit/security/policy)

<img width="989" alt="ModelAudit scan results" src="https://www.promptfoo.dev/img/docs/modelaudit/modelaudit-result.png" />

**[Full Documentation](https://www.promptfoo.dev/docs/model-audit/)** | **[Usage Examples](https://www.promptfoo.dev/docs/model-audit/usage/)** | **[Supported Formats](https://www.promptfoo.dev/docs/model-audit/scanners/)**

## Why ModelAudit

Models download from untrusted registries, pass through CI, and end up running in production. Traditional SAST tools do not look at pickle opcodes, HDF5 group layouts, ONNX proto graphs, or TensorFlow SavedModel signatures — ModelAudit does:

- **Scan statically.** No model is ever loaded, unpickled, or executed.
- **Cover the formats you actually ship.** 40+ scanners spanning pickle, PyTorch, SafeTensors, ONNX, TensorFlow, Keras, GGUF, archives, and configs.
- **Fit into CI.** Machine-readable output (JSON, SARIF), strict mode, exit codes, and [selectable scanners](https://github.com/promptfoo/modelaudit/blob/main/docs/user/scanner-selection.md).
- **Surface coverage limits.** Recognized scanners report bounded-analysis gaps such as truncated reads or exhausted budgets instead of presenting them as fully covered results.

Comparable tools: [`picklescan`](https://github.com/mmaitre314/picklescan) (pickle only, Python-based), [`fickling`](https://github.com/trailofbits/fickling) (pickle only, AST-based), [`modelscan`](https://github.com/protectai/modelscan) (pickle + TensorFlow + Keras subset). ModelAudit is broader in coverage and ships a native Rust pickle engine via its companion package [`modelaudit-picklescan`](https://pypi.org/project/modelaudit-picklescan/).

## Quick Start

Use standard CPython 3.11–3.15. In a new directory, create a virtual environment
and scan a small pickle you generate yourself. This example needs only the core package.

```bash
python -m venv .venv
source .venv/bin/activate  # PowerShell users can run .\.venv\Scripts\Activate.ps1
python -m pip install modelaudit
python -c "import pickle; pickle.dump({'weights': [1, 2, 3]}, open('example.pkl', 'xb'))"
modelaudit scan example.pkl --no-triage
```

Expect one file scanned and exit code `0`. To scan your own files, replace
`example.pkl` with a path such as `./models/`. For broader format support,
run `python -m pip install "modelaudit[all]"` and check
`modelaudit doctor --show-failed`. See [Installation](#installation) for platform limits.

For each finding, check the file location, severity and explanation. In
`--format json` output, look for `issues[].rule_code`. If present, use
the code with `modelaudit rules`, for example `modelaudit rules S206`.
Review [coverage gaps](https://github.com/promptfoo/modelaudit/blob/main/docs/user/security-model.md#interpreting-an-incomplete-scan)
before loading a model. A clean scan cannot prove a model is safe.
See [exit codes](#exit-codes) for a [CI example](#ci-example).

Scan evidence and source errors can include original credential values, including in JSON, SARIF, SBOM, and shared reports. Credential normalization remains where it affects detection, grouping, or suppression.

On POSIX systems, new `--output` and `--sbom` files have owner-only permissions (`0600` or stricter). Overwriting a file keeps its existing permissions. Check who can read an existing file before reusing it.

## What It Detects

- **Code execution attacks** in Pickle, PyTorch, NumPy, and Joblib files
- **Potential backdoor indicators** — suspicious weight patterns, anomalous tensors, or hidden-code signals
- **Embedded secrets** — API keys, tokens, and credentials in model weights or metadata
- **Network indicators** — URLs, IPs, and socket usage that could enable data exfiltration
- **Archive exploits** — path traversal, symlink attacks in ZIP/TAR/7z files
- **Unsafe ML operations** — Lambda layers, custom ops, TorchScript/JIT, template injection
- **Supply chain risks** — tampering, license violations, suspicious configurations

## Supported Formats

Use `modelaudit scan --list-scanners` to see registered scanner IDs, extensions and declared dependencies.
Run `modelaudit doctor --show-failed` to diagnose import failures. A scanner can load with
limited coverage when an optional dependency is missing.

| Format                  | Extensions                                                                                  | Risk   |
| ----------------------- | ------------------------------------------------------------------------------------------- | ------ |
| **Pickle**              | `.pkl`, `.pickle`, `.dill`                                                                  | HIGH   |
| **PyTorch**             | `.pt`, `.pth`, `.ckpt`, `.bin`                                                              | HIGH   |
| **Joblib**              | `.joblib`                                                                                   | HIGH   |
| **NumPy**               | `.npy`, `.npz`                                                                              | HIGH   |
| **R Serialized**        | `.rds`, `.rda`, `.rdata`, signature-valid renamed workspace artifacts                       | HIGH   |
| **TensorFlow**          | `.pb`, `.meta`, SavedModel dirs                                                             | MEDIUM |
| **Keras**               | `.h5`, `.hdf5`, `.keras`                                                                    | MEDIUM |
| **ONNX**                | `.onnx`                                                                                     | MEDIUM |
| **CoreML**              | `.mlmodel`, structurally valid renamed artifacts                                            | LOW    |
| **MXNet**               | `*-symbol.json`, `*-NNNN.params`, structurally valid renamed symbol JSON                    | LOW    |
| **NeMo**                | `.nemo`, renamed archives with root config                                                  | MEDIUM |
| **CNTK**                | `.dnn`, `.cmf`, signature-valid renamed artifacts                                           | MEDIUM |
| **RKNN**                | `.rknn`, signature-valid artifacts under non-conflicting renamed suffixes                   | MEDIUM |
| **Torch7**              | Serialized artifacts (`.t7`, `.th`, `.net` or renamed)                                      | HIGH   |
| **CatBoost**            | `.cbm`                                                                                      | MEDIUM |
| **XGBoost**             | `.bst`, `.model`, `.json`, `.ubj`, extensionless UBJSON                                     | MEDIUM |
| **LightGBM**            | `.lgb`, `.lightgbm`, `.model`, signature-valid renamed artifacts                            | MEDIUM |
| **Llamafile**           | Executable wrappers (`.llamafile`, `.exe`, extensionless or renamed)                        | MEDIUM |
| **TorchServe**          | `.mar`                                                                                      | HIGH   |
| **SafeTensors**         | `.safetensors`                                                                              | LOW    |
| **GGUF/GGML**           | `.gguf`, `.ggml`, `.ggmf`, `.ggjt`, `.ggla`, `.ggsa`, signature-valid renamed artifacts     | LOW    |
| **JAX/Flax**            | `.msgpack`, `.flax`, `.orbax`, `.jax`, `.checkpoint`, `.orbax-checkpoint`                   | LOW    |
| **TFLite**              | `.tflite`, signature-valid artifacts under non-conflicting renamed suffixes                 | LOW    |
| **ExecuTorch**          | `.ptl`, `.pte`, signature-valid standalone artifacts under non-conflicting renamed suffixes | LOW    |
| **TensorRT**            | `.engine`, `.plan`, `.trt`                                                                  | LOW    |
| **PaddlePaddle**        | `.pdmodel`, `.pdiparams`                                                                    | LOW    |
| **OpenVINO**            | `.xml`                                                                                      | LOW    |
| **Skops**               | `.skops`                                                                                    | HIGH   |
| **PMML**                | `.pmml`                                                                                     | LOW    |
| **Compressed Wrappers** | `.gz`, `.bz2`, `.xz`, `.lz4`, `.zlib`                                                       | MEDIUM |

Plus scanners for ZIP, TAR, 7-Zip, OCI layers, Jinja2 templates, JSON/YAML metadata, manifests, model cards, text files, and RAR recognition. RAR archives are reported as unsupported/fail-closed instead of being skipped.

Structurally valid TensorFlow SavedModel and MetaGraph protobufs are also recognized when renamed to non-model suffixes.
CoreML models can also be recognized when renamed, with incomplete coverage reported explicitly.
SafeTensors files with oversized but plausible framing are retained for bounded, inconclusive analysis under
otherwise unclaimed suffixes such as `.jpg`.
Structurally plausible Flax/JAX MessagePack checkpoints are also recognized when renamed to non-model suffixes;
renamed structures that cannot be fully classified are reported as incomplete coverage.
Structured JAX/Orbax JSON checkpoint metadata is likewise recognized when renamed; oversized ambiguous
candidates are reported as incomplete coverage; observable security patterns in the bounded inspected prefix may
still be reported conservatively.

[View complete format documentation](https://www.promptfoo.dev/docs/model-audit/scanners/)

## Remote Sources

Scan models directly from remote registries and cloud storage:

```bash
# Hugging Face
modelaudit https://huggingface.co/gpt2
modelaudit hf://microsoft/DialoGPT-medium

# Cloud storage
modelaudit s3://bucket/model.pt
modelaudit gs://bucket/models/

# MLflow registry
# Non-local artifact stores: export MODELAUDIT_MLFLOW_ALLOWED_ARTIFACT_URIS=s3://trusted-bucket/models
modelaudit models:/MyModel/Production

# JFrog Artifactory (files and folders)
# Auth: export JFROG_API_TOKEN=...
modelaudit https://company.jfrog.io/artifactory/repo/model.pt
modelaudit https://company.jfrog.io/artifactory/repo/models/

# DVC-tracked models
modelaudit model.dvc
```

### Authentication Environment Variables

- `HF_TOKEN` for private Hugging Face repositories
- `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` (and optional `AWS_SESSION_TOKEN`) for S3
- `GOOGLE_APPLICATION_CREDENTIALS` for GCS
- `MLFLOW_TRACKING_URI` for MLflow registry access
- `MODELAUDIT_MLFLOW_ALLOWED_ARTIFACT_URIS` for non-local MLflow artifact roots (comma-separated URI prefixes)
- Use concrete backend roots such as `s3://bucket/prefix`; logical `models:/` or `runs:/` URIs and percent-encoded remote paths are refused.
- `JFROG_API_TOKEN` or `JFROG_ACCESS_TOKEN` for JFrog Artifactory
- `MODELAUDIT_JFROG_ALLOWED_HOSTS` for comma-separated custom JFrog hostnames that may receive credentials
- `MODELAUDIT_JFROG_ALLOWED_REDIRECT_HOSTS` for comma-separated external redirect hostnames that may be downloaded without credentials
- Store credentials in environment variables or a secrets manager, and never commit tokens/keys.

## Installation

```bash
# Broad scanner coverage (recommended; excludes the TensorFlow runtime and platform-specific TensorRT)
pip install "modelaudit[all]"

# Core only (static scanners, pickle, NumPy, archives, manifests, metadata)
pip install modelaudit

# Specific frameworks (TensorFlow installs on Python 3.11-3.12)
pip install "modelaudit[tensorflow,pytorch,h5,onnx,safetensors]"

# Scan an ONNX model from a source checkout with uv and Rust installed
uv run --locked --python 3.15 --no-dev --extra onnx modelaudit model.onnx

# CI/CD environments
pip install "modelaudit[all-ci]"

# On Python 3.11-3.12, add TensorFlow only when you need runtime-dependent checkpoint or weight analysis
pip install "modelaudit[all,tensorflow]"

# Docker
docker run --rm --cap-drop=ALL --security-opt=no-new-privileges \
  -v "$PWD/model.pkl:/models/model.pkl:ro" ghcr.io/promptfoo/modelaudit:latest /models/model.pkl
```

All Docker images run as a non-root user (UID 10001 by default). The minimal runtimes
include Python, SQLite, CA certificates and Debian package records. They omit package
managers, pip, ensurepip, login and mount tools, Perl and shells. The full image accepts
`python`, `-c` and `-m` through a Python entrypoint. For diagnostics in any variant,
use `--entrypoint python`.
Rebuild the images to update system packages or certificates.
Make sure the mounted model is readable by that user. Docker Compose mounts `./models`
read-only and provides writable temporary storage at `/tmp`.

The lightweight Docker image runs on Python 3.15.
The full image uses Python 3.13 for stable TensorFlow CPU wheels.

On Python 3.15, `all` and `all-ci` omit h5py. For Keras H5 scanning, install `modelaudit[all,h5]`.
Building h5py from source requires the HDF5 development libraries and a C compiler. The 7z and
UBJSON dependencies may also require a compiler. Use Python 3.14 if you need prebuilt h5py wheels.

TensorRT has no Python 3.15 bindings yet.
The native pickle scanner requires a GIL-enabled CPython build. On Apple Silicon, PyTorch wheels
require macOS 14 or newer. Use the core package for static scanning on macOS 11–13.

ModelAudit can scan existing Dill files on Python 3.15. Dill 0.4.1 cannot serialize new functions
on that interpreter. Scans of functions or classes serialized on Python 3.14 may report incomplete
analysis alongside security findings.

## CLI Options

Primary commands:

```bash
modelaudit [PATHS...]                           # Default scan command
modelaudit scan [OPTIONS] PATHS...              # Explicit scan command
modelaudit scan --list-scanners                 # List scanner IDs for targeted scans
modelaudit metadata [OPTIONS] PATH              # Extract model metadata safely (no deserialization by default)
modelaudit doctor [--show-failed]               # Diagnose scanner/dependency availability
modelaudit rules S206                           # Explain a rule by code
modelaudit debug [--json] [--verbose]           # Environment and configuration diagnostics
modelaudit cache [stats|clear|cleanup] [OPTIONS]
```

Common scan options:

```text
--format {text,json,sarif}   Output format (default: auto-detected)
--output FILE                Write results to file
--strict                     Scan every file type, bypass cache and whitelist, enforce strict license checks
--sbom FILE                  Generate CycloneDX SBOM
--stream                     Process files one-by-one; remote downloads are deleted after scanning
--assume-shard-family        Treat explicitly listed cross-directory shards as one model family
--max-size SIZE              Size limit (e.g., 10GB)
--timeout SECONDS            Override scan timeout
--dry-run                    Preview what would be scanned
--verbose / --quiet          Control output detail
--blacklist PATTERN          Additional patterns to flag
--no-cache                   Disable result caching
--triage                     Send selected findings and document text to OpenAI (requires OPENAI_API_KEY)
--no-triage                  Skip advisory AI triage (default, overrides --triage)
--cache-dir DIR              Set cache directory for downloads and scan results
--progress                   Force progress display
--scanners LIST              Only run selected scanners (IDs/classes; comma-separated or repeated)
--exclude-scanner NAME       Exclude a scanner from the active set (comma-separated or repeated)
--list-scanners              List scanner IDs, class names, extensions, and dependencies
--tokenizer-audit REFERENCE  Compare vocabulary with a local tokenizer trained on a candidate dataset
--tokenizer-control CONTROL  Add a matched tokenizer trained without the candidate dataset
```

A PyTorch checkpoint stores loading instructions in `data.pkl` and tensor values in separate ZIP members.
ModelAudit checks the loading instructions in both modes. For supported FP16, FP32 and legacy
TorchScript layouts, it can verify which members the loader uses only as numbers. The
**PyTorch Tensor Storage** check reports the count. Both normal and strict scans
skip searching these verified numbers for separately readable pickles.

Unverified members are probed in both modes. An unresolved probe marks coverage incomplete
and lists the affected members under **Pickle Discovery**. A completed scan can still report
security findings and exit nonzero. Update `modelaudit-picklescan` alongside ModelAudit to
resolve missing-source notices against verified TorchScript declarations in the archive.

Reports retain raw source identifiers and credential-bearing evidence. Consumers of `file_metadata`
should use the emitted keys; previously masked source keys are no longer lookup aliases.
Very long source identifiers are shortened consistently within each report.
The legacy `redacted_value` key is retained for compatibility; it now contains bounded raw evidence and provides no masking guarantee.

The `redact_huggingface_url_for_display` and `redact_huggingface_urls_in_text` helpers are no longer
available from `modelaudit.utils.sources.huggingface` or `huggingface_paths`. Remove these imports to
retain raw evidence, or apply your application's own masking policy before sharing output.

### Tokenizer privacy

ModelAudit warns about possible email addresses, US Social Security numbers and provider credentials
in Hugging Face `tokenizer.json` and SentencePiece `.model` and `.vocab` files.
Unusually long tokens with varied characters produce informational findings.
**Reports can expose private data.** Review the raw examples before sharing.

Compare a release with a local tokenizer trained on a candidate dataset. Optionally add a control
trained without that dataset, keeping the other data and tokenizer settings the same.

```bash
modelaudit scan release/tokenizer.json --tokenizer-audit with-data/tokenizer.json
modelaudit scan release/tokenizer.json --tokenizer-audit with-data/tokenizer.json \
  --tokenizer-control without-data/tokenizer.json
```

The first score is Jaccard similarity over distinct token spellings, including common words and added tokens.
The [paired comparison](https://arxiv.org/html/2510.05699v4#S4.SS2) excludes tokens shared by both references
and scores the release as `(1 + similarity_reference − similarity_control) / 2`.
Paired scores above 0.5 favor the reference, below 0.5 favor the control, and 0.5 indicates a tie.
Neither score gives the probability that the dataset was used.

Comparisons bypass the scan result cache. JSON checks and SARIF `runs[].properties.tokenizerAudits`
include scores and token counts. JSON inputs have a 128 MiB decoded text limit and a 256 MiB
estimated memory budget. Text vocabularies and binary references have a 32 MiB size limit.
Exceeding any limit leaves the scan incomplete.

### Targeted scanner selection

```bash
# Discover scanner IDs and class names
modelaudit scan --list-scanners
modelaudit scan --list-scanners --format json

# Run only selected scanners
modelaudit scan ./models --scanners pickle,tf_savedmodel
modelaudit scan ./model.pkl --scanners PickleScanner

# Run the default scanner set except a noisy or slow scanner
modelaudit scan ./models --exclude-scanner weight_distribution

# For container formats, include both the container scanner and nested scanner
modelaudit scan ./archive.zip --scanners zip,pickle
```

`--scanners` starts from an explicit allowlist. `--exclude-scanner` subtracts scanners from either that allowlist or the default scanner set. Scanner selection is reflected in JSON output under `scanner_selection`.

For remote folders, ModelAudit narrows downloads by selected scanner extensions when safe. Content-based renamed-wrapper routing applies after acquisition; scan a direct file URL when repository filenames may be intentionally misleading.

## Metadata Extraction

```bash
# Human-readable summary (safe default: no model deserialization)
modelaudit metadata model.safetensors

# Machine-readable output
modelaudit metadata ./models --format json --output metadata.json

# Focus only on security-relevant metadata fields
modelaudit metadata model.onnx --security-only
```

`--trust-loaders` enables scanner metadata loaders that may deserialize model content. Only use this on trusted artifacts in isolated environments.

## Exit Codes

For a regular scan, use the process exit code to decide whether a CI job should pass.

- `0` means the enabled scanners completed without warning or critical findings. Check that the scan included the expected artifacts and scanners. A targeted scan can skip a preferred scanner and still return `0`. Look for `scanner_selection.suppressed_preferred_scanner_ids` in the JSON report.
- `1` means warning or critical findings. Block use and review the findings. Coverage may still be incomplete.
- `2` means an operational error, or an unsuccessful, inconclusive or empty scan without warning or critical findings. An operational error takes precedence over findings. Review any available report, check paths, permissions and scanner dependencies, then rescan.

### CI example

Run this as a separate step on an isolated runner. Keep reports outside the scanned directory.

```bash
modelaudit scan ./models/ --no-triage --format json --output results.json
```

Let any nonzero status fail the step. Keep the report and logs private, including on failure.
In JSON, review `issues` and failed `checks` alongside `files_scanned`, `has_errors` and
`incomplete_coverage`. A report can have `"success": true` and critical findings.

## Telemetry and Privacy

ModelAudit includes telemetry for product reliability and usage analytics.

- Collected metadata can include command and feature usage, scan and download timing or size metadata, scanner/file-type usage, stable rule or CVE identifiers, severity aggregates, registered file extensions, coarse source or provider categories, and runtime version, platform, and CI metadata.
- Telemetry does not include raw local paths, filenames, model IDs or names, repository or artifact identifiers, bucket or object keys, remote URL paths, free-form issue or error text, URL userinfo, query strings, fragments, or model binary contents.
- Packaged installs enable telemetry by default. Telemetry is disabled automatically when `CI=true` is set or `IS_TESTING=true` is set, and in editable development installs unless `MODELAUDIT_TELEMETRY_DEV=1`. Events that are sent from other CI providers (TeamCity, CodeBuild, Bitbucket Pipelines, Jenkins) are tagged with `isRunningInCi=true` so they can be filtered downstream.
- A persistent pseudonymous user identifier is stored in `~/.promptfoo/promptfoo.yaml` for cross-tool correlation with [Promptfoo](https://www.promptfoo.dev/), and each telemetry session uses a new session identifier. Existing IDs from `~/.modelaudit/user_config.json` are migrated on first run after upgrade. A legacy email value in that file, if present, may be attached to the analytics user profile.

Opt out explicitly with either environment variable:

```bash
export PROMPTFOO_DISABLE_TELEMETRY=1
# or
export NO_ANALYTICS=1
```

To opt in during editable/development installs:

```bash
export MODELAUDIT_TELEMETRY_DEV=1
```

If you use `PROMPTFOO_POSTHOG_HOST` to route telemetry through a custom reverse proxy, PostHog 8 requires the proxy to forward `/i/v1/analytics/events`. Preserve the request headers, response status and response body as described in the [PostHog migration guide](https://github.com/PostHog/posthog-python/blob/posthog-v8.1.0/docs/migration-7.x-to-8.0.md#prepare-your-proxy).

## Output Examples

```bash
# SARIF for code scanning platforms
modelaudit model.pkl --format sarif --output results.sarif

# Compare a later scan with the saved report
modelaudit model.pkl --format sarif --sarif-baseline results.sarif --output current.sarif
```

Use a trusted local ModelAudit SARIF 2.1.0 report with one run (up to 16 MiB).
Use consistent scan paths and options, and keep reports outside the scanned directory.
ModelAudit pairs identical results first and uses each prior occurrence once.
The SARIF `baselineState` is `unchanged` for identical results, `updated` for changed
results with the same rule, locations and fingerprint (allowing for severity changes),
and `new` otherwise. Moving a file or changing a fingerprint can make a finding appear new.

Comparison preserves all current results and exit codes. Missing results are never marked
resolved, even after a complete scan. Check scan coverage separately. Invalid baselines
stop the command with exit code 2 before scanning.

## Troubleshooting

Pickle opcode scanning works without the model's runtime libraries. To inspect invoked Python callables,
ModelAudit also reads their installed source. For PyTorch Trainer checkpoints, install the trusted versions
of `torch`, `transformers`, and `accelerate` used by your deployment in the scanning environment.
A `call_graph_source_unavailable` notice identifies the unresolved reference. The scan stays inconclusive
until ModelAudit can inspect it. ModelAudit does not load the checkpoint to resolve these calls.

For pyannote checkpoints, install approved copies of `torch` and `pyannote.audio` matching
your deployment in the same Python environment as ModelAudit. Run
`python -m pip show torch pyannote.audio` there and check that the scanner can read
`pyannote/audio/core/task.py` under the reported package location. Rerun with
`python -m modelaudit scan --no-cache <checkpoint>`. If source notices persist, include the
unresolved references and installed versions in the report.

Source availability and storage coverage are separate checks. A dangerous call in
`data.pkl` prevents certification of a tensor-only layout. If the search inside any
storage blocks is also inconclusive, **Pickle Discovery** lists them and identifies the
dangerous loading call. Keep the checkpoint blocked even if all checks finish.

- Run `modelaudit doctor --show-failed` to diagnose scanner imports. Check the optional dependency notices even if every scanner loads. For example, Keras HDF5 inspection requires `h5py`.
- Run `modelaudit debug --json` to collect environment/config diagnostics for bug reports. Inspect the raw output and remove sensitive values before sharing it.
- Use `modelaudit cache cleanup --max-age 30` to remove stale cache entries safely.
- If `pip` installs an older release, check `python --version` against the supported range in [Quick Start](#quick-start).
- For additional troubleshooting and cloud auth guidance, see:
  - https://www.promptfoo.dev/docs/model-audit/
  - https://www.promptfoo.dev/docs/model-audit/usage/

## Documentation

- **[Full docs](https://www.promptfoo.dev/docs/model-audit/)** — setup, configuration, and advanced usage
- **[Usage examples](https://www.promptfoo.dev/docs/model-audit/usage/)** — CI/CD integration, remote scanning, SBOM generation
- **[Supported formats](https://www.promptfoo.dev/docs/model-audit/scanners/)** — detailed scanner documentation
- **[Support policy](https://github.com/promptfoo/modelaudit/blob/main/SUPPORT.md)** — supported Python/OS versions and maintenance policy
- **[Security model and limitations](https://github.com/promptfoo/modelaudit/blob/main/docs/user/security-model.md)** — what ModelAudit does and does not guarantee
- **[Compatibility matrix](https://github.com/promptfoo/modelaudit/blob/main/docs/user/compatibility-matrix.md)** — file formats vs optional dependencies
- **[Scanner selection](https://github.com/promptfoo/modelaudit/blob/main/docs/user/scanner-selection.md)** — targeted scanner allowlists and exclusions
- **[Metadata extraction guide](https://github.com/promptfoo/modelaudit/blob/main/docs/user/metadata-extraction.md)** — safe metadata workflows and `--trust-loaders` guidance
- **[Optional AI triage](https://github.com/promptfoo/modelaudit/blob/main/docs/user/agent-review.md)** — use `--triage` with `OPENAI_API_KEY` to send selected README/model-card findings and document text to OpenAI. This can include secrets.
- **[Offline/air-gapped guide](https://github.com/promptfoo/modelaudit/blob/main/docs/user/offline-air-gapped.md)** — secure operation without internet access
- **Troubleshooting** — run `modelaudit doctor --show-failed` to check scanner availability

## Related Packages

- **[`modelaudit-picklescan`](https://pypi.org/project/modelaudit-picklescan/)** — the standalone Rust-backed pickle scanner used by ModelAudit's pickle, PyTorch, ExecuTorch, and PyTorch-ZIP scanners. Install it directly if you only need pickle analysis (as a library, not a CLI) and do not want the full scanner bundle.

## Reporting Vulnerabilities

Do not open public issues for suspected vulnerabilities. See [SECURITY.md](https://github.com/promptfoo/modelaudit/blob/main/SECURITY.md) for coordinated disclosure.

## Contributing

Issues, feature requests, and PRs are welcome. See [CONTRIBUTING.md](https://github.com/promptfoo/modelaudit/blob/main/CONTRIBUTING.md).

## License

MIT License — see [LICENSE](https://github.com/promptfoo/modelaudit/blob/main/LICENSE) for details.
