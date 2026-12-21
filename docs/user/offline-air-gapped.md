# Offline and Air-Gapped Usage Guide

This guide covers running ModelAudit in environments with no outbound internet access.

## Goals for air-gapped operation

- Keep all scanning local to your controlled environment
- Avoid remote model downloads at runtime
- Keep cache and temporary artifacts under your control

## 1. Install dependencies from an internal wheelhouse

On a connected machine (one-time prep):

```bash
mkdir -p wheelhouse
pip download "modelaudit[all]" -d wheelhouse
```

Transfer `wheelhouse/` to the air-gapped environment, then install:

```bash
pip install --no-index --find-links wheelhouse "modelaudit[all]"
```

If you only need specific scanners, replace `[all]` with targeted extras such as `[onnx]`. Add `tensorflow` on Python 3.11-3.12 only when TensorFlow-dependent checkpoint or weight analysis is required.

## 2. Scan only local paths

Use local files/directories, not remote URIs:

- Do use: `modelaudit scan ./models/`
- Do not use: `hf://...`, `models:/...`, `s3://...`, `gs://...`, or hosted HTTP model URLs

## 3. Control caching and artifacts

For fully ephemeral scans:

```bash
modelaudit scan ./models --no-cache --format json --output results.json
```

If cache is enabled, inspect and clear it as needed:

```bash
modelaudit cache stats
modelaudit cache clear
```

## 4. Recommended CI flags for restricted environments

```bash
modelaudit scan ./models \
  --strict \
  --format json \
  --output modelaudit-report.json
```

Optional controls:

- `--max-size` to enforce artifact size boundaries
- `--timeout` for deterministic runtime limits
- `--stream` to process large local directories one file at a time while preserving the source files

## 5. Operational checklist

1. Install from internal artifacts only.
2. Restrict inputs to local paths.
3. Export JSON/SARIF output for audit retention.
4. Review non-zero exit codes (`1` findings, `2` errors) in CI policy.
