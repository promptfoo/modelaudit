# Dependency Management

## Philosophy

ModelAudit uses optional dependencies to keep the base installation lightweight:

- **Base install**: Supports many static scanners out-of-the-box; optional extras expand framework-specific validation paths
- **Feature-specific installs**: Add only what you need
- **Graceful degradation**: Missing dependencies disable or narrow specific scanner paths, not the whole tool
- **Clear guidance**: Error messages tell you exactly what to install

## Optional Dependencies

| Extra         | Key packages                           | Purpose                                                                          |
| ------------- | -------------------------------------- | -------------------------------------------------------------------------------- |
| `h5`          | `h5py`                                 | Keras H5 model scanning                                                          |
| `pytorch`     | `torch`                                | PyTorch ecosystem compatibility paths                                            |
| `safetensors` | `safetensors`                          | SafeTensors runtime-backed validation paths                                      |
| `onnx`        | `onnx`                                 | ONNX parsing/validation                                                          |
| `dill`        | `dill`                                 | Extended pickle-family compatibility                                             |
| `joblib`      | `joblib`, `scikit-learn`               | Joblib/sklearn ecosystem compatibility                                           |
| `flax`        | no extra package (uses base `msgpack`) | Flax/JAX msgpack checkpoint support                                              |
| `tflite`      | `tflite`                               | TensorFlow Lite parsing                                                          |
| `tensorflow`  | `tensorflow`                           | Optional TF runtime-dependent paths on Python 3.11-3.12                          |
| `xgboost`     | `py-ubjson`                            | Static UBJSON decoding                                                           |
| `mlflow`      | `mlflow-skinny` + SQL dependencies     | MLflow registry source support, including SQL-backed registries                  |
| `sevenzip`    | `py7zr`                                | 7z archive scanner                                                               |
| `all-ci`      | `all` plus native `xgboost`            | CI profile with XGBoost model generation                                         |
| `all`         | broad portable extras                  | Broad local scanner coverage; excludes TensorFlow and platform-specific TensorRT |

`pyyaml`, `msgpack`, and cloud storage dependencies (`fsspec`, `s3fs`, `gcsfs`) are core dependencies in the base install.

Python 3.11 uses NumPy 2.4. Python 3.12 and 3.13 stay on NumPy 2.5 because TensorFlow 2.22 cannot import with NumPy 2.6 in the TensorFlow and full images. Python 3.14 and later use NumPy 2.6.

The `all-ci` extra installs native XGBoost 3.2 on Python 3.11 and 3.5 on later versions. The `numpy1` extra keeps its historical name for compatibility and uses the same NumPy version as the base install.

Standard CPython 3.11, 3.14 and 3.15 use the broad root test profile. Python 3.12 and 3.13 use the reduced profiles. See the [workflow matrix](../../.github/workflows/README.md) for native smoke tests.

The `h5` extra requires h5py 3.15+ on Python 3.14 and later. On Python 3.15, the locked h5py release has no wheels. The `all`, `all-ci` and `numpy1` bundles omit h5py there. Add `--extra h5` to `uv sync` with HDF5 development libraries and a C compiler installed. Some 7z and UBJSON dependencies also build from source.

Dill 0.4.1 cannot serialize functions on Python 3.15 because `code.co_lnotab` was removed. Use existing Dill fixtures to test scanning. Python 3.14 bytecode can resemble a truncated embedded pickle and produce S213 incomplete-analysis findings alongside dynamic-code findings. Keep nested inspection enabled for executable bytecode.

## Automated updates

[Dependabot](../../.github/dependabot.yml) checks the three uv projects, Cargo, npm and Docker weekly and GitHub Actions monthly. Enable Dependabot alerts and security updates separately in the repository settings. Security updates bypass the cooldowns for routine updates.

Review minor and major upgrades of NumPy, XGBoost, TensorFlow and the Docker Python images manually. Dependabot cannot set different limits for each Python marker or Dockerfile in the same directory. Check the markers in `pyproject.toml`, the `requirements-tensorflow.txt` pin, the image tags and the tests in `tests/test_dependency_lock.py` together. Refresh lockfiles manually when a full refresh is needed.

## TensorFlow SavedModel Scanning (No TensorFlow Required)

TensorFlow SavedModel scanning works **without installing TensorFlow** (~2 GB). We use vendored
protobuf stubs compiled from TensorFlow's `.proto` files.

**How it works:**

1. If TensorFlow is installed → use its native protos
2. If TensorFlow is NOT installed → use vendored protos from `modelaudit/protos/`

**What works without TensorFlow:**

- SavedModel structure analysis
- PyFunc/Lambda layer detection
- Dangerous operation scanning
- Keras metadata inspection

**What requires full TensorFlow:**

- Checkpoint reading (`tf.train.list_variables`, `tf.train.load_variable`)
- Weight distribution analysis on checkpoints

Most users don't need to install TensorFlow at all. When they do, the packaged
TensorFlow runtime extra is available on Python 3.11-3.12.

## Installation

```bash
# With pip (TensorFlow runtime extra installs on Python 3.11-3.12)
pip install "modelaudit[tensorflow,pytorch,h5]"

# With uv (development; TensorFlow runtime extra installs on Python 3.11-3.12)
uv sync --extra tensorflow --extra pytorch --extra h5

# Broad portable dependencies
uv sync --extra all

# Add TensorFlow runtime-dependent paths when needed on Python 3.11-3.12
uv sync --extra all --extra tensorflow
```

## Development Setup

```bash
# Clone and setup
git clone https://github.com/promptfoo/modelaudit.git
cd modelaudit

# Install with uv (recommended)
uv sync --extra all    # Broad optional dependencies, excluding TensorFlow/TensorRT
uv sync                # Basic dependencies only

# Or with pip
pip install -e ".[all]"    # Development mode with broad optional extras
pip install -e .           # Basic installation
```

## Environment Variables

- `JFROG_API_TOKEN` / `JFROG_ACCESS_TOKEN` - JFrog authentication
- `NO_COLOR` - Disable color output
- ModelAudit reads process environment variables directly; it does not implicitly load `.env` files from the working directory during scans.

## Vendored TensorFlow Protos (Maintainer Guide)

The vendored protos in `modelaudit/protos/tensorflow/` are compiled from TensorFlow's `.proto`
files. They enable SavedModel scanning without the full TensorFlow package.

### When to Update

Update protos when:

- TensorFlow releases a new major version with proto changes
- A new proto field is needed for security scanning
- Bug reports indicate proto incompatibility

### How to Update

```bash
# 1. Set the TensorFlow version
export TF_VERSION=2.18.0

# 2. Run the compilation script (requires protoc)
brew install protobuf  # macOS
./scripts/compile_tensorflow_protos.sh

# 3. Test the changes
python -c "
import modelaudit.protos
print(f'Protos available: {modelaudit.protos._check_vendored_protos()}')
print(f'Using vendored: {modelaudit.protos.is_using_vendored_protos()}')
"

# 4. Run end-to-end tests
python -m modelaudit tests/assets/samples/tensorflow/safe_savedmodel/
python -m modelaudit tests/assets/samples/tensorflow/malicious_pyfunc/

# 5. Commit the updated protos
git add modelaudit/protos/
git commit -m "chore: update vendored TensorFlow protos to v${TF_VERSION}"
```

### Files

| Path                                    | Purpose                                     |
| --------------------------------------- | ------------------------------------------- |
| `modelaudit/protos/__init__.py`         | Proto loading logic (TF native vs vendored) |
| `modelaudit/protos/tensorflow/`         | 59 vendored `*_pb2.py` files                |
| `modelaudit/utils/tensorflow_compat.py` | `tensor_proto_to_ndarray()` utility         |
| `scripts/compile_tensorflow_protos.sh`  | Proto compilation script                    |

### Proto Loading Strategy

```text
1. Import modelaudit.protos
2. Check if TensorFlow is installed
3. If YES → use TensorFlow's native protos (no sys.path changes)
4. If NO → add vendored protos to sys.path
5. Subsequent `from tensorflow.core...` imports resolve correctly
```

This avoids conflicts when TensorFlow is installed alongside modelaudit.
