"""Hub selection should use the scanner registry without loading scanner implementations."""

from modelaudit.utils.sources.huggingface import _select_streamable_hf_files
from tests.helpers.processes import assert_scanners_absent_in_subprocess as _assert_scanners_absent_in_subprocess


def test_default_streaming_selects_registered_models_and_sidecars() -> None:
    suffixes = [
        "bin",
        "pt",
        "pth",
        "pkl",
        "safetensors",
        "onnx",
        "h5",
        "keras",
        "GGUF",
        "ggml",
        "ggjt",
        "ggla",
        "ggmf",
        "ggsa",
        "flax",
        "jax",
        "orbax",
        "msgpack",
        "npy",
        "npz",
        "pb",
        "tflite",
        "pdmodel",
        "pdiparams",
        "pte",
        "ptl",
        "pmml",
        "joblib",
        "dill",
        "json",
        "yaml",
        "yml",
        "txt",
        "md",
        "markdown",
        "rst",
        "zip",
        "tar",
        "tar.gz",
        "tgz",
        "7z",
    ]
    expected = [f"nested/model.{suffix}" for suffix in suffixes]
    selection = _select_streamable_hf_files(
        "test/model", [".gitattributes", *expected, expected[0]], "a" * 40, allow_content_probes=False
    )

    assert selection.filenames == expected


def test_get_model_extensions_does_not_import_scanners_package() -> None:
    """The model-extension helper should read leaf metadata without importing scanners."""
    _assert_scanners_absent_in_subprocess(
        "import sys; "
        "from modelaudit.utils.model_extensions import get_all_scannable_extensions; "
        "get_all_scannable_extensions(); "
        "print('modelaudit.scanners' in sys.modules)"
    )
