"""Static scanner registry metadata shared by scanner loading and utility code."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any, TypedDict, Unpack

TOKENIZER_VOCABULARY_CONTENT_FILENAMES = [
    "tokenizer-vocab.txt",
    "tokenizer.txt",
    "tokenizer_vocab.txt",
    "tokens.txt",
    "vocab.txt",
    "vocabulary.txt",
]

TEXT_CONTENT_ROUTED_FILENAMES = [
    "readme",
    "model_card",
    "requirements.txt",
    ".env",
    *TOKENIZER_VOCABULARY_CONTENT_FILENAMES,
    "merges.txt",
    "labels.txt",
    "classes.txt",
]

# Extension-only format detection is intentionally narrower than scanner routing:
# generic config/text extensions are routed by scanner descriptors and content
# gates, but they are not authoritative enough for magic-vs-extension validation.
EXTENSION_FORMAT_MAP: dict[str, str] = {
    ".7z": "sevenzip",
    ".bin": "pytorch_binary",
    ".bz2": "compressed",
    ".cbm": "catboost",
    ".ckpt": "pickle",
    ".cmf": "cntk",
    ".dill": "pickle",
    ".dnn": "cntk",
    ".engine": "tensorrt",
    ".ggjt": "ggml",
    ".ggla": "ggml",
    ".ggmf": "ggml",
    ".ggml": "ggml",
    ".ggsa": "ggml",
    ".gguf": "gguf",
    ".gz": "compressed",
    ".h5": "hdf5",
    ".hdf5": "hdf5",
    ".keras": "keras",
    ".lgb": "lightgbm",
    ".lightgbm": "lightgbm",
    ".llamafile": "llamafile",
    ".lz4": "compressed",
    ".mar": "torchserve_mar",
    ".meta": "tf_metagraph",
    ".mlmodel": "coreml",
    ".msgpack": "flax_msgpack",
    ".nemo": "nemo",
    ".net": "torch7",
    ".npy": "numpy",
    ".npz": "numpy",
    ".onnx": "onnx",
    ".params": "mxnet",
    ".pb": "protobuf",
    ".pdiparams": "paddle",
    ".pdmodel": "paddle",
    ".pickle": "pickle",
    ".pkl": "pickle",
    ".plan": "tensorrt",
    ".pmml": "pmml",
    ".pt": "pickle",
    ".pte": "executorch",
    ".pth": "pickle",
    ".ptl": "executorch",
    ".rda": "r_serialized",
    ".rdata": "r_serialized",
    ".rds": "r_serialized",
    ".rar": "rar",
    ".rknn": "rknn",
    ".safetensors": "safetensors",
    ".skops": "skops",
    ".tar": "tar",
    ".tar.bz2": "tar",
    ".tar.gz": "tar",
    ".tar.xz": "tar",
    ".tbz2": "tar",
    ".tflite": "tflite",
    ".tgz": "tar",
    ".th": "torch7",
    ".trt": "tensorrt",
    ".t7": "torch7",
    ".txz": "tar",
    ".xml": "openvino",
    ".xz": "compressed",
    ".zlib": "compressed",
    ".zip": "zip",
}


def _with_scanner_defaults(metadata: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    for scanner_id, scanner_info in metadata.items():
        scanner_info = {"module": f"modelaudit.scanners.{scanner_id}_scanner", **scanner_info}
        scanner_info.setdefault("dependencies", [])
        scanner_info.setdefault("numpy_sensitive", False)
        metadata[scanner_id] = scanner_info
    return metadata


class _ScannerOptions(TypedDict, total=False):
    module: str
    version: str
    header_formats: list[str]
    content_routed_extensions: list[str]
    scanner_only_extensions: list[str]
    content_routed_filenames: list[str]
    content_routed_filename_prefixes: list[str]
    remote_excluded_extensions: list[str]
    dependencies: list[str]
    numpy_sensitive: bool


def _scanner(
    class_name: str, extensions: list[str], description: str, *, priority: int, **options: Unpack[_ScannerOptions]
) -> dict[str, Any]:
    """Require a class, direct routes, description and priority for each descriptor."""
    return {"class": class_name, "description": description, "extensions": extensions, "priority": priority, **options}


SCANNER_REGISTRY_METADATA: dict[str, dict[str, Any]] = _with_scanner_defaults(
    {
        "pickle": _scanner(
            "PickleScanner",
            [".pkl", ".pickle", ".dill", ".bin", ".pt", ".pth", ".ckpt"],
            "Scans Python pickle files for suspicious code references",
            priority=1,
            scanner_only_extensions=[".joblib"],
        ),
        "pytorch_binary": _scanner("PyTorchBinaryScanner", [".bin"], "Scans PyTorch binary files", priority=3),
        "tf_savedmodel": _scanner(
            "TensorFlowSavedModelScanner",
            [".pb", ""],
            "Scans TensorFlow SavedModel for suspicious operations",
            priority=4,
            header_formats=["tensorflow_directory", "protobuf", "tf_savedmodel"],
            dependencies=["tensorflow"],
            numpy_sensitive=True,
        ),
        "tf_metagraph": _scanner(
            "TensorFlowMetaGraphScanner",
            [".meta"],
            "Scans TensorFlow MetaGraph .meta files",
            priority=4,
            header_formats=["tf_metagraph"],
        ),
        "keras_zip": _scanner(
            "KerasZipScanner",
            [".keras"],
            "Scans ZIP-based Keras model files for suspicious configurations and Lambda layers",
            priority=4,
            content_routed_extensions=[".zip"],
        ),
        "keras_h5": _scanner(
            "KerasH5Scanner",
            [".h5", ".hdf5", ".keras"],
            "Scans Keras H5 model files for suspicious layer configurations",
            priority=5,
            content_routed_extensions=[""],
            header_formats=["hdf5", "keras"],
            dependencies=["h5py"],
            numpy_sensitive=True,
        ),
        "onnx": _scanner(
            "OnnxScanner",
            [".onnx"],
            "Scans ONNX model files",
            priority=6,
            version="1.1",
            dependencies=["onnx"],
            numpy_sensitive=True,
        ),
        "sentencepiece": _scanner(
            "SentencePieceScanner",
            [],
            "Validates SentencePiece tokenizer structure and vocabulary",
            priority=6,
            content_routed_extensions=[".model", ".proto", ""],
        ),
        "tokenizer_privacy": _scanner(
            "TokenizerPrivacyScanner",
            [".vocab"],
            "Checks tokenizer vocabularies and merges for privacy indicators",
            priority=100,
            content_routed_filenames=["tokenizer.json"],
            scanner_only_extensions=[".json"],
            content_routed_extensions=[".model", ".proto", ""],
        ),
        "protobuf_model_candidate": _scanner(
            "ProtobufModelCandidateScanner",
            [],
            "Tentatively analyzes bounded protobuf model candidates",
            priority=6,
            header_formats=["protobuf_model_candidate"],
        ),
        "coreml": _scanner("CoreMLScanner", [".mlmodel"], "Scans CoreML .mlmodel files", priority=7),
        "openvino": _scanner("OpenVinoScanner", [".xml"], "Scans OpenVINO IR model files", priority=6),
        "pytorch_zip": _scanner(
            "PyTorchZipScanner",
            [".pt", ".pth", ".ckpt", ".pkl", ".bin"],
            "Scans PyTorch model files for suspicious code in embedded pickles",
            priority=2,
            version="1.2",
        ),
        "executorch": _scanner("ExecuTorchScanner", [".ptl", ".pte"], "Scans ExecuTorch mobile archives", priority=6),
        "gguf": _scanner(
            "GgufScanner",
            [".gguf", ".ggml", ".ggmf", ".ggjt", ".ggla", ".ggsa"],
            "Validates GGUF/GGML model file headers, metadata, and tensor integrity",
            priority=7,
            header_formats=["gguf", "ggml"],
        ),
        "joblib": _scanner(
            "JoblibScanner",
            [".joblib"],
            "Scans joblib files by decompressing and analyzing embedded pickle",
            priority=8,
        ),
        "r_serialized": _scanner(
            "RSerializedScanner", [".rds", ".rda", ".rdata"], "Scans R serialized model files", priority=8
        ),
        "skops": _scanner(
            "SkopsScanner",
            [".skops"],
            "Scans skops files for CVE-2025-54412, CVE-2025-54413, CVE-2025-54886 vulnerabilities",
            priority=8,
            content_routed_extensions=[".zip"],
        ),
        "numpy": _scanner("NumPyScanner", [".npy"], "Scans NumPy array files", priority=9),
        "oci_layer": _scanner("OciLayerScanner", [".manifest"], "Scans OCI container layers", priority=10),
        "text": _scanner(
            "TextScanner",
            [".txt", ".md", ".markdown", ".rst", ".env"],
            "Scans ML-related text files",
            priority=0,
            content_routed_filenames=TEXT_CONTENT_ROUTED_FILENAMES,
        ),
        "manifest": _scanner(
            "ManifestScanner",
            [".json", ".yaml", ".yml", ".xml", ".toml", ".ini", ".cfg", ".config", ".manifest", ".model", ".metadata"],
            "Scans model manifest files for blacklisted names and terms",
            priority=12,
            content_routed_filenames=[
                "config.json",
                "model.json",
                "params.json",
                "hyperparams.yaml",
                "training_args.json",
                "dataset_info.json",
                "environment.yml",
                "conda.yaml",
                "requirements.txt",
                "metadata.json",
                "index.json",
                "model_config.json",
            ],
        ),
        "pmml": _scanner("PmmlScanner", [".pmml"], "Scans PMML model files", priority=12),
        "weight_distribution": _scanner(
            "WeightDistributionScanner",
            [".pt", ".pth", ".h5", ".keras", ".hdf5", ".pb"],
            "Analyzes weight distributions for anomalies",
            priority=13,
            dependencies=["torch", "h5py", "tensorflow", "safetensors"],
            numpy_sensitive=True,
        ),
        "safetensors": _scanner("SafeTensorsScanner", [".safetensors"], "Scans SafeTensors model files", priority=14),
        "flax_msgpack": _scanner(
            "FlaxMsgpackScanner",
            [".msgpack", ".flax", ".orbax", ".jax"],
            "Scans Flax/JAX msgpack checkpoint files with enhanced security analysis",
            priority=15,
            header_formats=["flax_msgpack"],
            dependencies=["msgpack"],
        ),
        "jax_checkpoint": _scanner(
            "JaxCheckpointScanner",
            [".ckpt", ".checkpoint", ".orbax-checkpoint", ".pickle", ""],
            "Scans JAX checkpoint files in various serialization formats",
            priority=11,
            content_routed_extensions=[".json"],
            content_routed_filenames=["metadata.json", "orbax_checkpoint_metadata.json"],
            header_formats=["jax_checkpoint"],
        ),
        "tflite": _scanner(
            "TFLiteScanner",
            [".tflite"],
            "Scans TensorFlow Lite model files",
            priority=2,
            dependencies=["tflite"],
            numpy_sensitive=True,
        ),
        "tensorrt": _scanner(
            "TensorRTScanner", [".engine", ".plan", ".trt"], "Scans TensorRT engine files", priority=17
        ),
        "paddle": _scanner(
            "PaddleScanner",
            [".pdmodel", ".pdiparams"],
            "Scans PaddlePaddle model files",
            priority=18,
            dependencies=["paddlepaddle"],
            numpy_sensitive=True,
        ),
        "cntk": _scanner("CntkScanner", [".dnn", ".cmf"], "Scans CNTK .dnn/.cmf model artifacts", priority=18),
        "rknn": _scanner("RknnScanner", [".rknn"], "Scans Rockchip RKNN model files", priority=19),
        "torch7": _scanner(
            "Torch7Scanner", [".t7", ".th", ".net"], "Scans legacy Torch7 serialized model files", priority=19
        ),
        "tar": _scanner(
            "TarScanner",
            [".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz"],
            "Scans TAR archive files and their contents recursively",
            priority=98,
        ),
        "jinja2_template": _scanner(
            "Jinja2TemplateScanner",
            [".gguf", ".json", ".yaml", ".yml", ".jinja", ".j2", ".template"],
            "Scans for Jinja2 template injection vulnerabilities in ML models",
            priority=14,
            dependencies=["jinja2", "gguf"],
        ),
        "metadata": _scanner(
            "MetadataScanner",
            [".md", ".markdown", ".rst", ".txt", ".yml", ".yaml"],
            "Scans model documentation files for security issues",
            priority=1,
            content_routed_filenames=["readme", "model_card"],
        ),
        "sevenzip": _scanner(
            "SevenZipScanner", [".7z"], "Scans 7-Zip archive files", priority=97, dependencies=["py7zr"]
        ),
        "lightgbm": _scanner(
            "LightGBMScanner", [".model", ".txt", ".lgb", ".lightgbm"], "Scans native LightGBM model files", priority=6
        ),
        "llamafile": _scanner(
            "LlamafileScanner", [".llamafile", ".exe", ""], "Scans Llamafile executable model artifacts", priority=6
        ),
        "xgboost": _scanner(
            "XGBoostScanner",
            [".bst", ".model", ".json", ".ubj", ""],
            "Scans XGBoost model files for security vulnerabilities",
            priority=7,
            # Allow local UBJSON inspection without downloading all extensionless objects.
            remote_excluded_extensions=[""],
            dependencies=["xgboost", "ubjson"],
            numpy_sensitive=True,
        ),
        "mxnet": _scanner(
            "MXNetScanner", [".json", ".params"], "Scans MXNet symbol/params model artifacts", priority=8
        ),
        "catboost": _scanner(
            "CatBoostScanner",
            [".cbm"],
            "Scans CatBoost .cbm model files for suspicious metadata indicators",
            priority=8,
        ),
        "nemo": _scanner(
            "NemoScanner", [".nemo"], "Scans NVIDIA NeMo model files for Hydra _target_ injection", priority=14
        ),
        "torchserve_mar": _scanner(
            "TorchServeMarScanner", [".mar"], "Scans TorchServe .mar model archive files", priority=96
        ),
        "compressed": _scanner(
            "CompressedScanner",
            [".gz", ".bz2", ".xz", ".lz4", ".zlib"],
            "Scans standalone compressed wrappers and routes inner payloads to existing scanners",
            priority=95,
            header_formats=["gzip", "bzip2", "xz", "lz4", "zlib"],
        ),
        "rar": _scanner(
            "RarScanner",
            [".rar"],
            "Fails closed on RAR archives because RAR extraction is unsupported",
            priority=96,
            header_formats=["rar"],
        ),
        "zip": _scanner("ZipScanner", [".zip", ".npz", ".mar"], "Scans ZIP archive files", priority=99),
    }
)


def get_scanner_registry_metadata() -> dict[str, dict[str, Any]]:
    """Return a mutable copy of the static scanner registry metadata."""
    # Lists are the only mutable fields in a descriptor.
    return {
        name: {key: value.copy() if isinstance(value, list) else value for key, value in info.items()}
        for name, info in SCANNER_REGISTRY_METADATA.items()
    }


def declared_extensions(info: dict[str, Any]) -> Iterator[str]:
    """Yield all catalog extensions, including the empty suffix for extensionless files."""
    for key in ("extensions", "content_routed_extensions", "scanner_only_extensions"):
        for extension in info.get(key, ()):
            yield str(extension)


def get_registered_scanner_extensions() -> set[str]:
    """Return every non-empty scanner-declared extension from descriptor metadata."""
    return {ext.lower() for info in SCANNER_REGISTRY_METADATA.values() for ext in declared_extensions(info) if ext}


def get_extension_format_map() -> dict[str, str]:
    """Return extension-only format policy after checking descriptor coverage."""
    registered_extensions = get_registered_scanner_extensions()
    missing_extensions = set(EXTENSION_FORMAT_MAP) - registered_extensions
    if missing_extensions:
        formatted = ", ".join(sorted(missing_extensions))
        raise RuntimeError(f"Extension format map contains unregistered extensions: {formatted}")

    return dict(EXTENSION_FORMAT_MAP)
