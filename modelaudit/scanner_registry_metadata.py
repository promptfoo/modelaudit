"""Static scanner registry metadata shared by scanner loading and utility code."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any, NotRequired, TypedDict

TEKKEN_V7_FILENAMES = ("tekken.json", "v7.tekken.json")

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


# Functional syntax allows the required "class" key.
_ScannerDescriptor = TypedDict(
    "_ScannerDescriptor",
    {
        "class": str,
        "description": str,
        "extensions": list[str],
        "priority": int,
        "module": NotRequired[str],
        "version": NotRequired[str],
        "header_formats": NotRequired[list[str]],
        "content_routed_extensions": NotRequired[list[str]],
        "scanner_only_extensions": NotRequired[list[str]],
        "content_routed_filenames": NotRequired[list[str]],
        "content_routed_filename_prefixes": NotRequired[list[str]],
        "remote_excluded_extensions": NotRequired[list[str]],
        "dependencies": NotRequired[list[str]],
        "numpy_sensitive": NotRequired[bool],
    },
)


def _with_scanner_defaults(metadata: dict[str, _ScannerDescriptor]) -> dict[str, dict[str, Any]]:
    return {
        scanner_id: {
            "module": f"modelaudit.scanners.{scanner_id}_scanner",
            "dependencies": [],
            "numpy_sensitive": False,
            **info,
        }
        for scanner_id, info in metadata.items()
    }


SCANNER_REGISTRY_METADATA: dict[str, dict[str, Any]] = _with_scanner_defaults(
    {
        "pickle": {
            "class": "PickleScanner",
            "description": "Scans Python pickle files for suspicious code references",
            "extensions": [".pkl", ".pickle", ".dill", ".bin", ".pt", ".pth", ".ckpt"],
            "scanner_only_extensions": [".joblib"],
            "priority": 1,
        },
        "pytorch_binary": {
            "class": "PyTorchBinaryScanner",
            "description": "Scans PyTorch binary files",
            "extensions": [".bin"],
            "priority": 3,
        },
        "tf_savedmodel": {
            "class": "TensorFlowSavedModelScanner",
            "description": "Scans TensorFlow SavedModel for suspicious operations",
            "extensions": [".pb", ""],
            "header_formats": ["tensorflow_directory", "protobuf", "tf_savedmodel"],
            "priority": 4,
            "dependencies": ["tensorflow"],
            "numpy_sensitive": True,
        },
        "tf_metagraph": {
            "class": "TensorFlowMetaGraphScanner",
            "description": "Scans TensorFlow MetaGraph .meta files",
            "extensions": [".meta"],
            "header_formats": ["tf_metagraph"],
            "priority": 4,
        },
        "keras_zip": {
            "class": "KerasZipScanner",
            "description": "Scans ZIP-based Keras model files for suspicious configurations and Lambda layers",
            "extensions": [".keras"],
            "content_routed_extensions": [".zip"],
            "priority": 4,
        },
        "keras_h5": {
            "version": "1.1",
            "class": "KerasH5Scanner",
            "description": "Scans Keras H5 model files for suspicious layer configurations",
            "extensions": [".h5", ".hdf5", ".keras"],
            "content_routed_extensions": [""],
            "header_formats": ["hdf5", "keras"],
            "priority": 5,
            "dependencies": ["h5py"],
            "numpy_sensitive": True,
        },
        "onnx": {
            "version": "1.1",
            "class": "OnnxScanner",
            "description": "Scans ONNX model files",
            "extensions": [".onnx"],
            "priority": 6,
            "dependencies": ["onnx"],
            "numpy_sensitive": True,
        },
        "sentencepiece": {
            "class": "SentencePieceScanner",
            "description": "Validates SentencePiece tokenizer structure and vocabulary",
            "extensions": [],
            "content_routed_extensions": [".model", ".proto", ""],
            "priority": 6,
        },
        "tokenizer_privacy": {
            "version": "1.1",
            "class": "TokenizerPrivacyScanner",
            "description": "Checks tokenizer vocabularies and merges for privacy indicators",
            "extensions": [".vocab"],
            "content_routed_filenames": ["tokenizer.json", *TEKKEN_V7_FILENAMES],
            "scanner_only_extensions": [".json"],
            "content_routed_extensions": [".model", ".proto", ""],
            "priority": 100,
        },
        "protobuf_model_candidate": {
            "class": "ProtobufModelCandidateScanner",
            "description": "Tentatively analyzes bounded protobuf model candidates",
            "extensions": [],
            "header_formats": ["protobuf_model_candidate"],
            "priority": 6,
        },
        "coreml": {
            "class": "CoreMLScanner",
            "description": "Scans CoreML .mlmodel files",
            "extensions": [".mlmodel"],
            "priority": 7,
        },
        "openvino": {
            "class": "OpenVinoScanner",
            "description": "Scans OpenVINO IR model files",
            "extensions": [".xml"],
            "priority": 6,
        },
        "pytorch_zip": {
            "version": "1.2",
            "class": "PyTorchZipScanner",
            "description": "Scans PyTorch model files for suspicious code in embedded pickles",
            "extensions": [".pt", ".pth", ".ckpt", ".pkl", ".bin"],
            "priority": 2,
        },
        "executorch": {
            "class": "ExecuTorchScanner",
            "description": "Scans ExecuTorch mobile archives",
            "extensions": [".ptl", ".pte"],
            "priority": 6,
        },
        "gguf": {
            "class": "GgufScanner",
            "description": "Validates GGUF/GGML model file headers, metadata, and tensor integrity",
            "extensions": [".gguf", ".ggml", ".ggmf", ".ggjt", ".ggla", ".ggsa"],
            "header_formats": ["gguf", "ggml"],
            "priority": 7,
        },
        "joblib": {
            "class": "JoblibScanner",
            "description": "Scans joblib files by decompressing and analyzing embedded pickle",
            "extensions": [".joblib"],
            "priority": 8,
        },
        "r_serialized": {
            "class": "RSerializedScanner",
            "description": "Scans R serialized model files",
            "extensions": [".rds", ".rda", ".rdata"],
            "priority": 8,
        },
        "skops": {
            "class": "SkopsScanner",
            "description": "Scans skops files for CVE-2025-54412, CVE-2025-54413, CVE-2025-54886 vulnerabilities",
            "extensions": [".skops"],
            "content_routed_extensions": [".zip"],
            "priority": 8,
        },
        "numpy": {
            "class": "NumPyScanner",
            "description": "Scans NumPy array files",
            "extensions": [".npy"],
            "priority": 9,
        },
        "oci_layer": {
            "class": "OciLayerScanner",
            "description": "Scans OCI container layers",
            "extensions": [".manifest"],
            "priority": 10,
        },
        "text": {
            "class": "TextScanner",
            "description": "Scans ML-related text files",
            "extensions": [".txt", ".md", ".markdown", ".rst", ".env"],
            "content_routed_filenames": TEXT_CONTENT_ROUTED_FILENAMES,
            "priority": 0,
        },
        "manifest": {
            "class": "ManifestScanner",
            "description": "Scans model manifest files for blacklisted names and terms",
            "extensions": [
                ".json",
                ".yaml",
                ".yml",
                ".xml",
                ".toml",
                ".ini",
                ".cfg",
                ".config",
                ".manifest",
                ".model",
                ".metadata",
            ],
            "content_routed_filenames": [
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
            "priority": 12,
        },
        "pmml": {
            "class": "PmmlScanner",
            "description": "Scans PMML model files",
            "extensions": [".pmml"],
            "priority": 12,
        },
        "weight_distribution": {
            "version": "1.1",
            "class": "WeightDistributionScanner",
            "description": "Analyzes weight distributions for anomalies",
            "extensions": [
                ".pt",
                ".pth",
                ".h5",
                ".keras",
                ".hdf5",
                ".pb",
            ],
            "priority": 13,
            "dependencies": ["torch", "h5py", "tensorflow", "safetensors"],
            "numpy_sensitive": True,
        },
        "safetensors": {
            "class": "SafeTensorsScanner",
            "description": "Scans SafeTensors model files",
            "extensions": [".safetensors"],
            "priority": 14,
        },
        "flax_msgpack": {
            "class": "FlaxMsgpackScanner",
            "description": "Scans Flax/JAX msgpack checkpoint files with enhanced security analysis",
            "extensions": [".msgpack", ".flax", ".orbax", ".jax"],
            "header_formats": ["flax_msgpack"],
            "priority": 15,
            "dependencies": ["msgpack"],
        },
        "jax_checkpoint": {
            "class": "JaxCheckpointScanner",
            "description": "Scans JAX checkpoint files in various serialization formats",
            "extensions": [".ckpt", ".checkpoint", ".orbax-checkpoint", ".pickle", ""],
            "content_routed_extensions": [".json"],
            "content_routed_filenames": ["metadata.json", "orbax_checkpoint_metadata.json"],
            "header_formats": ["jax_checkpoint"],
            "priority": 11,
        },
        "tflite": {
            "class": "TFLiteScanner",
            "description": "Scans TensorFlow Lite model files",
            "extensions": [".tflite"],
            "priority": 2,
            "dependencies": ["tflite"],
            "numpy_sensitive": True,
        },
        "tensorrt": {
            "class": "TensorRTScanner",
            "description": "Scans TensorRT engine files",
            "extensions": [".engine", ".plan", ".trt"],
            "priority": 17,
        },
        "paddle": {
            "class": "PaddleScanner",
            "description": "Scans PaddlePaddle model files",
            "extensions": [".pdmodel", ".pdiparams"],
            "priority": 18,
            "dependencies": ["paddlepaddle"],
            "numpy_sensitive": True,
        },
        "cntk": {
            "class": "CntkScanner",
            "description": "Scans CNTK .dnn/.cmf model artifacts",
            "extensions": [".dnn", ".cmf"],
            "priority": 18,
        },
        "rknn": {
            "class": "RknnScanner",
            "description": "Scans Rockchip RKNN model files",
            "extensions": [".rknn"],
            "priority": 19,
        },
        "torch7": {
            "class": "Torch7Scanner",
            "description": "Scans legacy Torch7 serialized model files",
            "extensions": [".t7", ".th", ".net"],
            "priority": 19,
        },
        "tar": {
            "class": "TarScanner",
            "description": "Scans TAR archive files and their contents recursively",
            "extensions": [".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz"],
            "priority": 98,
        },
        "jinja2_template": {
            "version": "1.1",
            "class": "Jinja2TemplateScanner",
            "description": "Scans for Jinja2 template injection vulnerabilities in ML models",
            "extensions": [".gguf", ".json", ".yaml", ".yml", ".jinja", ".j2", ".template"],
            "priority": 14,
            "dependencies": ["jinja2", "gguf"],
        },
        "metadata": {
            "class": "MetadataScanner",
            "description": "Scans model documentation files for security issues",
            "extensions": [".md", ".markdown", ".rst", ".txt", ".yml", ".yaml"],
            "content_routed_filenames": ["readme", "model_card"],
            "priority": 1,
        },
        "sevenzip": {
            "class": "SevenZipScanner",
            "description": "Scans 7-Zip archive files",
            "extensions": [".7z"],
            "priority": 97,
            "dependencies": ["py7zr"],
        },
        "lightgbm": {
            "class": "LightGBMScanner",
            "description": "Scans native LightGBM model files",
            "extensions": [".model", ".txt", ".lgb", ".lightgbm"],
            "priority": 6,
        },
        "llamafile": {
            "class": "LlamafileScanner",
            "description": "Scans Llamafile executable model artifacts",
            "extensions": [".llamafile", ".exe", ""],
            "priority": 6,
        },
        "xgboost": {
            "class": "XGBoostScanner",
            "description": "Scans XGBoost model files for security vulnerabilities",
            "extensions": [".bst", ".model", ".json", ".ubj", ""],
            # Extensionless UBJSON is identified by bounded local content inspection;
            # do not make selected remote scans download every extensionless object.
            "remote_excluded_extensions": [""],
            "priority": 7,
            "dependencies": ["ubjson"],
        },
        "mxnet": {
            "class": "MXNetScanner",
            "description": "Scans MXNet symbol/params model artifacts",
            "extensions": [".json", ".params"],
            "priority": 8,
        },
        "catboost": {
            "class": "CatBoostScanner",
            "description": "Scans CatBoost .cbm model files for suspicious metadata indicators",
            "extensions": [".cbm"],
            "priority": 8,
        },
        "nemo": {
            "version": "1.1",
            "class": "NemoScanner",
            "description": "Scans NVIDIA NeMo model files for Hydra _target_ injection",
            "extensions": [".nemo"],
            "priority": 14,
        },
        "torchserve_mar": {
            "class": "TorchServeMarScanner",
            "description": "Scans TorchServe .mar model archive files",
            "extensions": [".mar"],
            "priority": 96,
        },
        "compressed": {
            "class": "CompressedScanner",
            "description": "Scans standalone compressed wrappers and routes inner payloads to existing scanners",
            "extensions": [".gz", ".bz2", ".xz", ".lz4", ".zlib"],
            "header_formats": ["gzip", "bzip2", "xz", "lz4", "zlib"],
            "priority": 95,
        },
        "rar": {
            "class": "RarScanner",
            "description": "Fails closed on RAR archives because RAR extraction is unsupported",
            "extensions": [".rar"],
            "header_formats": ["rar"],
            "priority": 96,
        },
        "zip": {
            "class": "ZipScanner",
            "description": "Scans ZIP archive files",
            "extensions": [".zip", ".npz", ".mar"],
            "priority": 99,
        },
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
