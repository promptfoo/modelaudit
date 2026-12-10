import pytest

from modelaudit.analysis.framework_patterns import FrameworkKnowledgeBase, FrameworkType


def test_framework_operations_and_eval_near_matches() -> None:
    kb = FrameworkKnowledgeBase()
    for operation in ("torch.load", "model.eval()", "eval_metrics", '"""This uses eval() for testing"""'):
        assert kb.is_pattern_safe_in_framework(operation, FrameworkType.PYTORCH, {})[0], operation
    safe, reason = kb.is_pattern_safe_in_framework("torch.save", FrameworkType.PYTORCH, {})
    assert safe and "safe operation" in reason.lower()
    assert kb.is_pattern_safe_in_framework("tf.saved_model.load", FrameworkType.TENSORFLOW, {})[0]
    assert not kb.is_pattern_safe_in_framework("eval(code)", FrameworkType.PYTORCH, {})[0]
    safe, reason = kb.is_pattern_safe_in_framework("torch.load", FrameworkType.MXNET, {})
    assert not safe and "Unknown framework" in reason


def test_lambda_safety_depends_on_layer_context_and_body() -> None:
    kb = FrameworkKnowledgeBase()
    for body in ("lambda x: x * 0.5", "lambda x: F.relu(x)", "lambda x: x.squeeze()"):
        context = {"custom_layer": True, "lambda_code": body}
        assert kb.is_pattern_safe_in_framework("Lambda", FrameworkType.KERAS, context)[0], body
    assert not kb.is_pattern_safe_in_framework("Lambda", FrameworkType.KERAS, {"custom_layer": True})[0]
    assert not kb.is_pattern_safe_in_framework("Lambda", FrameworkType.KERAS, {"lambda_code": "lambda x: x * 0.5"})[0]
    assert not kb.is_pattern_safe_in_framework(
        "Lambda", FrameworkType.KERAS, {"custom_layer": True, "lambda_code": "lambda x: eval(x)"}
    )[0]


@pytest.mark.parametrize(
    ("imports", "framework"),
    [
        (["import torch", "from torch import nn"], FrameworkType.PYTORCH),
        (["import tensorflow as tf", "from keras import layers"], FrameworkType.TENSORFLOW),
        (["from sklearn.ensemble import RandomForestClassifier", "import joblib"], FrameworkType.SKLEARN),
        (["import jax", "import flax"], FrameworkType.JAX),
        (["import xgboost as xgb"], FrameworkType.XGBOOST),
        (["import lightgbm as lgb"], FrameworkType.LIGHTGBM),
        (["import torch", "import jax", "import flax"], FrameworkType.JAX),
        (["import json", "import os"], None),
        ([], None),
    ],
)
def test_imports_select_best_supported_framework(imports: list[str], framework: FrameworkType | None) -> None:
    assert FrameworkKnowledgeBase().get_framework_from_imports(imports) == framework


@pytest.mark.parametrize(
    ("operation", "framework", "alternative"),
    [
        ("eval(code)", FrameworkType.PYTORCH, "torch.jit"),
        ("eval(code)", FrameworkType.TENSORFLOW, "tf.function"),
        ("pickle.load", FrameworkType.PYTORCH, "torch.load"),
        ("pickle.load", FrameworkType.SKLEARN, "joblib"),
        ("__reduce__", FrameworkType.PYTORCH, "state_dict"),
        ("unknown_pattern", FrameworkType.PYTORCH, "framework-specific"),
    ],
)
def test_alternatives_match_framework(operation: str, framework: FrameworkType, alternative: str) -> None:
    suggestions = FrameworkKnowledgeBase().get_safe_alternatives(operation, framework)
    assert any(alternative in suggestion.lower() for suggestion in suggestions)


def test_only_matching_framework_operations_are_skipped() -> None:
    kb = FrameworkKnowledgeBase()
    assert kb.should_skip_pattern_for_framework("model.eval()", FrameworkType.PYTORCH, {})
    assert kb.should_skip_pattern_for_framework("tf.function", FrameworkType.TENSORFLOW, {})
    assert kb.should_skip_pattern_for_framework("joblib.load", FrameworkType.SKLEARN, {})
    assert not kb.should_skip_pattern_for_framework("os.system", FrameworkType.PYTORCH, {})
    assert not kb.should_skip_pattern_for_framework("model.eval()", FrameworkType.MXNET, {})


@pytest.mark.parametrize(
    ("operation", "filename"),
    [("eval", "test_model.py"), ("exec", "samples/eval_bucket/payload.py")],
)
def test_attacker_controlled_path_does_not_skip(operation: str, filename: str) -> None:
    kb = FrameworkKnowledgeBase()
    assert not kb.should_skip_pattern_for_framework(operation, FrameworkType.PYTORCH, {"filename": filename})
