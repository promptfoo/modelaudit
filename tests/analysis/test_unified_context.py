from pathlib import Path
from typing import cast

import pytest

from modelaudit.analysis.unified_context import LayerPattern, ModelArchitecture, TensorInfo, UnifiedMLContext


@pytest.fixture
def basic_context() -> UnifiedMLContext:
    return UnifiedMLContext(file_path=Path("model.pt"), file_size=1024, file_type="pytorch")


def test_severity_uses_only_matching_adjustments(basic_context: UnifiedMLContext) -> None:
    context = basic_context
    context.confidence_adjustments = {"pytorch_eval": 0.5, "transformer_eval": 0.3}
    assert context.get_adjusted_severity(1, "eval") == 1
    context.primary_framework = "pytorch"
    assert context.get_adjusted_severity(1, "eval") == 0.5
    context.architecture = ModelArchitecture.TRANSFORMER
    assert context.get_adjusted_severity(1, "eval") == pytest.approx(0.35)
    assert context.get_adjusted_severity(1, "exec") == 1
    context.float_pattern_ratio = 0.9
    assert context.get_adjusted_severity(1, "exec") == 1
    context.has_weight_structure = True
    assert context.get_adjusted_severity(1, "exec") == 0.5
    context.float_pattern_ratio = 0.8
    assert context.get_adjusted_severity(1, "exec") == 1


def test_safe_patterns_are_scoped_to_framework_or_architecture_and_use(basic_context: UnifiedMLContext) -> None:
    context = basic_context
    context.safe_patterns_found = {"pytorch:model_loading:eval", "transformer:attention:softmax"}
    assert not context.is_known_safe_pattern("eval", "model_loading")
    context.primary_framework = "pytorch"
    context.architecture = ModelArchitecture.TRANSFORMER
    assert context.is_known_safe_pattern("eval", "model_loading")
    assert context.is_known_safe_pattern("softmax", "attention")
    assert not context.is_known_safe_pattern("eval", "attention")
    context.primary_framework = "tensorflow"
    assert not context.is_known_safe_pattern("eval", "model_loading")


def test_tensor_totals_and_statistics_accumulate_across_layers(basic_context: UnifiedMLContext) -> None:
    context = basic_context
    layers = [
        TensorInfo("weight", (10, 10), "float32", 100, statistics={"mean": 0.0, "std": 0.02}),
        TensorInfo("bias", (10,), "float32", 10, statistics={"mean": 0.5}),
        TensorInfo("scale", (1,), "float32", 1),
    ]
    for layer in layers:
        context.add_tensor_info(layer)
    assert context.tensors == layers
    assert context.total_parameters == 111
    assert context.weight_statistics == {"mean": [0.0, 0.5], "std": [0.02]}


@pytest.mark.parametrize(
    ("layers", "architecture", "confidence"),
    [
        (["attention", "attention"], ModelArchitecture.UNKNOWN, 0.0),
        (["multi_head_attention", "position_embedding"], ModelArchitecture.TRANSFORMER, 1.0),
        (["conv2d", "batch_norm", "maxpool2d"], ModelArchitecture.CNN, 1.0),
        (["BertAttention", "position_embedding"], ModelArchitecture.BERT_LIKE, 0.9),
        (["GPTAttention", "position_embedding"], ModelArchitecture.GPT_LIKE, 0.9),
    ],
)
def test_layer_evidence_selects_specific_architecture(
    basic_context: UnifiedMLContext, layers: list[str], architecture: ModelArchitecture, confidence: float
) -> None:
    basic_context.layer_patterns = [LayerPattern(layer, [], []) for layer in layers]
    basic_context.analyze_architecture_patterns()
    assert basic_context.architecture is architecture
    assert basic_context.architecture_confidence == confidence


def test_risk_score_combines_mitigations_before_capping(basic_context: UnifiedMLContext) -> None:
    context = basic_context
    assert context.calculate_risk_score() == 0
    context.risk_factors = {"dangerous_import": 0.5, "suspicious_pattern": 0.3}
    assert context.calculate_risk_score() == 0.8
    context.risk_factors["pickle_usage"] = 0.7
    assert context.calculate_risk_score() == 1
    context.has_weight_structure = True
    context.layer_patterns = [LayerPattern("BertSelfAttention", [], [])]
    context.analyze_architecture_patterns()
    assert context.calculate_risk_score() == pytest.approx(1.5 * 0.7 * 0.8)
    context.primary_framework = "pytorch"
    assert context.calculate_risk_score() == pytest.approx(1.5 * 0.7 * 0.8 * 0.9)


def test_analyze_architecture_reuses_lowered_layer_types(basic_context: UnifiedMLContext) -> None:
    """Architecture detection should normalize each layer type once."""

    class CountingLayerType:
        str_calls = 0

        def __str__(self) -> str:
            type(self).str_calls += 1
            return "custom_layer"

    basic_context.layer_patterns = [
        LayerPattern(
            layer_type=cast(str, CountingLayerType()),
            parameter_names=[],
            activation_functions=[],
        )
    ]

    basic_context.analyze_architecture_patterns()

    assert CountingLayerType.str_calls == 1
