import pytest

from modelaudit.analysis.ml_context_analyzer import MLContextAnalyzer, MLFramework, OperationRisk


@pytest.mark.parametrize(
    ("call", "stack", "file", "framework"),
    [
        (
            "torch.load('pytorch_model.bin')",
            ["transformers.modeling_utils", "torch.nn.Module", "state_dict", "PreTrainedModel"],
            "model.pth",
            MLFramework.PYTORCH,
        ),
        (
            "tf.saved_model.load('/model/path')",
            ["tensorflow.saved_model.loader_impl", "tf.Graph", "tf.Session"],
            "saved_model.pb",
            MLFramework.TENSORFLOW,
        ),
        (
            "joblib.load('model.pkl')",
            ["sklearn.ensemble", "RandomForestClassifier", "fit", "predict"],
            "model.pkl",
            MLFramework.SKLEARN,
        ),
    ],
)
def test_framework_loaders_reduce_risk(call: str, stack: list[str], file: str, framework: MLFramework) -> None:
    analyzer = MLContextAnalyzer()
    result = analyzer.analyze_context(call, stack, file)
    assert result.framework is framework
    assert result.operation is not None
    assert result.operation.operation_type == "model_loading"
    assert result.operation.risk_level is OperationRisk.SAFE
    assert result.confidence > 0.7
    assert result.risk_adjustment < 0.3
    assert framework.value in result.explanation.lower()
    assert "legitimate" in result.explanation.lower()
    assert analyzer.is_ml_context(call, stack)


def test_framework_keywords_boost_confidence_for_same_operation() -> None:
    analyzer = MLContextAnalyzer()
    unadorned = analyzer.analyze_context("torch.load", [])
    contextual = analyzer.analyze_context("torch.load", ["model", "optimizer", "loss", "train"])
    assert contextual.confidence > unadorned.confidence
    assert contextual.risk_adjustment < unadorned.risk_adjustment


@pytest.mark.parametrize("call", ["torch.jit.compile", "importlib.import_module('torch.cuda')"])
def test_suspicious_operations_keep_elevated_risk(call: str) -> None:
    result = MLContextAnalyzer().analyze_context(call, ["torch", "model"])
    assert result.operation is not None
    assert result.operation.risk_level is OperationRisk.SUSPICIOUS
    assert 0.3 < result.risk_adjustment < 0.7


def test_disguised_system_calls_keep_full_risk() -> None:
    analyzer = MLContextAnalyzer()
    for call in ("os.system('malicious')", "subprocess.call(['malicious', 'command'])", "eval('dangerous code')"):
        result = analyzer.analyze_context(call, ["torch", "model"], "malicious.py")
        assert result.framework is MLFramework.UNKNOWN, call
        assert result.confidence == 0
        assert result.risk_adjustment == 1
        assert "does not appear to be" in result.explanation
        assert not analyzer.is_ml_context(call, ["torch", "model"])
    # Even a recognized stack must leave an unrelated system call at full risk.
    result = analyzer.analyze_context("os.system", ["torch.nn.Module"])
    assert result.framework is MLFramework.PYTORCH
    assert result.operation is None
    assert result.risk_adjustment == 1


@pytest.mark.parametrize(
    ("framework", "calls"),
    [
        (MLFramework.PYTORCH, ["torch.nn.Linear", "torch.optim.Adam", "model.state_dict()", "OrderedDict"]),
        (MLFramework.TENSORFLOW, ["tf.keras.Model", "tensorflow.saved_model", "saved_model.load"]),
        (MLFramework.SKLEARN, ["sklearn.ensemble.RandomForest", "model.fit(X, y)", "model.predict()", "joblib.load"]),
        (MLFramework.NUMPY, ["numpy.array", "np.ndarray"]),
    ],
)
def test_framework_aliases(framework: MLFramework, calls: list[str]) -> None:
    analyzer = MLContextAnalyzer()
    for call in calls:
        assert analyzer.analyze_context(call, [call]).framework is framework, call


def test_torch_operations_receive_low_risk() -> None:
    analyzer = MLContextAnalyzer()
    for call in (
        "torch.load('model.pth', map_location='cpu')",
        "torch.nn.Module()",
        "model.load_state_dict(checkpoint)",
        "torch.tensor([1, 2, 3])",
    ):
        result = analyzer.analyze_context(call, ["torch", "model", "neural network"])
        assert result.risk_adjustment < 0.5, call


def test_identify_operation_reuses_lowered_function_call() -> None:
    """Broad operation matching should lowercase a function call once."""
    analyzer = MLContextAnalyzer()

    class CountingStr(str):
        lower_calls = 0

        def lower(self) -> str:
            type(self).lower_calls += 1
            return super().lower()

    operation = analyzer._identify_operation(CountingStr("torch.create_tensor_value"), MLFramework.PYTORCH)

    assert operation is not None
    assert operation.operation_type == "tensor_ops"
    assert CountingStr.lower_calls == 1
