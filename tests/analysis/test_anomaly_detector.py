import sys
from dataclasses import replace

import pytest

from modelaudit.analysis.anomaly_detector import AnomalyDetector


def test_profile_distance_controls_the_verdict() -> None:
    detector = AnomalyDetector()
    profile = detector.layer_profiles["dense_weights"]
    nearby = replace(profile, mean=0.01, std=0.11, skewness=0.1, kurtosis=3.1)
    assert not profile.is_anomalous(nearby)[0]
    assert detector._analyze_anomaly(profile, nearby) == {}
    assert profile.is_anomalous(replace(profile, mean=5.0))[0]
    _, score = profile.is_anomalous(replace(profile, sparsity=0.95))
    assert score > 1

    extreme = replace(profile, mean=1.0, std=0.5, skewness=5.0, kurtosis=20.0, sparsity=0.95)
    assert set(detector._analyze_anomaly(profile, extreme)) == {
        "mean_shift",
        "variance_change",
        "skewness",
        "kurtosis",
        "sparsity",
    }


def test_no_numpy_fallback_and_zero_variance(monkeypatch: pytest.MonkeyPatch) -> None:
    detector = AnomalyDetector()
    monkeypatch.setitem(sys.modules, "numpy", None)
    values = [1, 2, 3]
    empty = detector.compute_statistical_profile(values)
    assert empty.mean == empty.std == 0
    assert empty.sparsity == 1
    assert empty.is_anomalous(empty) == (False, 0.0)
    assert empty.is_anomalous(replace(empty, sparsity=0.0))[0]
    assert detector._check_suspicious_patterns(values) == []
    assert not detector._contains_executable_signature(values)
    assert not detector._contains_encoded_strings(values)
    assert not detector._has_repeating_patterns(values)
    assert not detector._violates_distribution_laws(values)


@pytest.mark.parametrize(
    ("names", "profile"),
    [
        (["conv2d.weight", "convolution_layer"], "conv2d_weights"),
        (["dense.weight", "linear.weight", "fc_layer"], "dense_weights"),
        (["attention.weight", "query_proj", "key_weight", "value.weight"], "attention_weights"),
        (["embedding.weight", "embed_tokens"], "embedding_weights"),
        (["batch_norm.weight", "bn1.weight", "batchnorm.gamma"], "batch_norm_weights"),
    ],
)
def test_layer_name_overrides_shape(names: list[str], profile: str) -> None:
    detector = AnomalyDetector()
    shape = (2, 2) if profile == "conv2d_weights" else (2, 2, 2, 2)
    for name in names:
        assert detector._infer_layer_type(name, shape) == profile, name
    assert profile in detector.layer_profiles


def test_unknown_layer_uses_shape() -> None:
    detector = AnomalyDetector()
    assert detector._infer_layer_type("unknown", (2, 2, 2, 2)) == "conv2d_weights"
    assert detector._infer_layer_type("unknown", (2, 2)) == "dense_weights"
    assert detector._infer_layer_type("unknown", (4,)) == "dense_weights"


def test_severity_at_thresholds() -> None:
    detector = AnomalyDetector()
    assert [detector._score_to_severity(x) for x in (1.99, 2, 3, 5)] == ["low", "medium", "high", "critical"]


def test_matrix_statistics_and_empty_weights() -> None:
    np = pytest.importorskip("numpy")
    pytest.importorskip("scipy")
    detector = AnomalyDetector()
    profile = detector.compute_statistical_profile(np.array([[-1, 0], [0, 1]], dtype=np.float32))
    assert profile.mean == profile.percentiles[50] == 0
    assert profile.std == pytest.approx(0.5**0.5)
    assert profile.zero_ratio == profile.sparsity == 0.5
    assert profile.entropy == 1.5
    empty = detector.compute_statistical_profile(np.array([]))
    assert empty.mean == empty.std == 0
    assert empty.sparsity == 1


def test_weight_report_names_shifted_and_executable_layers() -> None:
    np = pytest.importorskip("numpy")
    pytest.importorskip("scipy")
    detector = AnomalyDetector()
    clean = np.array([-0.05, 0.05], dtype=np.float32)
    executable = np.frombuffer(b"MZ\x00\x3d", dtype=np.float32)
    reports = detector.detect_weight_anomalies(
        {
            "conv.weight": clean,
            "dense.weight": clean + 5,
            "linear.weight": np.concatenate((executable, clean)),
        }
    )
    assert set(reports) == {"dense.weight", "linear.weight"}
    shifted = reports["dense.weight"]
    assert (shifted["type"], shifted["severity"]) == ("weight_distribution", "critical")
    assert shifted["expected_stats"].mean == 0
    assert shifted["actual_stats"].mean == 5
    assert "mean_shift" in shifted["details"]
    [signature] = reports["linear.weight"]["suspicious_patterns"]
    assert (signature["pattern"], signature["severity"]) == ("executable_signature", "critical")


def test_signature_alignment_and_printable_strings() -> None:
    np = pytest.importorskip("numpy")
    detector = AnomalyDetector()
    assert detector._check_suspicious_patterns(np.frombuffer(b"\x00MZ\x3d", dtype=np.float32)) == []
    text = np.frombuffer(b"print('payload')", dtype=np.uint8).astype(np.float32) / 255
    [pattern] = detector._check_suspicious_patterns(text)
    assert (pattern["pattern"], pattern["severity"]) == ("encoded_strings", "high")


def test_repetition_and_first_digit_checks_at_minimum_sample_sizes() -> None:
    np = pytest.importorskip("numpy")
    detector = AnomalyDetector()
    # A leading 9 is rare under Benford's law.
    assert detector._check_suspicious_patterns([9.0] * 999) == []
    repeated = np.full(1001, 9.0)
    [pattern] = detector._check_suspicious_patterns(repeated[:1000])
    assert pattern["pattern"] == "repeating_pattern"
    assert {p["pattern"] for p in detector._check_suspicious_patterns(repeated)} == {
        "repeating_pattern",
        "distribution_violation",
    }
    x = np.linspace(0, 20 * np.pi, 2000, dtype=np.float32)
    varying = np.sin(x * 1.7) + np.sin(x * 2.9) / 2 + np.sin(x * 0.4) / 3
    assert detector._check_suspicious_patterns(varying) == []
