import struct

import numpy as np

from modelaudit.analysis import EntropyAnalyzer


def test_shannon_entropy_and_overlapping_windows() -> None:
    analyzer = EntropyAnalyzer()
    assert analyzer.calculate_shannon_entropy(b"") == 0
    assert analyzer.calculate_shannon_entropy(bytes(range(256))) == 8
    assert analyzer.calculate_sliding_window_entropy(b"aabb", 8) == [1.0]
    assert analyzer.calculate_sliding_window_entropy(b"aaaabbbb", 4) == [0.0, 1.0, 0.0]
    assert 3.5 < analyzer.calculate_shannon_entropy(b"The quick brown fox jumps over the lazy dog.") < 5.5


def test_float_statistics_exclude_nonfinite_values_and_partial_records() -> None:
    analyzer = EntropyAnalyzer()
    values = struct.pack("<4f", -0.125, 0.125, float("inf"), float("nan"))
    result = analyzer.analyze_float_patterns(values + b"abc")
    assert result["valid_float_count"] == 2
    assert result["float_ratio"] == 0.5
    assert result["float_entropy"] == 1
    assert result["weight_probability"] > 0.5
    assert analyzer.analyze_float_patterns(b"abc")["float_ratio"] == 0
    assert analyzer.analyze_float_patterns(b"\xff" * 16)["float_ratio"] == 0


def test_code_and_unknown_inputs_are_searched() -> None:
    analyzer = EntropyAnalyzer()
    code = b"def f():\n    import os\n    os.system('id')\n    return 42\n"
    assert analyzer.detect_code_patterns(code)["pattern_matches"] >= 3
    kind, confidence = analyzer.classify_data_type(code)
    assert kind == "code"
    assert confidence > 0.5
    assert not analyzer.should_skip_pattern_search(code, b"os.system")
    assert analyzer.detect_code_patterns(b"")["code_probability"] == 0
    assert analyzer.detect_code_patterns(bytes(16))["code_probability"] == 0
    for data in (b"tiny", b"\xff" * 16):
        assert analyzer.classify_data_type(data) == ("unknown", 0)
        assert not analyzer.should_skip_pattern_search(data, b"pattern")


def test_skip_for_ml_weights_preserves_exact_literals() -> None:
    analyzer = EntropyAnalyzer()
    weights = np.random.RandomState(42).normal(0, 0.2, 1000).astype(np.float32).tobytes()
    for suffix, skip in [(b"", True), (b"os.system", False), (b"os.systemic", True), (b"xos.system", True)]:
        data = weights + suffix
        kind, confidence = analyzer.classify_data_type(data)
        assert kind == "ml_weights"
        assert confidence > 0.8
        assert analyzer.should_skip_pattern_search(data, b"os.system") is skip, suffix

    for operation in (b"exec", b"eval", b"__import__"):
        assert not analyzer.should_skip_pattern_search(weights, operation), operation


def test_exact_literal_still_skipped_for_random_data() -> None:
    analyzer = EntropyAnalyzer()
    data = bytes(range(256)) * 50 + b"os.system"
    kind, confidence = analyzer.classify_data_type(data)
    assert kind == "random_data"
    assert confidence > 0.7
    assert analyzer.should_skip_pattern_search(data, b"os.system")


def test_binary_classification_requires_high_entropy_and_few_printable_bytes() -> None:
    analyzer = EntropyAnalyzer()
    data = bytes(range(256)) * 6 + bytes(range(127, 256)) * 2 + bytes(200)
    result = analyzer.detect_code_patterns(data)
    assert result["entropy"] > 7.5
    assert result["printable_ratio"] < 0.3
    assert analyzer.classify_data_type(data)[0] == "binary_data"
    assert analyzer.should_skip_pattern_search(data, b"pattern")
