"""Weight-like data and executable signature filtering."""

import random
import struct

from modelaudit.utils.helpers.ml_context import (
    analyze_binary_for_ml_context,
    get_ml_context_explanation,
    should_ignore_executable_signature,
)


def test_weight_analysis_distinguishes_small_float32_values_from_random_bytes() -> None:
    weights = b"".join(struct.pack("f", i / 100) for i in range(-100, 100)) * 5
    noise = random.Random(0).randbytes(len(weights))

    plausible = analyze_binary_for_ml_context(weights, len(weights))
    assert plausible["appears_to_be_weights"]
    assert plausible["float_ratio"] > 0.8
    assert plausible["weight_confidence"] > 0.6

    random_data = analyze_binary_for_ml_context(noise, len(noise))
    assert not random_data["appears_to_be_weights"]
    assert random_data["weight_confidence"] < 0.6
    assert get_ml_context_explanation(random_data, 1) == ""


def test_dense_elf_markers_can_only_be_ignored_after_the_header() -> None:
    confident = {"appears_to_be_weights": True, "weight_confidence": 0.95}
    weak = {"appears_to_be_weights": True, "weight_confidence": 0.7}

    assert not should_ignore_executable_signature(b"\x7fELF", 1023, confident, pattern_density=51, total_patterns=51)
    assert should_ignore_executable_signature(b"\x7fELF", 1024, confident, pattern_density=51, total_patterns=51)
    assert not should_ignore_executable_signature(b"\x7fELF", 1024, confident, pattern_density=50, total_patterns=50)
    assert not should_ignore_executable_signature(b"\x7fELF", 1024, weak, pattern_density=51, total_patterns=51)


def test_validated_pe_is_never_ignored_as_a_coincidental_weight_pattern() -> None:
    context = {"appears_to_be_weights": True, "weight_confidence": 0.95}
    assert not should_ignore_executable_signature(b"MZ", 50000, context, pattern_density=0.1, total_patterns=1)


def test_expected_shebangs_in_weights_have_a_diagnostic() -> None:
    context = {
        "appears_to_be_weights": True,
        "weight_confidence": 0.85,
        "float_ratio": 0.92,
        "statistical_expectation": 5.0,
    }
    assert should_ignore_executable_signature(b"#!/", 50000, context, pattern_density=20, total_patterns=4)
    explanation = get_ml_context_explanation(context, 4)
    assert "High confidence ML weights" in explanation
    assert "High floating-point data ratio" in explanation
    assert "statistical expectation" in explanation
    assert "statistical expectation" not in get_ml_context_explanation(context, 16)


def test_header_shebang_without_statistical_evidence_remains_visible() -> None:
    context = {"appears_to_be_weights": True, "weight_confidence": 0.9}
    assert not should_ignore_executable_signature(b"#!/", 0, context, pattern_density=100, total_patterns=1)


def test_float_sampling_preserves_chunk_end_and_distribution_boundaries() -> None:
    # The last float is sampled only when another byte follows it.
    data = struct.pack("20f", *([0.0] * 19), float("inf"))
    exact = analyze_binary_for_ml_context(data)
    trailing = analyze_binary_for_ml_context(data + b"x")
    assert exact["float_ratio"] == 1
    assert trailing["float_ratio"] == 19 / 20
    assert exact["sample_size"] == trailing["sample_size"] == 10
    assert analyze_binary_for_ml_context(bytes(1024))["sample_size"] == 125


def test_shebang_suppression_boundaries() -> None:
    context = {"weight_confidence": 0.6, "statistical_expectation": 1}
    assert should_ignore_executable_signature(b"#!/", 0, context, 0.99, 1)
    assert not should_ignore_executable_signature(b"#!/", 0, context, 1.0, 1)
    assert not should_ignore_executable_signature(b"#!/", 0, context, 100, 1)
    assert should_ignore_executable_signature(b"#!/", 0, context, 101, 1)
    context.update(weight_confidence=0.8, file_size_factor=0.5)
    assert not should_ignore_executable_signature(b"#!/", 0, context, 2, 8)
    context.update(file_size_factor=0.51)
    assert should_ignore_executable_signature(b"#!/", 0, context, 2, 8)
