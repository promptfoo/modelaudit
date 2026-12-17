"""Identify coincidental executable signatures in model weight data."""

import struct
from typing import Any


def analyze_binary_for_ml_context(data: bytes, file_size: int = 0) -> dict[str, Any]:
    """Score weight-like data from float32 density, value distribution and file size."""
    context: dict[str, Any] = {
        "appears_to_be_weights": False,
        "weight_confidence": 0.0,
        "pattern_density": 0.0,
        "float_ratio": 0.0,
        "statistical_expectation": 0.0,
        "file_size_factor": 0.0,
    }
    if len(data) < 16:
        return context

    # Preserve the existing sampling boundary: a float must end strictly before EOF.
    count = (len(data) - 1) // 4
    valid = 0
    sample = []
    for index, (value,) in enumerate(struct.iter_unpack("f", memoryview(data)[: count * 4])):
        magnitude = abs(value)
        if magnitude < 1e10 and (value == 0.0 or magnitude > 1e-10):
            valid += 1
        # Distribution uses every other float in the first 1,000 bytes.
        if index < 250 and index % 2 == 0 and magnitude < 1e6:
            sample.append(value)

    context["float_ratio"] = valid / count
    if file_size > 0:
        # Expected matches for a three-byte pattern in uniformly random bytes.
        context["statistical_expectation"] = (len(data) - 2) / 256**3
        context["file_size_factor"] = min(file_size / (100 * 1024 * 1024), 1.0)

    context.update(_weight_distribution(sample))
    confidence = sum(
        [
            context["float_ratio"] * 0.4,
            context["distribution_score"] * 0.3,
            context["file_size_factor"] * 0.2,
            context["range_score"] * 0.1,
        ]
    )
    context["weight_confidence"] = confidence
    context["appears_to_be_weights"] = confidence > 0.6
    return context


def _weight_distribution(values: list[float]) -> dict[str, float]:
    if len(values) < 10:
        return {"distribution_score": 0.0, "range_score": 0.0}

    # Analyze distribution characteristics
    mean_val = sum(values) / len(values)
    variance = sum((x - mean_val) ** 2 for x in values) / len(values)
    std_dev = variance**0.5

    # Weight-like characteristics:
    # 1. Values typically in range [-10, 10]
    range_score = sum(1 for v in values if -10 <= v <= 10) / len(values)

    # 2. Distribution is often roughly normal-ish (not too skewed)
    # Simple check: most values within 3 standard deviations
    within_3_sigma = sum(1 for v in values if abs(v - mean_val) <= 3 * std_dev) / len(values)
    distribution_score = min(within_3_sigma, 1.0)

    return {
        "distribution_score": distribution_score,
        "range_score": range_score,
        "sample_size": len(values),
        "mean": mean_val,
        "std_dev": std_dev,
    }


def should_ignore_executable_signature(
    signature: bytes,
    offset: int,
    ml_context: dict[str, Any],
    pattern_density: float = 0.0,
    total_patterns: int = 0,
) -> bool:
    """Only shebangs and dense, non-header ELF signatures qualify for suppression."""
    confidence = ml_context.get("weight_confidence", 0)
    if signature == b"#!/":
        if confidence > 0.6:
            # Larger files tolerate twice the expected pattern count.
            if ml_context.get("file_size_factor", 0) > 0.5:
                multiplier = 10 + (confidence - 0.6) * 25
            else:
                multiplier = 5 + (confidence - 0.6) * 12.5
            if total_patterns <= ml_context.get("statistical_expectation", 0) * multiplier or pattern_density < 2:
                return True
        return confidence > 0.5 and (pattern_density < 1 or pattern_density > 100)

    # Validated embedded PE (MZ) signatures must always remain visible.
    return (
        signature == b"\x7fELF"
        and offset >= 1024
        and ml_context.get("appears_to_be_weights", False)
        and confidence > 0.8
        and pattern_density > 50
    )


def get_ml_context_explanation(ml_context: dict[str, Any], pattern_count: int) -> str:
    """Generate human-readable explanation of why a pattern was ignored."""
    if not ml_context.get("appears_to_be_weights", False):
        return ""

    explanations = []

    if ml_context.get("weight_confidence", 0) > 0.7:
        explanations.append(f"High confidence ML weights (score: {ml_context['weight_confidence']:.2f})")

    if ml_context.get("float_ratio", 0) > 0.6:
        explanations.append(f"High floating-point data ratio ({ml_context['float_ratio']:.1%})")

    expected = ml_context.get("statistical_expectation", 0)
    if expected > 0 and pattern_count > 2 and pattern_count <= expected * 3:
        explanations.append(f"Pattern count ({pattern_count}) within statistical expectation ({expected:.1f})")

    return "; ".join(explanations) if explanations else "Appears to be legitimate ML weight data"
