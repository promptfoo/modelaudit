from pathlib import Path

import pytest

from modelaudit.analysis import AnalysisConfidence, CodeRiskLevel, IntegratedAnalyzer, SemanticAnalyzer
from modelaudit.analysis.unified_context import ModelArchitecture, UnifiedMLContext


class TestAnalysisModules:
    @pytest.mark.parametrize(
        ("code", "target"),
        [
            ("import os as o\no.system('id')", "os.system"),
            ("from builtins import eval\neval(user_input)", "eval"),
            ("import math as os\nimport os as real_os\nos = real_os\nos.system('id')", "os.system"),
        ],
    )
    def test_semantic_analyzer_resolves_import_aliases(self, code: str, target: str) -> None:
        level, details = SemanticAnalyzer().analyze_code_behavior(code, {})
        assert level != CodeRiskLevel.SAFE
        assert target in details["function_calls"]
        assert f"Dangerous operation: {target}" in details["risk_factors"]

    def test_semantic_analyzer_scopes_safe_patterns_to_operation(self) -> None:
        """A safe eval should not pardon an unrelated dangerous operation."""

        analyzer = SemanticAnalyzer()

        risk_level, details = analyzer.analyze_code_behavior("eval('1+1')\nimport os\nos.system('id')", {})

        assert risk_level != CodeRiskLevel.SAFE
        assert "Dangerous operation: os.system" in details["risk_factors"]
        assert "Safe usage of os.system" not in details["mitigating_factors"]

    def test_semantic_analyzer_drops_aliases_after_shadowing(self) -> None:
        """Reassigned names should no longer be treated as imported call targets."""

        analyzer = SemanticAnalyzer()
        risk_level, details = analyzer.analyze_code_behavior(
            "from os import system\nsystem = print\nsystem('hello')",
            {},
        )

        assert risk_level == CodeRiskLevel.SAFE
        assert "os.system" not in details["function_calls"]

    def test_semantic_analyzer_preserves_safe_builtin_alias_usage(self) -> None:
        """Builtin aliases should keep the same safe-pattern treatment as direct calls."""

        analyzer = SemanticAnalyzer()
        risk_level, details = analyzer.analyze_code_behavior("from builtins import eval as e\ne('1+1')", {})

        assert risk_level == CodeRiskLevel.SAFE
        assert details["mitigating_factors"] == ["Safe usage of eval"]

    def test_integrated_analyzer_includes_code_specific_analysis(self) -> None:
        """Code patterns should include semantic and syntax validation details."""

        analyzer = IntegratedAnalyzer()
        context = UnifiedMLContext(Path("test.pkl"), 1024, "pickle")

        result = analyzer.analyze_suspicious_pattern(
            pattern="os.system",
            pattern_type="code",
            context=context,
            code_snippet="import os\nos.system('id')",
        )

        assert result.detailed_analysis["semantic"]["risk_level"] == "medium"
        assert result.detailed_analysis["validation"]["is_valid_python"] is True
        assert "Dangerous operation: os.system" in result.reasoning

    @pytest.mark.parametrize(("confidence", "risk", "suspicious"), [(0.9, "safe", False), (0.1, "critical", True)])
    def test_integrated_safety_confidence_controls_suspicion(
        self, monkeypatch: pytest.MonkeyPatch, confidence: float, risk: str, suspicious: bool
    ) -> None:
        analyzer = IntegratedAnalyzer()
        for method in ("_analyze_ml_context", "_analyze_anomalies", "_analyze_framework_patterns"):
            monkeypatch.setattr(analyzer, method, lambda *_args: {"confidence": confidence, "reasoning": []})
        result = analyzer.analyze_suspicious_pattern("x", "token", UnifiedMLContext(Path("test.pkl"), 1024, "pickle"))
        assert result.confidence == pytest.approx(confidence)
        assert result.risk_level == risk
        assert result.is_suspicious is suspicious

    def test_integrated_analyzer_uses_adjusted_risk_for_suspiciousness(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Critical component signals should override a safe-looking average."""

        context = UnifiedMLContext(Path("test.pkl"), 1024, "pickle")
        analyzer = IntegratedAnalyzer()
        for method in ("_analyze_ml_context", "_analyze_anomalies", "_analyze_framework_patterns"):
            monkeypatch.setattr(analyzer, method, lambda *_args: {"confidence": 1.0, "reasoning": []})
        monkeypatch.setattr(analyzer, "_analyze_semantics", lambda *_args: {"confidence": 0.2, "reasoning": []})

        result = analyzer.analyze_suspicious_pattern("x", "code", context, code_snippet="x")

        assert result.confidence > 0.5
        assert result.risk_level == "high"
        assert result.is_suspicious is True
        assert "Pattern appears safe in current context" not in result.recommendations

    def test_integrated_analyzer_keeps_explicit_semantic_risks_suspicious(self) -> None:
        """Dangerous semantic findings should not disappear behind reassuring context."""

        context = UnifiedMLContext(
            Path("test.pkl"),
            1024,
            "pickle",
            primary_framework="pytorch",
            architecture=ModelArchitecture.TRANSFORMER,
        )

        result = IntegratedAnalyzer().analyze_suspicious_pattern(
            "eval",
            "code_execution",
            context,
            code_snippet="eval(user_input)",
        )

        assert result.risk_level == "low"
        assert result.is_suspicious is True
        assert "Dangerous operation: eval" in result.reasoning

    def test_integrated_entropy_does_not_upgrade_exact_dangerous_literals(self) -> None:
        """Weight-like bytes with an exact sink literal must not get skip confidence."""
        import numpy as np

        weights = np.random.RandomState(42).normal(0, 0.2, 1000).astype(np.float32)
        data = weights.tobytes() + b"os.system"

        context = UnifiedMLContext(Path("weights.pkl"), len(data), "pickle")
        report = IntegratedAnalyzer().analyze_suspicious_pattern("os.system", "token", context, raw_data=data)
        result = report.detailed_analysis["entropy"]

        assert result["data_type"] == "ml_weights"
        assert result["confidence"] == 0.85
        assert "Pattern search not recommended for this data type" not in result["reasoning"]

    def test_integrated_analyzer_ignores_attacker_controlled_filename_context(self) -> None:
        """Filename text should not change framework-pattern confidence."""

        analyzer = IntegratedAnalyzer()
        normal_context = UnifiedMLContext(Path("payload.py"), 1024, "python", primary_framework="pytorch")
        spoofed_context = UnifiedMLContext(
            Path("samples/eval_bucket/validate_payload.py"),
            1024,
            "python",
            primary_framework="pytorch",
        )

        normal = analyzer._analyze_framework_patterns("eval", "code_execution", normal_context)
        spoofed = analyzer._analyze_framework_patterns("eval", "code_execution", spoofed_context)

        assert normal["confidence"] < AnalysisConfidence.HIGH.value
        assert spoofed == normal
