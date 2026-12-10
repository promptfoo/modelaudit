from modelaudit.analysis.opcode_sequence_analyzer import OpcodeSequenceAnalyzer


def test_direct_call_evidence_and_reset() -> None:
    analyzer = OpcodeSequenceAnalyzer()
    assert analyzer.analyze_opcode("GLOBAL", ("os", "system"), 100) == []
    [call] = analyzer.analyze_opcode("REDUCE", None, 101)
    assert call.pattern_name == "direct_function_call"
    assert call.matched_opcodes == ["GLOBAL", "REDUCE"]
    assert call.position == 101
    assert call.severity == "critical"
    assert call.confidence > 0.8
    assert call.evidence["stack_state"] == ["os.system"]
    assert analyzer.analyze_opcode("STOP") == []

    # A new file must inherit neither a pending GLOBAL nor an earlier risk signal.
    analyzer.analyze_opcode("GLOBAL", ("builtins", "eval"))
    analyzer.reset()
    assert analyzer.get_analysis_summary()["patterns_detected"] == 0
    assert analyzer.get_analysis_summary()["max_severity"] == "info"
    assert analyzer.analyze_opcode("REDUCE") == []
    analyzer.analyze_opcode("STOP")
    analyzer.analyze_opcode("GLOBAL", ("builtins", "exec"))
    analyzer.analyze_opcode("POP")
    analyzer.analyze_opcode("GLOBAL", ("collections", "OrderedDict"))
    [cleaner] = analyzer.analyze_opcode("REDUCE")
    assert cleaner.confidence < call.confidence
    assert cleaner.evidence["stack_state"] == ["collections.OrderedDict"]
    assert call.evidence["stack_state"] == ["os.system"]


def test_dynamic_import_and_chained_calls_report_each_severity() -> None:
    analyzer = OpcodeSequenceAnalyzer()
    analyzer.analyze_opcode("STACK_GLOBAL")
    analyzer.analyze_opcode("BUILD_TUPLE", 2)
    [dynamic] = analyzer.analyze_opcode("REDUCE")
    assert (dynamic.pattern_name, dynamic.severity) == ("dynamic_import_with_args", "critical")

    analyzer.analyze_opcode("GLOBAL", ("subprocess", "call"))
    results = analyzer.analyze_opcode("REDUCE")
    assert {(r.pattern_name, r.severity) for r in results} == {
        ("direct_function_call", "critical"),
        ("chained_function_calls", "warning"),
    }
    summary = analyzer.get_analysis_summary()
    assert summary["patterns_detected"] == summary["unique_patterns"] == 3
    assert summary["max_severity"] == "critical"
    assert summary["severity_breakdown"] == {"critical": 2, "warning": 1}


def test_window_limits_matches_and_evidence() -> None:
    analyzer = OpcodeSequenceAnalyzer(window_size=3)
    analyzer.analyze_opcode("GLOBAL", ("subprocess", "Popen"))
    analyzer.analyze_opcode("GLOBAL", ("os", "system"))
    analyzer.analyze_opcode("DUP")
    analyzer.analyze_opcode("STACK_GLOBAL")
    analyzer.analyze_opcode("BUILD_LIST", 1)
    [match] = analyzer.analyze_opcode("REDUCE")
    assert match.pattern_name == "dynamic_import_list"
    assert match.evidence["opcode_window"] == ["STACK_GLOBAL", "BUILD_LIST", "REDUCE"]
    assert "os.system" in str(match.evidence["stack_state"])
    assert analyzer.analyze_opcode("STOP") == []

    short = OpcodeSequenceAnalyzer(window_size=2)
    short.analyze_opcode("STACK_GLOBAL")
    short.analyze_opcode("BUILD_LIST", 1)
    assert short.analyze_opcode("REDUCE") == []


def test_setitem_after_rebuild_retains_both_warnings() -> None:
    analyzer = OpcodeSequenceAnalyzer()
    analyzer.analyze_opcode("STACK_GLOBAL")
    analyzer.analyze_opcode("REDUCE")
    results = analyzer.analyze_opcode("SETITEM")
    assert {r.pattern_name for r in results} == {"setitem_after_reduce", "stack_global_rebuild_setitem"}
    assert analyzer.get_analysis_summary()["severity_breakdown"] == {"warning": 2}
    assert analyzer.get_analysis_summary()["max_severity"] == "warning"
