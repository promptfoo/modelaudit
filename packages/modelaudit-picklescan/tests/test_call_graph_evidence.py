"""Match direct and reconstructed call evidence without hiding unresolved references."""

import pytest

from modelaudit_picklescan import Finding, PickleReport, SafetyVerdict, ScanStatus, Severity
from modelaudit_picklescan.api import (
    _classify_invocation_positions,
    _with_unanalyzed_call_graph_notices,
    _without_proven_safe_getattr_reconstruction_findings,
)
from modelaudit_picklescan.call_graph import UnanalyzedCallGraphReference


@pytest.mark.parametrize(
    ("calls", "proofs", "retained"),
    [
        ((None,), (4,), ()),
        ((None,), (4, 5), (0,)),
        ((None, None), (4,), (0, 1)),
        ((None, 4, None, 5), (4,), (0, 2, 3)),
        ((5, None, 4), (4,), (0,)),
        ((4, 5), (4,), (1,)),
        ((4, 5), (6,), (0, 1)),
    ],
)
def test_legacy_getattr_matches_require_unique_evidence(
    calls: tuple[int | None, ...], proofs: tuple[int, ...], retained: tuple[int, ...]
) -> None:
    report = PickleReport(
        source="example",
        status=ScanStatus.COMPLETE,
        verdict=SafetyVerdict.MALICIOUS,
        findings=tuple(
            Finding(
                message=str(index),
                severity=Severity.CRITICAL,
                rule_code="DANGEROUS_CALL",
                details={
                    "module": "builtins",
                    "name": "getattr",
                    "opcode": "REDUCE",
                    "global_position": 0,
                    "opcode_position": position,
                },
            )
            for index, position in enumerate(calls)
        ),
    )
    updated = _without_proven_safe_getattr_reconstruction_findings(report, frozenset((0, pos) for pos in proofs))
    assert updated.findings == tuple(report.findings[i] for i in retained)
    assert updated.verdict == (SafetyVerdict.MALICIOUS if retained else SafetyVerdict.CLEAN)


def test_only_direct_critical_evidence_covers_unanalyzed_calls() -> None:
    report = PickleReport(
        source="example",
        status=ScanStatus.COMPLETE,
        verdict=SafetyVerdict.MALICIOUS,
        findings=(
            Finding("pair", Severity.CRITICAL, rule_code="DANGEROUS_CALL", details={"module": "p", "name": "a"}),
            Finding("path", Severity.CRITICAL, rule_code="DANGEROUS_CALL", details={"import_reference": "p.b"}),
            Finding("warning", Severity.WARNING, rule_code="DANGEROUS_CALL", details={"import_reference": "p.c"}),
            Finding("other", Severity.CRITICAL, rule_code="DANGEROUS_CALL_GRAPH", details={"import_reference": "p.d"}),
        ),
    )
    references = tuple(UnanalyzedCallGraphReference("p", name, f"p.{name}", "unknown") for name in "abcda")
    updated = _with_unanalyzed_call_graph_notices(report, references)
    assert updated.status == ScanStatus.INCONCLUSIVE
    assert updated.verdict == SafetyVerdict.MALICIOUS
    assert updated.findings == report.findings
    assert [notice.details["name"] for notice in updated.notices] == ["c", "d"]


def test_invocation_trust_requires_a_single_policy_for_the_whole_position() -> None:
    formatter = {"module": "string", "name": "Formatter"}
    module_spec = {"module": "_frozen_importlib", "name": "ModuleSpec"}
    calls = (
        {"global_position": 1, "opcode": "REDUCE", **formatter},
        {"global_position": 1, "opcode": "BUILD", **formatter},
        {"global_position": 2, "opcode": "REDUCE", **formatter},
        {"global_position": 2, "opcode": "REDUCE", **module_spec},
        {"global_position": 3, "opcode": "BUILD", **module_spec},
        {"global_position": 3, "opcode": "NEWOBJ"},
        {"global_position": 4, "opcode": "REDUCE"},
        {"global_position": 5, "opcode": "REDUCE", **formatter},
    )
    invoked, trusted = _classify_invocation_positions(calls)
    assert invoked == {1, 2, 3, 4, 5}
    assert trusted == {3, 5}
