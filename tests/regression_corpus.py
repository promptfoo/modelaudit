"""Static regression scans and a JSON scorecard for the committed corpus."""

import argparse
import json
from dataclasses import asdict, dataclass
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

from modelaudit.core import determine_exit_code, scan_model_directory_or_file
from modelaudit.core_results import (
    results_have_inconclusive_outcome,
    results_have_operational_error,
    results_have_security_findings,
)
from modelaudit.scanner_results import Issue, IssueSeverity

ASSETS = Path(__file__).parent / "assets"
SAMPLES = ASSETS / "samples"

# These files from #388 mix dangerous REDUCE targets with trusted-looking torch globals.
EXPLOIT_TARGETS = {
    "exploit1_basic_torch_bypass.pkl": "os.system",
    "exploit2_advanced_torch_bypass.pkl": "subprocess.call",
    "exploit3_sophisticated_hybrid.pkl": "os.system",
    "exploit4_supply_chain_attack.pkl": "os.system",
    "exploit5_ultra_high_confidence.pkl": "os.system",
    "exploit6_ordereddict_bypass.pkl": "os.system",
    "exploit7_nested_collections.pkl": "subprocess.Popen",
    "exploit9_manual_construction.pkl": "os.system",
    "exploit_ultimate_50pct.pkl": "os.system",
}


@dataclass(frozen=True)
class Outcome:
    exit_code: int
    alert: bool
    matched: bool
    success: bool
    inconclusive: bool
    missing_shards: bool
    files_scanned: int = 1
    operational_error: bool = False


@dataclass(frozen=True)
class Case:
    sample: str
    finding: str | None = None
    target: str | None = None
    missing_shard: bool = False
    field: str = "rule_code"

    @property
    def name(self) -> str:
        return f"missing-shard/{self.sample}" if self.missing_shard else self.sample

    @property
    def needs_h5py(self) -> bool:
        return self.sample.endswith(".h5")

    @property
    def expected(self) -> Outcome:
        alert = self.finding is not None
        return Outcome(
            exit_code=1 if alert else (2 if self.missing_shard else 0),
            alert=alert,
            matched=alert,
            success=not self.missing_shard,
            inconclusive=self.missing_shard,
            missing_shards=self.missing_shard,
        )

    def matches(self, issues: list[Issue]) -> bool:
        if self.finding is None:
            return False
        if self.target:
            invocations = [issue for issue in issues if issue.rule_code == self.finding]
            return any(issue.details.get("associated_global") == self.target for issue in invocations) and all(
                issue.severity == IssueSeverity.CRITICAL for issue in invocations
            )
        return any(
            issue.severity == IssueSeverity.CRITICAL
            and self.finding == getattr(issue, self.field, issue.details.get(self.field))
            for issue in issues
        )


METADATA_INJECTION = "Potential code injection detected in metadata"
CASES = [
    *(Case(f"exploits/{name}", "S201", target) for name, target in EXPLOIT_TARGETS.items()),
    Case("pickles/malicious_system_call.pkl", "S201"),
    Case("pickles/malicious_model_realistic.pkl", "S601"),
    Case("pickles/decode_exec_chain.pkl", "S604"),
    Case("pickles/evil.pickle", "S201"),
    Case("pickles/nested_pickle_raw.pkl", "S213"),
    Case("pickles/nested_pickle_hex.pkl", "S602"),
    Case("pickles/nested_pickle_base64.pkl", "S601"),
    Case("pickles/nested_pickle_multistage.pkl", "S213"),
    Case("pytorch/malicious_eval.pt", "S104"),
    Case("archives/path_traversal.zip", "S405"),
    Case("keras/malicious_lambda.h5", "S507"),
    Case("safetensors/malicious_import.safetensors", METADATA_INJECTION, field="message"),
    Case("tensorflow/malicious_pyfunc", "PyFunc", field="op_type"),
    Case("jinja2/standalone/malicious_standalone.jinja", "critical_injection", field="pattern_type"),
    Case("pickles/safe_data.pkl"),
    Case("pickles/safe_large_model.pkl"),
    Case("pickles/safe_model_with_binary.pkl"),
    Case("pickles/safe_model_with_encoding.pkl"),
    Case("pickles/safe_model_with_tokens.pkl"),
    Case("pickles/safe_nested_structure.pkl"),
    Case("safetensors/safe_model.safetensors"),
    Case("pytorch/safe_model.pt"),
    Case("archives/safe_model.zip"),
    Case("keras/safe_model.h5"),
    Case("manifests/safe_config.json"),
    Case("tensorflow/safe_savedmodel"),
    Case("jinja2/standalone/benign_chat.j2"),
    Case("safetensors/safe_model.safetensors", missing_shard=True),
    Case("safetensors/malicious_import.safetensors", METADATA_INJECTION, field="message", missing_shard=True),
]


def observe(case: Case, tmp_path: Path) -> Outcome:
    path = (ASSETS if case.sample.startswith("exploits/") else SAMPLES) / case.sample
    if case.missing_shard:
        (tmp_path / "model-00001-of-00002.safetensors").write_bytes(path.read_bytes())
        path = tmp_path
    result = scan_model_directory_or_file(str(path), cache_enabled=False, enable_sandbox_test=False)
    return Outcome(
        exit_code=determine_exit_code(result),
        alert=results_have_security_findings(result),
        matched=case.matches(result.issues),
        success=result.success,
        inconclusive=results_have_inconclusive_outcome(result),
        missing_shards=any(
            "missing_model_shards" in metadata.get("scan_outcome_reasons", [])
            for metadata in result.file_metadata.values()
        ),
        files_scanned=result.files_scanned,
        operational_error=results_have_operational_error(result),
    )


def write_scorecard(path: Path, cases: list[Case]) -> bool:
    totals = dict.fromkeys(
        ("passed", "failed", "skipped", "errors", "misses", "false_alarms", "complete", "inconclusive"), 0
    )
    rows = []
    started = perf_counter()
    for case in cases:
        expected = case.expected
        row: dict[str, object] = {
            "name": case.name,
            "finding": {case.field: case.finding} if case.finding else None,
            "target": case.target,
            "expected": asdict(expected),
        }
        rows.append(row)
        if case.needs_h5py and find_spec("h5py") is None:
            row.update(status="skipped", reason="missing h5py")
            totals["skipped"] += 1
            continue
        start = perf_counter()
        try:
            with TemporaryDirectory() as temp:
                actual = observe(case, Path(temp))
        except Exception:
            # Retain the other cases without copying scanner evidence into the CI artifact.
            row["status"] = "error"
            totals["errors"] += 1
            continue
        finally:
            row["seconds"] = perf_counter() - start

        row["observed"] = asdict(actual)
        if actual.operational_error:
            row["status"] = "error"
            totals["errors"] += 1
            continue
        status = "passed" if actual == expected else "failed"
        row["status"] = status
        totals[status] += 1
        totals["misses"] += expected.matched and not actual.matched
        totals["false_alarms"] += not expected.alert and actual.alert
        totals["complete"] += actual.success and not actual.inconclusive and actual.files_scanned == 1
        totals["inconclusive"] += actual.inconclusive
    report = {"totals": totals, "seconds": perf_counter() - started, "cases": rows}
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(totals))
    return bool(cases) and totals["passed"] == len(cases)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="Destination for the JSON scorecard")
    raise SystemExit(0 if write_scorecard(parser.parse_args().output, CASES) else 1)
