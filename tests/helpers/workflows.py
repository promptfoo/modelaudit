"""Shared accessors for parsed workflow contract tests."""

from copy import deepcopy
from functools import cache
from pathlib import Path
from typing import Any, cast

import yaml


@cache
def _parsed_workflow(filename: str) -> dict[str, Any]:
    path = Path(__file__).resolve().parents[2] / ".github" / "workflows" / filename
    workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(workflow, dict)
    return workflow


def _load_workflow(filename: str) -> dict[str, Any]:
    """Parse each checked-in workflow once and give each caller its own job and step data."""
    return deepcopy(_parsed_workflow(filename))


def _workflow_triggers(workflow: dict[str, Any]) -> dict[str, Any]:
    raw_workflow = cast(dict[Any, Any], workflow)
    triggers = raw_workflow.get("on", raw_workflow.get(True))
    assert isinstance(triggers, dict)
    return triggers


def _step_by_name(steps: list[dict[str, Any]], name: str) -> dict[str, Any]:
    for step in steps:
        if step.get("name") == name:
            return step
    raise AssertionError(f"Step {name!r} not found")


def _jobs(workflow: dict[str, Any]) -> dict[str, Any]:
    jobs = workflow["jobs"]
    assert isinstance(jobs, dict)
    return jobs
