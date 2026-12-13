"""Security regressions for generated Hugging Face whitelist modules."""

import importlib.util
import json
import os
import subprocess
import sys
from collections.abc import Callable
from io import BytesIO
from pathlib import Path
from types import ModuleType

import pytest

from scripts import fetch_hf_org_models as org
from scripts import fetch_hf_top_models as top


def _load_module(path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"test_{path.stem}", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize(
    ("script", "set_name", "predicate", "copies"),
    [(top, "POPULAR_MODELS", "is_popular_model", 2), (org, "ORGANIZATION_MODELS", "is_from_trusted_organization", 1)],
)
def test_whitelist_generator_emits_model_ids_as_safe_python_literals(
    tmp_path: Path, script: ModuleType, set_name: str, predicate: str, copies: int
) -> None:
    marker = tmp_path / "executed.txt"
    payload = f"safe\\\",\n    (__import__('pathlib').Path({str(marker)!r}).write_text('executed') or 'x'),\n    #"
    model_ids = [payload, "z/ordinary", 'a/quote"and\\backslash', "unicode/模型/😀/\u2028", payload]
    output_path = tmp_path / "generated.py"

    script.generate_whitelist_module(model_ids if script is top else {"trusted": model_ids}, output_path)
    generated = _load_module(output_path)

    assert marker.exists() is False
    assert getattr(generated, set_name) == set(model_ids)
    generated_source = output_path.read_text(encoding="utf-8")
    for model_id in set(model_ids):
        expected = copies if model_id == payload else 1
        assert generated_source.count(f"    {json.dumps(model_id, ensure_ascii=False)},") == expected
    matches = getattr(generated, predicate)
    assert matches(" z/ordinary@main ")
    assert not matches("z/ordinary-copy")
    assert not matches(None)


def test_org_whitelist_generator_emits_org_names_as_safe_comments(tmp_path: Path) -> None:
    marker = tmp_path / "executed.txt"
    payload = f'evil"""\n__import__("pathlib").Path({str(marker)!r}).write_text("executed")\n"""'
    output_path = tmp_path / "organizations_generated.py"

    org.generate_whitelist_module({payload: ["trusted/model"]}, output_path)
    generated = _load_module(output_path)

    assert marker.exists() is False
    assert {"trusted/model"} == generated.ORGANIZATION_MODELS
    assert f"#   - {json.dumps(payload, ensure_ascii=False)}: 1 models" in output_path.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("script", "models", "error"),
    [
        (top, [123], "Model IDs must be strings"),
        (org, {"trusted": [123]}, "Model IDs must be strings"),
        (org, {"trusted": [[]]}, "Model IDs must be strings"),
        (org, {123: ["trusted/model"]}, "Organization names must be strings"),
    ],
)
def test_whitelist_generator_rejects_non_string_codegen_inputs(
    tmp_path: Path, script: ModuleType, models: object, error: str
) -> None:
    output = tmp_path / "dest" / "generated.py"
    with pytest.raises(ValueError, match=error):
        script.generate_whitelist_module(models, output)
    assert not output.parent.exists()


@pytest.mark.parametrize(
    ("script", "fetch", "resource"),
    [
        (top, lambda: top.fetch_models_page(0), "models"),
        (org, lambda: org.fetch_organization_models_page("trusted", 0), "organization"),
    ],
)
@pytest.mark.parametrize("payload", [[], None, {"models": []}])
def test_fetch_page_requires_a_json_object(
    monkeypatch: pytest.MonkeyPatch, script: ModuleType, fetch: Callable[[], object], resource: str, payload: object
) -> None:
    monkeypatch.setattr(script, "urlopen", lambda *a, **kw: BytesIO(json.dumps(payload).encode()))
    if isinstance(payload, dict):
        assert fetch() == payload
    else:
        with pytest.raises(ValueError, match=f"Hugging Face {resource} response must be a JSON object"):
            fetch()


@pytest.mark.parametrize("failed_page", [0, 1, None])
def test_page_failures_and_limits(monkeypatch: pytest.MonkeyPatch, failed_page: int | None) -> None:
    def page(index: int) -> dict[str, object]:
        if index == failed_page:
            raise OSError("offline")
        count = 40 if index == 0 else 6
        return {"numTotalItems": 45, "models": [{}, {"id": ""}, *[{"id": str(index)}] * count]}

    monkeypatch.setattr(top, "fetch_models_page", page)
    monkeypatch.setattr(org, "fetch_organization_models_page", lambda name, index: page(index))

    expected = (["0"] * 40 if failed_page != 0 else []) + (["1"] * 6 if failed_page != 1 else [])
    assert top.fetch_top_models(45) == expected[:45]
    # Organizations need a successful first page to determine page count. Only an explicit cap limits IDs.
    expected_org = [] if failed_page == 0 else expected
    assert org.fetch_organization_models("trusted", 45) == expected_org[:45]
    assert org.fetch_organization_models("trusted", 0) == expected_org


@pytest.mark.parametrize("script", [top, org])
def test_scripts_work_in_isolation_and_as_modules(script: ModuleType, tmp_path: Path) -> None:
    assert script.__file__
    path = Path(script.__file__).resolve()
    (tmp_path / "_hf_whitelist.py").write_text("raise AssertionError('untrusted module')", encoding="utf-8")
    for command in (("-I", "-S", str(path)), ("-P", str(path)), ("-m", script.__name__)):
        env = {**os.environ, "PYTHONPATH": str(path.parents[1] if "-m" in command else tmp_path)}
        subprocess.run([sys.executable, *command, "--help"], cwd=tmp_path, env=env, check=True)
