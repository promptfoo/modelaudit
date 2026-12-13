import shutil
import subprocess
import sys
from pathlib import Path


def test_core_import_check_uses_checkout_without_importing_it(tmp_path: Path) -> None:
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    for script in ("check_circular_imports.py", "minimal_circular_check.py"):
        shutil.copy(Path(__file__).parents[2] / "scripts" / script, scripts)
    package = tmp_path / "modelaudit"
    base = package / "scanners/base.py"
    base.parent.mkdir(parents=True)
    (package / "__init__.py").write_text("raise AssertionError('not a static check')")

    def run(script: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run([sys.executable, "-I", "-S", str(scripts / script)], capture_output=True, text=True)

    minimal = "minimal_circular_check.py"
    assert run(minimal).returncode != 0
    base.write_text("from .core import x\nfrom other.score import y\nfrom modelaudit.core_results import z\n")
    assert run(minimal).returncode == 0
    base.write_text("from .. import core as c\nfrom ..core import x\nimport modelaudit.core as m\n")
    assert run(minimal).returncode != 0

    for name in ("helpers/result_conversion", "file/handlers", "file/large_file_handler"):
        path = package / f"utils/{name}.py"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("from ...core import scan\n")
    result = run("check_circular_imports.py")
    assert result.returncode != 0
    assert result.stderr.count("imports modelaudit.core") == 6
