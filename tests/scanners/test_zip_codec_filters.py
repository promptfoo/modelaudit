import io
import zipfile
from pathlib import Path

import pytest

from modelaudit.scanners.executorch_scanner import ExecuTorchScanner
from modelaudit.utils.sources.cloud_storage import _detect_cloud_content_route_format
from modelaudit.utils.sources.jfrog import _detect_jfrog_zip_route


@pytest.mark.parametrize("method,member", [(zipfile.ZIP_LZMA, "config.json"), (zipfile.ZIP_BZIP2, "x.png")])
def test_prefilters_do_not_probe_unbounded_codecs(method: int, member: str, monkeypatch: pytest.MonkeyPatch) -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=method) as archive:
        archive.writestr(member, b"opaque")
    data = buffer.getvalue()

    class Source:
        def open(self, *args: object, **kwargs: object) -> io.BytesIO:
            return io.BytesIO(data)

    def deny(*args: object, **kwargs: object) -> None:
        pytest.fail("filter attempted member read")

    monkeypatch.setattr(zipfile.ZipFile, "open", deny)
    assert _detect_jfrog_zip_route(data, size_hint=len(data), probe_limit=len(data), file_url="f.docx") == "zip"
    assert _detect_cloud_content_route_format(Source(), {"path": "f.docx", "size": len(data)}) == "zip"


def test_executorch_preserves_traversal_warning(tmp_path: Path) -> None:
    path = tmp_path / "model.pte"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("../payload", b"opaque", compress_type=zipfile.ZIP_BZIP2)
    result = ExecuTorchScanner().scan(str(path))
    assert not result.success
    assert any("traversal" in issue.message for issue in result.issues)
