import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from modelaudit.cli import cli
from tests.helpers.frameworks import has_tensorflow_runtime


def test_exported_saved_model_exposes_pyfunc_from_model_and_parent(tmp_path: Path) -> None:
    if not has_tensorflow_runtime():
        pytest.skip("TensorFlow runtime required to export a SavedModel")
    import tensorflow as tf

    class Model(tf.Module):
        def __init__(self) -> None:
            super().__init__()
            self.offset = tf.Variable(tf.constant(1))

        @tf.function(input_signature=[tf.TensorSpec([], tf.int32)])
        def predict(self, value: Any) -> Any:
            return tf.numpy_function(lambda x: x, [value], tf.int32) + self.offset

    path = tmp_path / "model"
    model = Model()
    tf.saved_model.save(model, str(path), signatures=model.predict)
    graph = path / "saved_model.pb"

    for root in (path, tmp_path):
        result = CliRunner().invoke(cli, ["scan", str(root), "--format", "json", "--no-cache"])
        assert result.exit_code == 1, result.output
        report = json.loads(result.stdout)
        assert report["success"]
        assert str(graph) in report["file_metadata"]
        assert any(
            issue["details"].get("op_type") == "PyFunc"
            and issue["severity"] == "critical"
            and str(graph) in issue["location"]
            for issue in report["issues"]
        ), root
