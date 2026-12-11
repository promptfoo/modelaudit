"""Keep the pickle target independent so scans do not traverse test-runner imports."""


class _RebuildTensorProbe:
    def __init__(self) -> None:
        self.values: dict[object, object] = {}

    def __setitem__(self, key: object, value: object) -> None:
        self.values[key] = value


def _rebuild_tensor_probe() -> _RebuildTensorProbe:
    return _RebuildTensorProbe()
