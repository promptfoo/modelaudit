"""Bounded HDF5 reference evidence for standalone and embedded Keras weights."""

import os
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from ._h5py import h5py


@dataclass(kw_only=True)
class HDF5References:
    """Track one file's inspection budget separately from its evidence limits."""

    bound: Callable[[Any], tuple[str, bool]]
    max_reports: int
    max_segments: int
    max_sources: int
    max_visits: int
    embedded: bool
    findings: list[dict[str, Any]] = field(default_factory=list, init=False)
    count: int = field(default=0, init=False)
    visits: int = field(default=0, init=False)
    segments_truncated: bool = field(default=False, init=False)
    sources_truncated: bool = field(default=False, init=False)
    visits_truncated: bool = field(default=False, init=False)

    def _text(self, **fields: Any) -> dict[str, Any]:
        details: dict[str, Any] = {}
        for key, value in fields.items():
            details[key], truncated = self.bound(value)
            if truncated:
                details[f"{key}_truncated"] = True
        return details

    def _finding(self, kind: str, name: str, path_truncated: bool) -> dict[str, Any] | None:
        self.count += 1
        if len(self.findings) >= self.max_reports:
            return None
        path = f"/{name}".replace("//", "/")
        # ZIP bounds names as it traverses, before prepending the leading slash.
        if not self.embedded:
            path, path_truncated = self.bound(path)
        finding: dict[str, Any] = {"kind": kind, "hdf5_path": path}
        if path_truncated:
            finding["hdf5_path_truncated"] = True
        self.findings.append(finding)
        return finding

    def external_link(self, name: str, link: Any, path_truncated: bool = False) -> None:
        finding = self._finding("ExternalLink", name, path_truncated)
        if finding is not None:
            finding.update(self._text(filename=link.filename, path=link.path))

    def dataset(self, name: str, obj: Any, path_truncated: bool = False) -> None:
        """Read creation properties only. Never materialize a dataset or open its sources."""
        props = obj.id.get_create_plist()
        count = props.get_external_count()
        if count > 0:
            finding = self._finding("external_storage", name, path_truncated)
            if finding is not None:
                segments = []
                for index in range(min(count, self.max_segments)):
                    filename, offset, size = props.get_external(index)
                    segments.append({**self._text(filename=filename), "offset": int(offset), "size": int(size)})
                finding["segments"] = segments
                if count > len(segments):
                    self.segments_truncated = True
                    finding.update(segment_count=count, segments_truncated=True)

        if self.embedded:
            try:
                mappings = props.get_virtual_count()
            except ValueError:
                return
        elif props.get_layout() == h5py.h5d.VIRTUAL:
            mappings = props.get_virtual_count()
        else:
            return
        if mappings > 0:
            self._virtual_sources(name, path_truncated, props, mappings)

    def _virtual_sources(self, name: str, path_truncated: bool, props: Any, mappings: int) -> None:
        inspected = min(mappings, max(self.max_visits - self.visits, 0))
        self.visits += inspected
        external = 0
        sources: list[dict[str, Any]] = []
        for index in range(inspected):
            filename = props.get_virtual_filename(index)
            try:
                decoded = os.fsdecode(filename)
            except TypeError:
                if self.embedded:
                    raise
                decoded = None
            if decoded == "." or (not self.embedded and decoded == ""):
                continue
            external += 1
            if len(sources) < self.max_sources:
                path_key = "dataset_path" if self.embedded else "path"
                sources.append(self._text(filename=filename, **{path_key: props.get_virtual_dsetname(index)}))

        # ZIP reports incomplete visits separately and counts external mappings.
        # H5 reports the full mapping count even when the inspection budget ran out.
        if self.embedded:
            self.visits_truncated |= inspected < mappings
            if not external:
                return
            truncated = external > len(sources)
        else:
            truncated = inspected < mappings or external > len(sources)
            self.sources_truncated |= truncated
            if not sources:
                if truncated:
                    self.count += 1
                return

        finding = self._finding("virtual_dataset", name, path_truncated)
        if finding is not None:
            finding["sources"] = sources
            if truncated:
                self.sources_truncated = True
                finding.update(source_count=external if self.embedded else mappings, sources_truncated=True)
