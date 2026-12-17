Direct imports of `record_has_incomplete_coverage_for_path`, `record_has_incomplete_coverage_under_directory`, `records_have_incomplete_coverage_under_directory` and `to_telemetry_severity` from `modelaudit.core_results` have been removed. For a single record, call `records_have_incomplete_coverage_for_path([record], path)`. For a whole scan, `results_have_incomplete_coverage_under_directory(results, path)` also checks asset errors and file metadata. Telemetry conversion is no longer needed.

The separate Flax routing helpers `merge_flax_msgpack_overlap_findings` and `merge_inconclusive_flax_msgpack_outcome` are now one internal `merge_flax_overlaps` call in `modelaudit.scanners.archive_dispatch`. Use the normal scan entry points to include overlapping formats and scanner exclusions.

Use `analyze_cve_patterns` from `modelaudit.detectors.cve_patterns` in place of its former private alias `_analyze_cve_patterns_basic`. Both names ran the same checks.
