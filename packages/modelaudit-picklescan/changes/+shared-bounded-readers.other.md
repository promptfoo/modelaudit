PickleScan uses a single bounded reader for opcode operands and shares stream handling across complete and partial scans. Import analysis and nested payload probes reuse their evidence while preserving separate failure and coverage diagnostics.

If a custom stream returns more bytes than requested at the scan boundary, PickleScan keeps the findings from the returned data and reports incomplete coverage without another read. Custom readers should honor the size passed to `read`.
