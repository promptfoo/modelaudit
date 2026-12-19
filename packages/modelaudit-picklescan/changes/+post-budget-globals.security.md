PickleScan now limits the work and memory used to check overlapping global references and repeated memo reads after the opcode or time limit. Reports retain earlier findings and include a `post_budget_global_limit` notice when these checks lose coverage.

The fallback also resolves memoized global names correctly after a duplicated dictionary or an overwrite of a sparse memo slot. Rescan files that previously reached the opcode or time limit to check for missed dangerous references.
