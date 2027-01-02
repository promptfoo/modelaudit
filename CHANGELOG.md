# Changelog

All notable changes to this project will be documented in this file.

Features and fixes increment the patch version. Breaking changes increment the minor version during 0.x. See the [version policy](docs/agents/release-process.md#version-scheme-0ver).

## [Unreleased]

[Commits since the latest release](https://github.com/promptfoo/modelaudit/compare/v0.4.0...main). To preview pending [release note fragments](changes/), run `python scripts/release_notes.py pending --package modelaudit` from the repository root.

## [0.4.0](https://github.com/promptfoo/modelaudit/compare/v0.3.3...v0.4.0) (2027-01-02)

<!-- release-note-source: d333d9bdd6e6a4c8afe52548f71093ff1ed283c3 -->

<!-- release-note-entries: 88 -->

### Upgrade notes

- Cache keys now refresh file metadata on repeat requests, so repeated key generation may cost more. The five-second fingerprint memo is gone and `cached_fingerprints` reports zero. Batch lookup counts a repeated path once. The internal `BatchCacheOperations.key_generator` alias was removed. The first scan after upgrading ignores older scan results, even with a custom version context or an unchanged package version. This prevents reuse of retired native XGBoost checks and draft results that missed deeply nested findings, lost coverage evidence from custom PickleScan serializers or were stored against a later file identity. Batch writes bind the scanned identity before queueing each result. Keep the supplied identities stable throughout the call.

  Cache entries for identical files under different paths are now separate. This prevents a cached result from hiding filename-dependent checks and may increase disk use.

  Batch cache lookups now reject hits when a required scanner cannot load, just like ordinary lookups. Batch metadata prefetch no longer reads file contents. Cache statistics count existing entries even if the statistics file is missing. Low-level debug messages for hits now use the key prefix.

  Custom scanners that return dictionary subclasses for metadata or details, or collection subclasses for findings, now skip cache storage. Return plain dictionaries and lists to retain caching. Plugin accessors may recycle a buffer and hide earlier incomplete findings.

- Consolidate coverage and finding aggregation. Remove four unused schemas from `modelaudit.models` (`NetworkCommFinding`, `SecretsFinding`, `NetworkPatternModel`, `ScannerCapabilities`). Code importing them directly must use its own types or the scan result's `Issue` and `Check` records. Internal per-record coverage helpers are now part of one location-aware check. Debug logs show the number of checks before and after consolidation in place of the detailed count breakdown.
- Custom scanner authors should replace `BaseScanner.summarize_jit_script_findings` and `BaseScanner.summarize_network_communication_findings` with `add_jit_script_findings(findings, result, context=context)` and `add_network_communication_findings(findings, result, context=context)`. The removed methods emitted one summary with up to ten shortened examples. The replacements emit individual checks with full evidence and each finding’s severity. In particular, network findings can now carry warnings or critical severity for callers migrating from summaries. Built-in scanners already use individual checks.
- Custom weight extractors can still read `WeightDistributionScanner.extraction_unsafe`. To mark extraction unsafe, assign a reason string to `extraction_unsafe_reason`. Set it to `None` to clear the flag. Direct assignment to `extraction_unsafe` now raises `AttributeError`.
- Direct imports of `record_has_incomplete_coverage_for_path`, `record_has_incomplete_coverage_under_directory` and `records_have_incomplete_coverage_under_directory` from `modelaudit.core_results` have been removed. For a single record, call `records_have_incomplete_coverage_for_path([record], path)`. For a whole scan, `results_have_incomplete_coverage_under_directory(results, path)` also checks asset errors and file metadata.
- Internal utilities no longer expose the placeholder `estimate_model_size` or unused type declarations in `utils.helpers.types`.
- ModelAudit no longer collects usage analytics or shares an analytics ID with Promptfoo. The `modelaudit.telemetry` module and PostHog dependency are gone. Telemetry toggles, project keys and custom PostHog proxy settings have no effect on ModelAudit. You can retire proxy routes dedicated to ModelAudit after upgrading all clients. Existing configuration files remain in place.

  Direct Python callers can remove imports of `modelaudit.core_results.to_telemetry_severity`.

- ModelAudit no longer discovers or downloads weights from PyTorch Hub web pages, including in streaming mode. The CLI rejects these pages with exit code 2. Download the model files without running Hub code and scan the files locally. The Python helpers `download_pytorch_hub_model` and `download_pytorch_hub_model_streaming` have also been removed.
- Remove `--triage` from scan commands. ModelAudit no longer sends README or model-card text and findings to OpenAI or prints advisory classifications on stderr. It ignores `OPENAI_API_KEY` and `MODELAUDIT_TRIAGE_MODEL` for scans. Existing `--no-triage` commands still work. Review static findings in the usual text, JSON or SARIF report.
- Removed Promptfoo Cloud account management from ModelAudit. The `auth login`, `auth logout`, `auth whoami` and hidden `delegate-info` commands and Python `modelaudit.auth` helpers are gone. Manage cloud credentials in Promptfoo itself. ModelAudit no longer displays login prompts or reads and writes the shared account file. Existing credentials are untouched. Scanner availability depends on installed packages. Delegated invocations still skip interactive trust in local configuration.
- Removed standalone `modelaudit.analysis` APIs that the scanners never called. Direct imports of `AnomalyDetector`, `EntropyAnalyzer`, `IntegratedAnalyzer`, `SemanticAnalyzer`, `AnalysisConfidence`, `CodeRiskLevel`, and the framework, ML context and opcode scoring modules will fail. `UnifiedMLContext` keeps file metadata and model provenance but drops architecture, tensor and scoring state. Use `scan_file` or `scan_model_directory_or_file` for static security findings.
- SavedModel and MetaGraph now share graph traversal, parse-limit reporting and collection checks. MetaGraph reads attributes twice when needed to avoid holding a second copy of each value. The internal module `tf_savedmodel_scanner` no longer defines the unused `SavedModel` and `SavedModelType` placeholders or the `SavedModelGraphBudget` data class. Graph limits and counts remain available in scan metadata.
- The CLI and Python scan entry points now use a single progress callback. The separate `modelaudit.progress` package and the `BaseScanner` tracker API (`scan_with_progress`, `progress_tracker`, `get_progress_stats`, `add_progress_reporter` and `add_progress_callback`) have been removed. No built-in scanner used the tracker to report its work. This retires phase and counter statistics, weighted and checkpoint trackers, console, file and CSV reporters, and webhook, Slack, email and custom hooks. Existing hook settings no longer send notifications. For a specific scanner, call its `scan(path)` method and handle completion and errors directly. For progress, pass `progress_callback=on_progress` to `modelaudit.core.scan_model_directory_or_file` or `scan_model_streaming`. The callback receives a message and a percentage. Inspect the returned result for findings and coverage.
- The CLI still accepts `--progress` and shows the scanner's own percentage and status. Progress no longer needs a separate directory walk. Directory callbacks count scheduled files after filtering, including grouped shards. Large directories now get percentages too. The optional `directory_file_count` timing, separate item and byte bars, throughput and time estimates and Python helper `create_progress_callback_wrapper` have been removed.

  Interactive terminals now show the same scan and download status lines as redirected text output. Animated spinners, their automatic per-file updates, the `modelaudit.cli.should_show_spinner` helper and the `yaspin` dependency were removed. Use `--progress` for periodic scanner percentages. Downloads no longer animate when the cloud helper transfers a file over 100 GiB.

- The `debug` command and its JSON environment report have been removed. It duplicated scanner diagnostics and included local configuration values such as proxy URLs in bug reports. Use `modelaudit doctor --show-failed` for scanner import errors, `modelaudit --version` for the installed version and `python -m pip list` for dependency versions. Scripts that consumed `debug --json` must switch to collecting the individual values they need.
- The internal module `utils.tensorflow_compat` no longer defines the unused checkpoint wrappers `list_checkpoint_variables` and `load_checkpoint_variable`. Scanners retain their existing checkpoint support and resource limits.
- The separate Flax routing helpers `merge_flax_msgpack_overlap_findings` and `merge_inconclusive_flax_msgpack_outcome` are now one internal `merge_flax_overlaps` call in `modelaudit.scanners.archive_dispatch`. Use the normal scan entry points to include overlapping formats and scanner exclusions.
- Use NumPy 2.6 on Python 3.14 and 3.15. Python 3.12 and 3.13 retain NumPy 2.5 for TensorFlow compatibility.
- Use `analyze_cve_patterns` from `modelaudit.detectors.cve_patterns` in place of its former private alias `_analyze_cve_patterns_basic`. Both names ran the same checks.
- Use the finding’s `why` field for scanner explanations. We removed nine helpers in `modelaudit.config.explanations` that no scanner used. Direct imports of `get_pytorch_security_explanation` and the `get_cve_<year>_<number>_explanation` helpers for CVE-2019-6446, CVE-2022-25882, CVE-2022-45907, CVE-2024-27318, CVE-2024-48063, CVE-2025-23304, CVE-2025-51480 and CVE-2026-24747 no longer work.
- XGBoost inspection is now always static. Remove `enable_xgb_loading` from scanner configuration. Requests for native validation of legacy binaries now return an inconclusive result. XGBoost metadata ignores `--trust-loaders` and omits Booster-derived training details and feature importance. The `xgboost` and `all` extras retain the UBJSON decoder. If your application imports native XGBoost, add `xgboost` to its dependencies explicitly.

### Security

- 7-Zip scans now check junctions before extraction when a Python wrapper exposes archive metadata through a property or slot. Older draft results are ignored on the next scan. The built-in reader already exposed this metadata.

  When a batch of 7-Zip results fails during lookup, ModelAudit retries individual member probes. It preserves link flags even when an adapter reuses a metadata row for multiple members.

- Framed Python analysis keeps other selected code snippets when one snippet triggers a finding or reaches its analysis limit. An incomplete snippet no longer hides later findings.
- Hugging Face inventory and capped downloads now accept only full 40- or 64-character hexadecimal commit IDs as immutable revisions. Malformed IDs that Python accepted as integers now fail validation. Requested branches and tags can still resolve to a full commit ID.
- If a nested template exhausts the Jinja2 sandbox worker’s recursion limit, ModelAudit checks it for static sandbox violations and reports incomplete coverage. Clear older cached results and rescan affected templates.
- Inspect PyTorch runtime ZIP origins and Unicode model text without compiling project sources on the caller’s import path. Keras H5 Lambda and TensorFlow SavedModel PyFunc scans report incomplete coverage when embedded Python exceeds parser limits or the isolated worker is unavailable.
- Keras HDF5 scans now detect external links inside weight paths and soft-link targets without opening the referenced files. If a link name is not valid UTF-8, the scanner reports incomplete coverage and continues checking other links.
- MLflow now checks every delegated repository against the artifact allowlist. If a missing local directory appears after ModelAudit has selected a delegated download, the scan can now stop with an artifact trust error (exit 2). Retry once the directory is available so ModelAudit can verify and copy the local files itself.
- ModelAudit keeps distinct PickleScan global references when repeated members share a name and opcode offset. SARIF fingerprints for global references found after the opcode limit now include bounded Python identifiers, nesting depth and nearby execution evidence. They may appear new on the first comparison with an older report.

  ModelAudit now requires `modelaudit-picklescan>=0.3.0,<0.4.0`. Upgrade ModelAudit with its dependencies, update any separate PickleScan pin and rescan affected archives.

- ModelAudit refreshes cached results when the installed ModelAudit or PickleScan version, scanner registry versions or cache schema change. Lookups using saved keys also reject entries from older versions.
  Restart after upgrading PickleScan. Regenerate saved keys when changing scan settings and use separate caches for source builds that change scanner behavior without changing versions.
- ModelAudit retains distinct PickleScan alerts at the same offset in decoded streams. Normal cache lookups ignore reports from previous schemas.
- NeMo now counts the enclosing archive when checking TAR depth for checkpoint and configuration-referenced members. Scans that reach the configured limit report incomplete coverage.
- Preserve critical blacklist alerts in PyTorch ZIP members larger than 10 MiB when a Python caller supplies unhashable string patterns or distinct spellings that compare equal. Cached scans from older policies are ignored.
- PyTorch ZIP probes now use the current reader and member size when more bytes are needed, preserving alerts when a custom scanner switches readers after a short probe. A custom reader that loses its member size during a short read leaves the scan incomplete unless the cached bytes suffice. Rounded reads no longer cause extra Mach-O alerts for Java class headers. Older cache entries are ignored. Use separate cache directories for scanners with different policies.
- Python providers that return issues or checks through one-shot iterators now retain their findings when a scan fails. Previously, merging a failed scan could discard its only critical issue and return exit code 0.
- Reject conflicting Unicode member names and ambiguous checkpoint offsets during ZIP preflight. Skip ZIP members that cannot be decompressed with bounded output, report incomplete coverage, and preserve findings from readable siblings during ZIP analysis.
- Reject forged ZIP DEFLATE lengths in model and archive readers while preserving findings for readable siblings.
- Retain PyTorch storage findings across long sequences of scalar streams and bound repeated storage-ID checks.
- Share the scan timeout across input discovery, all inputs, aggregation and report preparation. Preserve completed findings and report incomplete coverage on expiry. This is a cooperative deadline. Stalled system calls or output writes can take longer.
- The CLI preserves PickleScan's standard library trust checks when initializing the cache, downloaders and parallel shard handling. This restores warnings for late-loaded references while keeping known standard library controls clean.
- The optional weight distribution scanner now rejects extension references before reading primitive PyTorch matrices, including extensions already cached in the Python process. These inputs produce incomplete weight analysis.

  For misaligned PyTorch metadata frames, weight analysis checks the linear stream for visible anomalies and reports incomplete coverage.

- TorchServe scans follow deep requirements chains within the MAR entry and byte limits. They read shared dependencies once, retain earlier findings and report incomplete coverage when an include falls outside those limits.
- When a PickleScan provider returns a string or integer subclass, ModelAudit checks the underlying source name, import module and pickle end position before treating a parse failure as a benign serialization tail.

### Other changes

- PyTorch RPC findings now mark `CVE-2024-5480` as rejected and omit the unsupported CVSS score and version claims. ModelAudit still flags suspicious RPC patterns. [#2385](https://github.com/promptfoo/modelaudit/issues/2385)
- Stop flagging ordinary NumPy arrays in protocol 4 pickle files when ModelAudit can verify their reconstruction and NumPy installation. [#2395](https://github.com/promptfoo/modelaudit/issues/2395)
- ModelAudit now reports both encrypted and unencrypted PKCS#8 private key headers in model data, including pickles. [#2407](https://github.com/promptfoo/modelaudit/issues/2407)
- 7-Zip scans index member metadata during bounded enumeration and reject ambiguous names. Members without a declared size can now finish bounded extraction when py7zr rewinds its output. File and cumulative byte limits still apply.
- A deeply nested or malformed R expression that prevents continuation analysis now leaves the scan inconclusive. The scanner keeps checking separate strings for visible threats.
- Archive and compressed file findings use member names in their details so temporary paths no longer cause false `updated` results with `--sarif-baseline`.
- Compressed scans now discard temporary payloads if allocation, writing, or tokenizer routing fails. When scanning a partial compressed prefix, a failed tokenizer rename now reports an incomplete scan instead of propagating an I/O exception.
- Corrupt gzip payloads in declared R serialized files now report an inconclusive decompression check when the DEFLATE stream is invalid.
- Count findings inside a file in the SBOM `risk_score`. Locations such as `model.pkl (pos 42)` and `archive.zip:member` were skipped, so a pickle file with a critical finding could be listed with a score of 0.
- CycloneDX reports retain the component type, license and ML context when Python report subclasses back typed fields with dictionary subclasses.
- Detect Hugging Face access tokens and longer OpenAI project keys containing `-` and `_`. Keep pickle framing out of credential evidence and preserve the original local context of embedded secret findings.
- Detect checksum-verified Nano (XNO) addresses with either the `nano_` or `xrb_` prefix, including in pickle strings. Public addresses in README files are informational. Embedded secret findings preserve the original local context.
- Embedded Python analysis now tracks callbacks through mixed assignments, ordered function arguments, exception handlers and nested sequence operations. It distinguishes shared lists from shallow copies, including when a helper or conditional expression returns the copy. This fixes missed critical findings and false alarms after list mutations. When nested calls or sequences exceed the tracking limit, analysis retains known callbacks where possible, reports incomplete coverage and continues inspecting later statements. The first scan after upgrading ignores older cached results.
- Flax MessagePack scans keep streamed pattern matches and evidence consistent when a binary value ends in an incomplete UTF-8 sequence. A buffered byte no longer triggers a separate check of the previous window. Code pattern findings for values now keep up to 200 unmasked characters from the original decoded window. Local results may contain credentials.
- Full file hashing now streams bounded chunks and rejects stale file identities or changes during hashing.
- Git LFS pointer checks now read up to 513 bytes from regular files only. An oversized declared object size still produces a critical pointer finding with an exact byte count when unit conversion would overflow.
- Joblib, Keras and PyTorch findings now report the published CVSS scores for CVE-2024-34997 (7.5), CVE-2026-1669 (7.1) and CVE-2026-24747 (8.8). PyTorch SETITEM findings remain critical and now show the advisory's high severity in the CVE attribution.
- Keep incomplete checks visible when other members of the same asset pass. A nonempty list of coverage reasons now counts even beside an empty singular reason. The scan cache uses the same coverage rules and rechecks incomplete shards and nested findings.
  For cache storage, return a plain report dictionary with ordinary lists or tuples of issue and check dictionaries. ModelAudit skips storage if the report or records use custom containers.
- Keep the time budget passed to each scanner within the configured timeout when converting a deadline to whole seconds.
- Keras ZIP scans now keep checking model layers when metadata contains deeply nested strings of additions or attribute lookups. Previously, these expressions could interrupt a scan before a dangerous Lambda layer was reported.
- Leave unknown invocation fields out of SARIF reports instead of writing them as `null`. The reports now pass the SARIF 2.1.0 schema, which GitHub checks before a code scanning upload.
- Match analyzed local weights across equivalent relative and absolute scan paths, avoiding false incomplete-coverage errors when scanning model indexes with dot-prefixed globs.
- ModelAudit now recognizes Tekken v7 streaming audio tokenizers and checks their vocabulary and special tokens for privacy indicators. A failed or limited inspection reports incomplete coverage.
- ModelAudit now warns when a local rule config cannot be loaded, for example because of a TOML syntax error. Before, none of its suppressions and severity overrides were applied, but the scan reported the config as in use.
- ModelAudit recognizes the official GPL-2.0 and GPL-3.0 license texts and no longer adds GPL to SBOM entries for AGPL or LGPL declarations.
- NeMo scans now follow long Hydra helper reference chains up to the analysis budget. Longer chains produce an incomplete scan instead of a Python recursion error.
- ONNX scans now report incomplete coverage if tensor inspection reaches the recursion limit during parsing.
- Paddle scans now detect suspicious text split across a read boundary after multibyte or invalid UTF-8 bytes.
- PickleScan accumulates storage evidence across pickle streams without holding every parse result in memory. Conflicts still invalidate trust and later streams still consume the shared opcode budget.
- Preserve tokenizer privacy checks for compressed Tekken JSON files, including nested wrappers and trusted Hugging Face cache aliases. Previously cached results are rescanned so the restored checks run after a source update.
- PyTorch ZIP scans avoid repeatedly searching the same tensor bytes for missing pickle opcodes. Probe boundaries and analysis limits are unchanged.
- R scans now reuse checks for chained calls and repeated subscripts. Grouped calls such as `(list)(token = "standard")` can span commented lines without hiding later execution findings.
- Raw PyTorch binary scans now check for new code matches in each overlapping chunk and use less memory when executable signatures repeat.
- Recognize fully validated SafeTensors shard indexes as manifests when they exceed the JAX JSON routing prefix. Keep ambiguous indexes on the existing scan path.
- SARIF findings inside a file, such as `model.pkl (pos 42)` or `archive.zip:member`, now link to the scanned file. The full location is kept as a logical location. Baselines from older versions still match.
- SARIF now reflects coverage and rule severity finalized while a custom provider supplies hashes and descriptions. This avoids reporting a successful invocation when the provider marks a scan incomplete. A deferred issue type now produces a consistent rule ID so that the report can be written with its help and suggested fix.
- SARIF output no longer fails when a scanned file or TAR member has a name that is not valid UTF-8.
- SBOM generation scores each component after reading its metadata, so lazy providers can finish assigning producer locations. The legacy API now uses those locations consistently for issues supplied as dictionaries, `ChainMap`, `UserDict` or `MappingProxyType` records.

  Both SBOM APIs preserve findings and risk scores when a streamed path is inaccessible. They omit the hash and report a size of zero if a permission error or symlink loop prevents verification. A confirmed missing stream still uses the recorded size and hash.

- Scanning concatenated zlib streams now advances to the next member when a bounded read returns both compressed input tails. Previously the scan could stall before inspecting later members.
- Skops shares loader vulnerability reporting and bounded ZIP read diagnostics. Repeated unreadable member names still report once while retaining every unreadable offset for nested scanning.
- Unify the debug messages for cache bypasses. Large files outside the cache size policy and files requiring unavailable HDF5 analysis now use the same “Bypassing cache for …” wording as other exclusions.
- Use the outer archive or pickle source to assign SBOM risk when a filename matches a finding’s displayed member or position.
- Weight analysis now checks PyTorch archive roots in linear time, retaining storage evidence only for competing `data.pkl` paths. Ambiguous roots still produce an incomplete analysis.
- You can now look up import rules S111–S114 with `modelaudit rules` and configure them with `--suppress` and `--severity`.
- `modelaudit metadata` now reports non-finite numbers as `null` in JSON and avoids overflow when computing the mean and standard deviation of float16 and float32 NumPy arrays.

<details>
<summary>All changes</summary>

### ⚠ BREAKING CHANGES

- retain distinct archive findings across both packages and rotate the cache schema ([#2355](https://github.com/promptfoo/modelaudit/issues/2355))
- **cli:** retire Promptfoo accounts and simplify local text reports ([#2353](https://github.com/promptfoo/modelaudit/issues/2353))
- **cli:** replace spinners with plain status and share Hugging Face setup ([#2354](https://github.com/promptfoo/modelaudit/issues/2354))
- **tensorflow:** share graph inspection and retire checkpoint wrappers ([#2317](https://github.com/promptfoo/modelaudit/issues/2317))
- remove usage analytics and preserve startup trust and provider evidence ([#2352](https://github.com/promptfoo/modelaudit/issues/2352))
- **xgboost:** keep metadata and tree inspection static ([#2307](https://github.com/promptfoo/modelaudit/issues/2307))
- share direct and archive scanner selection and overlap checks ([#2304](https://github.com/promptfoo/modelaudit/issues/2304))
- **weights:** index candidate archive roots and reuse bounded tensor blocks ([#2298](https://github.com/promptfoo/modelaudit/issues/2298))
- **progress:** use scheduled file percentages and retire BaseScanner reporters ([#2350](https://github.com/promptfoo/modelaudit/issues/2350))
- **results:** share coverage matching and remove unused public schemas ([#2273](https://github.com/promptfoo/modelaudit/issues/2273))
- retire unused detector summaries, explanations and utility types ([#2347](https://github.com/promptfoo/modelaudit/issues/2347))
- **cli:** consolidate scanner diagnostics under doctor ([#2291](https://github.com/promptfoo/modelaudit/issues/2291))
- **sources:** reject PyTorch Hub pages without fetching weights ([#2289](https://github.com/promptfoo/modelaudit/issues/2289))
- **cli:** retire OpenAI documentation triage and keep --no-triage ([#2286](https://github.com/promptfoo/modelaudit/issues/2286))
- retire standalone analysis APIs and retain scanner provenance ([#2243](https://github.com/promptfoo/modelaudit/issues/2243))

### Features

- flag Nano (XNO) receiving addresses in the secrets detector, checksum-verified ([#2379](https://github.com/promptfoo/modelaudit/issues/2379)) ([5b6e4d3](https://github.com/promptfoo/modelaudit/commit/5b6e4d34ba0a4f3478c0288f2e8e20cd95a86894))

### Bug Fixes

- **7z:** snapshot member identities and enforce bounded extraction through rewinds ([#2297](https://github.com/promptfoo/modelaudit/issues/2297)) ([97968f2](https://github.com/promptfoo/modelaudit/commit/97968f22c253daf4560fd9f4d62c9f85b8959b58))
- **archives:** name the member instead of its temporary file in finding details ([#2382](https://github.com/promptfoo/modelaudit/issues/2382)) ([66548c8](https://github.com/promptfoo/modelaudit/commit/66548c8e66e062d7945c665a8ba02e8c163d3403))
- **cache:** bind batch results and cache hits to fresh file identities ([#2267](https://github.com/promptfoo/modelaudit/issues/2267)) ([0fb1b2e](https://github.com/promptfoo/modelaudit/commit/0fb1b2e1d886ad7642d09a517e5fed5acefb201b))
- **cache:** reject retained keys from older scan policies ([#2251](https://github.com/promptfoo/modelaudit/issues/2251)) ([dd9f51f](https://github.com/promptfoo/modelaudit/commit/dd9f51f7da722e0530785158065db025f990b09b))
- **compressed:** advance at zlib EOF when both decoder tails are set ([#2252](https://github.com/promptfoo/modelaudit/issues/2252)) ([4d04867](https://github.com/promptfoo/modelaudit/commit/4d04867d14e11997e464062801218e0b760e3c1e))
- **compressed:** isolate temporary outputs and preserve original archive identities in profiles ([#2331](https://github.com/promptfoo/modelaudit/issues/2331)) ([906b64f](https://github.com/promptfoo/modelaudit/commit/906b64ff21c78c79130b3733eef6121e59097ede))
- **config:** warn when a local rule config cannot be loaded ([#2360](https://github.com/promptfoo/modelaudit/issues/2360)) ([213874e](https://github.com/promptfoo/modelaudit/commit/213874eb58905ed8711e6fc231fd0271b8bba96a))
- **core:** cap delegated timeouts at the configured budget ([#2374](https://github.com/promptfoo/modelaudit/issues/2374)) ([2eeb4e8](https://github.com/promptfoo/modelaudit/commit/2eeb4e8c3a11db3c2b4a3c503cd13caa8feb6e26))
- **core:** enforce scan deadlines through discovery, caching and reporting ([#2368](https://github.com/promptfoo/modelaudit/issues/2368)) ([d478044](https://github.com/promptfoo/modelaudit/commit/d478044717667cac8c3e5c4e9bee55933e239d4d))
- **core:** normalize weight inventory paths ([#2248](https://github.com/promptfoo/modelaudit/issues/2248)) ([fc6993a](https://github.com/promptfoo/modelaudit/commit/fc6993a1a71b403bf51d47340f707f25365257de))
- **deps:** update dependency xgboost to &gt;=3.5,&lt;3.6 ([#2359](https://github.com/promptfoo/modelaudit/issues/2359)) ([a28f715](https://github.com/promptfoo/modelaudit/commit/a28f715c097d3279fdb421c926ee54b10cbec69b))
- **deps:** update NumPy to 2.6 on Python 3.14 and 3.15 ([#2393](https://github.com/promptfoo/modelaudit/issues/2393)) ([fe04674](https://github.com/promptfoo/modelaudit/commit/fe04674344d125d8a364450b73ea6a6430de8323))
- enforce read bounds and prove EOF before trusting streamed hashes ([#2290](https://github.com/promptfoo/modelaudit/issues/2290)) ([f01bd60](https://github.com/promptfoo/modelaudit/commit/f01bd600ae91a21c8d57d68c3a3285d904bfec82))
- **huggingface:** require full ASCII hex object IDs for pinned downloads ([#2257](https://github.com/promptfoo/modelaudit/issues/2257)) ([fabf2df](https://github.com/promptfoo/modelaudit/commit/fabf2df566dc0e7b13e65264ff59df598eb851ef))
- inspect Tekken tokenizers with streaming audio settings ([#2247](https://github.com/promptfoo/modelaudit/issues/2247)) ([de87dc3](https://github.com/promptfoo/modelaudit/commit/de87dc3c841d764353c8ff205d73fc42efd95be2))
- **jinja:** retain static checks when the sandbox worker exhausts its stack ([#2254](https://github.com/promptfoo/modelaudit/issues/2254)) ([b80a4df](https://github.com/promptfoo/modelaudit/commit/b80a4df5fd97b20d815fdc01c8a9acb8b5965c97))
- **jit:** bound sequence expansion and charge for derived alias copies ([#2279](https://github.com/promptfoo/modelaudit/issues/2279)) ([aebe0c5](https://github.com/promptfoo/modelaudit/commit/aebe0c54e20023f70f046fecb0b2394fe29eca0f))
- **jit:** preserve callback identity and visit arguments in caller order ([#2277](https://github.com/promptfoo/modelaudit/issues/2277)) ([255f5bb](https://github.com/promptfoo/modelaudit/commit/255f5bbad431f02a809dc7ad8941c7a443c38a28))
- **jit:** preserve shared lists through dict copies and inline helper returns ([#2357](https://github.com/promptfoo/modelaudit/issues/2357)) ([75598e1](https://github.com/promptfoo/modelaudit/commit/75598e12ccbcfbcb9f36f9c2f285304aa22a6011))
- **jit:** retain later framed Python evidence and snippet omissions ([#2255](https://github.com/promptfoo/modelaudit/issues/2255)) ([2a5fe0d](https://github.com/promptfoo/modelaudit/commit/2a5fe0dc2fb9ca3185eebc606daa1f5100635614))
- **keras:** inspect HDF5 path components before opening weights or attributes ([#2260](https://github.com/promptfoo/modelaudit/issues/2260)) ([a35b92c](https://github.com/promptfoo/modelaudit/commit/a35b92c6b2334f9d21c0efc25cce008351b62e2a))
- **lfs:** bound pointer inspection and preserve oversized object findings ([#2259](https://github.com/promptfoo/modelaudit/issues/2259)) ([68f8ba7](https://github.com/promptfoo/modelaudit/commit/68f8ba7bbee3d6226f7251c9172ef59d80310411))
- **licenses:** detect the official GPL texts and keep GPL out of AGPL and LGPL matches ([#2389](https://github.com/promptfoo/modelaudit/issues/2389)) ([f9e2f7e](https://github.com/promptfoo/modelaudit/commit/f9e2f7ee686980823aff4e1cfb97e7910e58e4b8))
- mark the historical PyTorch RPC CVE as rejected ([#2405](https://github.com/promptfoo/modelaudit/issues/2405)) ([c05776d](https://github.com/promptfoo/modelaudit/commit/c05776dd3eacdad6f9fd0240ebfeb84d3f0bbde0))
- **metadata:** write valid JSON and avoid float16 overflow in NumPy statistics ([#2383](https://github.com/promptfoo/modelaudit/issues/2383)) ([6335e24](https://github.com/promptfoo/modelaudit/commit/6335e248e5e5c6df4b8b352bd8390fc12e732d58))
- **mlflow:** check every delegated repository against the artifact allowlist ([#2258](https://github.com/promptfoo/modelaudit/issues/2258)) ([0632c9b](https://github.com/promptfoo/modelaudit/commit/0632c9b233b2b0fc7ecb16dd888380c2fd94a5ae))
- **nemo:** bound Hydra references and share nested archive checks ([#2292](https://github.com/promptfoo/modelaudit/issues/2292)) ([420d3ec](https://github.com/promptfoo/modelaudit/commit/420d3ecf907749900f69578b1997950de1a3c241))
- **nemo:** count checkpoint and referenced members toward TAR depth ([#2253](https://github.com/promptfoo/modelaudit/issues/2253)) ([130f9e0](https://github.com/promptfoo/modelaudit/commit/130f9e020fa5e5ba8dfb2ee2f2f7fcda7cdabfa0))
- **onnx:** retain evidence and report incomplete graph and network inspection ([#2329](https://github.com/promptfoo/modelaudit/issues/2329)) ([f081554](https://github.com/promptfoo/modelaudit/commit/f081554f4f596b80beca0d9a9f70268dc3906557))
- **picklescan:** bound post-budget evidence and isolate provisional frame warnings ([#2302](https://github.com/promptfoo/modelaudit/issues/2302)) ([95edb04](https://github.com/promptfoo/modelaudit/commit/95edb041280b75e15e15466272bcd6fe55c1091e))
- **picklescan:** continue nested ZIP prefix analysis after persistent IDs ([#2376](https://github.com/promptfoo/modelaudit/issues/2376)) ([c9a4a3d](https://github.com/promptfoo/modelaudit/commit/c9a4a3d4b555c496ea2f5e3a0d9c48382445b013))
- **picklescan:** honor read policy before consuming streams ([#2282](https://github.com/promptfoo/modelaudit/issues/2282)) ([5d36fcb](https://github.com/promptfoo/modelaudit/commit/5d36fcb191a5cab7cf5e67e87b54c0ca5ee97062))
- **picklescan:** isolate source parsing and validate import resolution ([#2365](https://github.com/promptfoo/modelaudit/issues/2365)) ([19d7223](https://github.com/promptfoo/modelaudit/commit/19d7223c445fbcaf273b1ff7092f641159ef4d36))
- **picklescan:** keep escaped literal offsets on UTF-8 boundaries ([#2363](https://github.com/promptfoo/modelaudit/issues/2363)) ([551bf6d](https://github.com/promptfoo/modelaudit/commit/551bf6d559d106a4952653eba3cf1705cf738f7c))
- **picklescan:** preserve invocation identity across iterative mapping lookups ([#2314](https://github.com/promptfoo/modelaudit/issues/2314)) ([85944a2](https://github.com/promptfoo/modelaudit/commit/85944a29a072b694aeddbb618aa7f340140e52de))
- **picklescan:** recognize verified NumPy reconstruction via STACK_GLOBAL ([#2406](https://github.com/promptfoo/modelaudit/issues/2406)) ([d5e5ea9](https://github.com/promptfoo/modelaudit/commit/d5e5ea9df5145add300601fbd7879336b51aec3c))
- **picklescan:** resolve constructors across circular NumPy imports ([#2409](https://github.com/promptfoo/modelaudit/issues/2409)) ([d333d9b](https://github.com/promptfoo/modelaudit/commit/d333d9bdd6e6a4c8afe52548f71093ff1ed283c3))
- **picklescan:** track shared objects and bound native pickle evaluation ([#2364](https://github.com/promptfoo/modelaudit/issues/2364)) ([6624ab7](https://github.com/promptfoo/modelaudit/commit/6624ab7be44eeda99f9ec1a5ebeef6acee9c09ba))
- **picklescan:** validate archive views and bound scan coverage ([#2366](https://github.com/promptfoo/modelaudit/issues/2366)) ([4d3e617](https://github.com/promptfoo/modelaudit/commit/4d3e61769d21fc13371679b7acb390992dff2129))
- **picklescan:** validate ZIP storage IDs and retain evidence across provider changes ([#2333](https://github.com/promptfoo/modelaudit/issues/2333)) ([66c7343](https://github.com/promptfoo/modelaudit/commit/66c7343c2f678151052ffe4ff5643bb409191b52))
- **pytorch:** preserve streamed findings and bound ZIP tensor inspection ([#2320](https://github.com/promptfoo/modelaudit/issues/2320)) ([019c28d](https://github.com/promptfoo/modelaudit/commit/019c28d4b32ff141a8b8e1010ae2061f6633c8ee))
- **pytorch:** retain ZIP evidence across reader, link and storage checks ([#2322](https://github.com/promptfoo/modelaudit/issues/2322)) ([6fe9498](https://github.com/promptfoo/modelaudit/commit/6fe949889dbc40234025eec7e51cde99771e859c))
- **r:** bound decompression and retain later grouped-call evidence ([#2265](https://github.com/promptfoo/modelaudit/issues/2265)) ([0471eb5](https://github.com/promptfoo/modelaudit/commit/0471eb5e6268caed33a2f54e4a84c33e2831fbfe))
- report the CVSS scores from the CVE records for three CVEs ([#2387](https://github.com/promptfoo/modelaudit/issues/2387)) ([c5e8797](https://github.com/promptfoo/modelaudit/commit/c5e8797afda9f0ca24a37f4234f7acf6b1ea03d0))
- **results:** keep incomplete grouped checks and reject partial cache entries ([#2262](https://github.com/promptfoo/modelaudit/issues/2262)) ([1d4aa65](https://github.com/promptfoo/modelaudit/commit/1d4aa653a94f69a4f766239174b7d07f29dffaa4))
- **results:** preserve critical findings across deferred provider reads ([#2261](https://github.com/promptfoo/modelaudit/issues/2261)) ([17c79d8](https://github.com/promptfoo/modelaudit/commit/17c79d8dc8b06d205cd7316dc770f855fda7a4e2))
- retain distinct archive findings across both packages and rotate the cache schema ([#2355](https://github.com/promptfoo/modelaudit/issues/2355)) ([00a43f7](https://github.com/promptfoo/modelaudit/commit/00a43f75a5356d80e15b78d0267db0b0593ff74c))
- route validated large SafeTensors indexes as manifests ([#2394](https://github.com/promptfoo/modelaudit/issues/2394)) ([5849c34](https://github.com/promptfoo/modelaudit/commit/5849c34c35a988b03e3ecf25220af00eb0ac299b))
- **rules:** register the import rule codes S111 to S114 ([#2388](https://github.com/promptfoo/modelaudit/issues/2388)) ([3b6a77c](https://github.com/promptfoo/modelaudit/commit/3b6a77c0ab981adf75d2cda9ba2d10afa62ebedb))
- **sarif:** link findings inside a file to the scanned file ([#2380](https://github.com/promptfoo/modelaudit/issues/2380)) ([a83ecb6](https://github.com/promptfoo/modelaudit/commit/a83ecb61a1d242fea41b09bcd4b47728f66a84e2))
- **sarif:** omit unknown invocation fields instead of writing null ([#2369](https://github.com/promptfoo/modelaudit/issues/2369)) ([bfff227](https://github.com/promptfoo/modelaudit/commit/bfff227932adb0228a6d1bfc73d6518a4ef1d501))
- **sarif:** report findings in files with undecodable names ([#2381](https://github.com/promptfoo/modelaudit/issues/2381)) ([32fdcfb](https://github.com/promptfoo/modelaudit/commit/32fdcfb625c0912ffe9c5374edb8f19a6a51ccc6))
- **sbom:** bind component digests to a stable root and verify stream absence ([#2284](https://github.com/promptfoo/modelaudit/issues/2284)) ([81032f4](https://github.com/promptfoo/modelaudit/commit/81032f49ea74091310f320a0b5f2ae8cd49f146c))
- **sbom:** count findings inside a file in its risk score ([#2370](https://github.com/promptfoo/modelaudit/issues/2370)) ([9f000cd](https://github.com/promptfoo/modelaudit/commit/9f000cd3954182e19def3c6dfb493b3f1cbda2c5))
- **sbom:** honor trusted producer locations from mapping records ([#2281](https://github.com/promptfoo/modelaudit/issues/2281)) ([1e45fe6](https://github.com/promptfoo/modelaudit/commit/1e45fe6c09e6736a0fc923305bec124f02d306c1))
- **sbom:** score the reported archive or pickle source ([#2373](https://github.com/promptfoo/modelaudit/issues/2373)) ([7d268f8](https://github.com/promptfoo/modelaudit/commit/7d268f864539a3333bb4459ca857bd34a5d269f9))
- **scanners:** enforce archive and companion checks in ModelAudit ([#2367](https://github.com/promptfoo/modelaudit/issues/2367)) ([63e6a8d](https://github.com/promptfoo/modelaudit/commit/63e6a8d4fef9d70188588076075cacb9b12f39c2))
- **scanners:** retain findings across bounded Paddle and PyTorch windows ([#2266](https://github.com/promptfoo/modelaudit/issues/2266)) ([a7da94a](https://github.com/promptfoo/modelaudit/commit/a7da94a3613fcf1e486affb364a96b18c39288e5))
- **secrets:** detect Hugging Face tokens and current OpenAI project keys ([#2390](https://github.com/promptfoo/modelaudit/issues/2390)) ([fe40e48](https://github.com/promptfoo/modelaudit/commit/fe40e48a93bd6b6602680e15dbdd0452eabde076))
- **secrets:** detect PKCS[#8](https://github.com/promptfoo/modelaudit/issues/8) private keys ([#2407](https://github.com/promptfoo/modelaudit/issues/2407)) ([499ae94](https://github.com/promptfoo/modelaudit/commit/499ae94a6bd5daa4d44ee9a5636b9448f3f958b2))
- **tokenizer:** preserve compressed Tekken privacy checks ([#2361](https://github.com/promptfoo/modelaudit/issues/2361)) ([7fa6e1d](https://github.com/promptfoo/modelaudit/commit/7fa6e1ddd90f258f7ae6c66c1da0ef71947f2810))
- **torchserve:** bound requirements traversal by admitted MAR entries and bytes ([#2256](https://github.com/promptfoo/modelaudit/issues/2256)) ([c1f7c77](https://github.com/promptfoo/modelaudit/commit/c1f7c7713f7e8c913917946fd6fe5049e3076d7a))
- **weights:** block pickle extension codes and report misaligned frames ([#2264](https://github.com/promptfoo/modelaudit/issues/2264)) ([1b9c962](https://github.com/promptfoo/modelaudit/commit/1b9c962a751217f48298ed0f012b4ff46818be8b))

### Code Refactoring

- **cli:** consolidate scanner diagnostics under doctor ([#2291](https://github.com/promptfoo/modelaudit/issues/2291)) ([1969de7](https://github.com/promptfoo/modelaudit/commit/1969de7b28731e96c4b17b1d5cb62fc110b969b2))
- **cli:** replace spinners with plain status and share Hugging Face setup ([#2354](https://github.com/promptfoo/modelaudit/issues/2354)) ([3efaabb](https://github.com/promptfoo/modelaudit/commit/3efaabb8302952a97ae9c5f55b73448b08ad0db2))
- **cli:** retire OpenAI documentation triage and keep --no-triage ([#2286](https://github.com/promptfoo/modelaudit/issues/2286)) ([fcc55bf](https://github.com/promptfoo/modelaudit/commit/fcc55bfc998b0d9ceaceee9f5a49f0bea71c6de3))
- **cli:** retire Promptfoo accounts and simplify local text reports ([#2353](https://github.com/promptfoo/modelaudit/issues/2353)) ([ed867a2](https://github.com/promptfoo/modelaudit/commit/ed867a2d856b24fab5080098432592d40659a18f))
- **progress:** use scheduled file percentages and retire BaseScanner reporters ([#2350](https://github.com/promptfoo/modelaudit/issues/2350)) ([230e71a](https://github.com/promptfoo/modelaudit/commit/230e71a9c4a8ad70ea33450e7b10805b6d4b0497))
- remove usage analytics and preserve startup trust and provider evidence ([#2352](https://github.com/promptfoo/modelaudit/issues/2352)) ([da3775d](https://github.com/promptfoo/modelaudit/commit/da3775d99836638b04af033ee67038e787d23874))
- **results:** share coverage matching and remove unused public schemas ([#2273](https://github.com/promptfoo/modelaudit/issues/2273)) ([6a18e8c](https://github.com/promptfoo/modelaudit/commit/6a18e8cfd6959a3344a7abc0888218026fe13a3e))
- retire standalone analysis APIs and retain scanner provenance ([#2243](https://github.com/promptfoo/modelaudit/issues/2243)) ([2d0e7e3](https://github.com/promptfoo/modelaudit/commit/2d0e7e3240c653bb9fefe43d8fd532e3c674fb1a))
- retire unused detector summaries, explanations and utility types ([#2347](https://github.com/promptfoo/modelaudit/issues/2347)) ([22704b5](https://github.com/promptfoo/modelaudit/commit/22704b54b507754e457d3fd646fda7a98b7a7e0b))
- share direct and archive scanner selection and overlap checks ([#2304](https://github.com/promptfoo/modelaudit/issues/2304)) ([08e6731](https://github.com/promptfoo/modelaudit/commit/08e67314796f23d638813b51519caccfd59e2b66))
- **sources:** reject PyTorch Hub pages without fetching weights ([#2289](https://github.com/promptfoo/modelaudit/issues/2289)) ([aa2e43b](https://github.com/promptfoo/modelaudit/commit/aa2e43be4b715a3680b3cab7f869c4d8e82ab66d))
- **tensorflow:** share graph inspection and retire checkpoint wrappers ([#2317](https://github.com/promptfoo/modelaudit/issues/2317)) ([1c08115](https://github.com/promptfoo/modelaudit/commit/1c081151c792ff454a2b1740be52642f6774592f))
- **weights:** index candidate archive roots and reuse bounded tensor blocks ([#2298](https://github.com/promptfoo/modelaudit/issues/2298)) ([089041c](https://github.com/promptfoo/modelaudit/commit/089041c72697e3bb22cb89842e51d7cc641cea77))
- **xgboost:** keep metadata and tree inspection static ([#2307](https://github.com/promptfoo/modelaudit/issues/2307)) ([cf5e178](https://github.com/promptfoo/modelaudit/commit/cf5e178f8790e3130891a8030760e862fb0654ac))

[Full comparison](https://github.com/promptfoo/modelaudit/compare/v0.3.3...v0.4.0)

</details>

## [0.3.3](https://github.com/promptfoo/modelaudit/compare/v0.3.2...v0.3.3) (2026-12-18)

<!-- release-note-source: 93a7e21949561e218019bff6c0358dff678ca66d -->

<!-- release-note-entries: 1 -->

### Other changes

- Show skipped and unrecognized files in the default scan summary and include per-file coverage in streaming results. Report an incomplete scan when a model index names weights that could not be analyzed.

<details>
<summary>All changes</summary>

### Bug Fixes

- show skipped files and fail scans with unchecked model weights ([#2239](https://github.com/promptfoo/modelaudit/issues/2239)) ([93a7e21](https://github.com/promptfoo/modelaudit/commit/93a7e21949561e218019bff6c0358dff678ca66d))

[Full comparison](https://github.com/promptfoo/modelaudit/compare/v0.3.2...v0.3.3)

</details>

## [0.3.2](https://github.com/promptfoo/modelaudit/compare/v0.3.1...v0.3.2) (2026-12-17)

<!-- release-note-source: ce3431f33047459325e66cae21675a5956adee42 -->

<!-- release-note-entries: 7 -->

### Security

- Prevent OCI layer scanning from parsing incomplete GNU sparse members after TAR metadata or decompression limits stop preflight, while preserving findings from completed members.

### Other changes

- Close NeMo archives and progress logs even when archive setup or a final log write fails.
- Preserve SafeTensors shard metadata and successful scan results when a relative input path contains redundant `.` components.
- Prevent a directory name from triggering a false warning when a scan stops partway through a UUID bearer header.
- Recognize modern PyTorch state dicts with byte storage and multidimensional tensors as numeric-only when the complete pickle and archive structure validate, including when embedded pickle scanning is excluded. This avoids incomplete hidden-pickle scans of ordinary tensor data while preserving scanner-selection notices.
- Report incomplete SafeTensors validation when a tensor lacks its required `shape`. Keep JSON reports readable when malformed Tekken tokenizer keys contain unpaired Unicode surrogates.
- Report per-file analysis evidence and independent SafeTensors shard results. Explain JSON routing and validation limits and allow bounded SafeTensors validation budgets in Python.

<details>
<summary>All changes</summary>

### Bug Fixes

- close NeMo archives and progress logs on errors ([#2226](https://github.com/promptfoo/modelaudit/issues/2226)) ([e718b1d](https://github.com/promptfoo/modelaudit/commit/e718b1d9476674ba52383d6dd1a6a5b94a28bc07))
- keep truncated UUID bearer headers independent of parent directories ([#2227](https://github.com/promptfoo/modelaudit/issues/2227)) ([886fd56](https://github.com/promptfoo/modelaudit/commit/886fd56222a392ae1bea7bbb08ce0afe018786b6))
- **oci:** enforce preflight budgets for sparse members ([#2229](https://github.com/promptfoo/modelaudit/issues/2229)) ([469b007](https://github.com/promptfoo/modelaudit/commit/469b007e73c6afc661129aa4e1a8f0d97b1027e4))
- report file coverage and keep SafeTensors shard results separate ([#2234](https://github.com/promptfoo/modelaudit/issues/2234)) ([d755836](https://github.com/promptfoo/modelaudit/commit/d7558365a3a8d02f3e99e1d7300905b3dca2d280))
- **safetensors:** preserve shard evidence for relative paths ([#2236](https://github.com/promptfoo/modelaudit/issues/2236)) ([30057bf](https://github.com/promptfoo/modelaudit/commit/30057bf682b66604040c491d72ce7fd70bd3b1a9))
- validate required SafeTensors shapes and escape invalid tokenizer keys ([#2237](https://github.com/promptfoo/modelaudit/issues/2237)) ([8fa8c56](https://github.com/promptfoo/modelaudit/commit/8fa8c56f7e9f77062a561ab0c3815f406c981b70))
- verify modern PyTorch state dict storage ([#2232](https://github.com/promptfoo/modelaudit/issues/2232)) ([85f551f](https://github.com/promptfoo/modelaudit/commit/85f551f1be8ce4107c9ee63bf780ec23bf0bc20b))

[Full comparison](https://github.com/promptfoo/modelaudit/compare/v0.3.1...v0.3.2)

</details>

## [0.3.1](https://github.com/promptfoo/modelaudit/compare/v0.3.0...v0.3.1) (2026-12-14)

<!-- release-note-source: 496d9bff44261bff95f04f34bba9681c2f2f4a26 -->

<!-- release-note-entries: 13 -->

### Security

- AI triage now requires `--triage` and `OPENAI_API_KEY`. A configured key alone no longer sends README or model-card findings and document text to OpenAI. This content can include secrets. Existing `--no-triage` flags continue to disable triage.
- Bound INI substitutions, inherited values and total interpolation work. If the parser exhausts the budget, scans report incomplete coverage.
- File verification now requires a full digest because sampled fingerprints can miss changes between samples. Scan reports keep SHA-256 and SHA-512 hashes on systems that disable MD5.
- Limit manifest reads to 32 MiB or the configured read limit, whichever is smaller. Scans report incomplete coverage if a manifest exceeds this budget, including when it grows after the initial size check.
- ModelAudit flags unsupported object types in Keras HDF5 attributes, reports incomplete coverage, and continues checking other weights and model configuration.
- ModelAudit now skips scan-result caching when custom hashing thresholds leave parts of a file unchecked. This prevents stale results after changes outside the sampled regions.
- OpenVINO scans now report incomplete analysis when `defusedxml` is unavailable, preventing unsafe XML entity expansion. The scanner also recognizes UTF-16 and namespaced models with forbidden entity declarations.
- Require Jinja2 3.1.6 or later for sandbox rendering. If an older or unrecognized version is installed and sandbox testing is enabled, ModelAudit retains static findings and reports incomplete coverage (exit 2 when there are no findings).

### Other changes

- Clarified how to interpret scan exit codes when a finding and incomplete coverage occur together, and added first-scan and CI examples.
- Hugging Face model selection skips an unused 64 KiB tail request for files larger than 64 KiB with a `.png`, `.jpg` or `.jpeg` extension and no PNG or JPEG signature. Denial of that request no longer interrupts selection.
- Keep operational failures when the CLI reconciles model shards across directories. A local scanner that reports an interruption still causes exit code 2 after the shard family is complete.
- Keep path validation findings with the file being scanned when a scanner is reused. Scan durations now include preflight checks.
- Scan embedded Jinja templates in YAML configuration files consistently across parent directories and count each file once.

<details>
<summary>All changes</summary>

### Bug Fixes

- bound manifest reads and INI expansion ([#2220](https://github.com/promptfoo/modelaudit/issues/2220)) ([f782f1e](https://github.com/promptfoo/modelaudit/commit/f782f1ed8afd8b8726460078e2a817eded25fbef))
- check Jinja sandbox support before rendering templates ([#2223](https://github.com/promptfoo/modelaudit/issues/2223)) ([496d9bf](https://github.com/promptfoo/modelaudit/commit/496d9bff44261bff95f04f34bba9681c2f2f4a26))
- explain scan exit status and provide a first scan ([#2214](https://github.com/promptfoo/modelaudit/issues/2214)) ([f485673](https://github.com/promptfoo/modelaudit/commit/f485673cb8660ecc85be0432c391b70b33b472a2))
- isolate scanner preflight findings between files ([#2201](https://github.com/promptfoo/modelaudit/issues/2201)) ([918140c](https://github.com/promptfoo/modelaudit/commit/918140ce573721a1c4487d47c0febe40fdf733b9))
- preserve scan failures during shard reconciliation ([#2200](https://github.com/promptfoo/modelaudit/issues/2200)) ([2c8aea9](https://github.com/promptfoo/modelaudit/commit/2c8aea97de9ddd14481cf9a06c752ae72d74a2a2))
- prevent cache reuse with sampled file hashes ([#2197](https://github.com/promptfoo/modelaudit/issues/2197)) ([ebb0dee](https://github.com/promptfoo/modelaudit/commit/ebb0dee671cf3873cfbb136b02910e96fc652bdb))
- require explicit opt-in for external document triage ([#2221](https://github.com/promptfoo/modelaudit/issues/2221)) ([dcc4da2](https://github.com/promptfoo/modelaudit/commit/dcc4da2707429429dd85174b21163517c51f6afd))
- require hardened XML parsing for OpenVINO scans ([#2224](https://github.com/promptfoo/modelaudit/issues/2224)) ([b06b7c6](https://github.com/promptfoo/modelaudit/commit/b06b7c60b6fa48678eea0ef00249f0d1c8c51692))
- scan YAML configs consistently across parent directories ([#2219](https://github.com/promptfoo/modelaudit/issues/2219)) ([8b8464f](https://github.com/promptfoo/modelaudit/commit/8b8464f986824166730d98ede2d68e424932aaa5))
- validate Keras HDF5 attribute types before reading values ([#2222](https://github.com/promptfoo/modelaudit/issues/2222)) ([b345ac1](https://github.com/promptfoo/modelaudit/commit/b345ac1f3014800b885f0f58cc4afda510b33308))
- verify full file digests and preserve SHA-2 metadata ([#2225](https://github.com/promptfoo/modelaudit/issues/2225)) ([0ad421d](https://github.com/promptfoo/modelaudit/commit/0ad421d8427d969755fac78c88cc52c50dcbe8d0))

### Performance Improvements

- avoid redundant pickle scans for SETITEM and PyTorch findings ([#2215](https://github.com/promptfoo/modelaudit/issues/2215)) ([9df41cb](https://github.com/promptfoo/modelaudit/commit/9df41cbf2fb6de9478b6eb795e13fe8fc3dbff48))
- bound OCI member extension matching ([#2211](https://github.com/promptfoo/modelaudit/issues/2211)) ([1faec37](https://github.com/promptfoo/modelaudit/commit/1faec37974756ee1639e22f926e264128bb38d28))
- compile documentation command patterns only when needed ([#2218](https://github.com/promptfoo/modelaudit/issues/2218)) ([3855717](https://github.com/promptfoo/modelaudit/commit/3855717db3a1577505be1a53c3875cb78320045a))
- reduce work on text and model format probes ([#2213](https://github.com/promptfoo/modelaudit/issues/2213)) ([de46af2](https://github.com/promptfoo/modelaudit/commit/de46af264a21d2b36b37819b661123965ce47331))
- reuse syntax and bytecode in pickle call graph analysis ([#2216](https://github.com/promptfoo/modelaudit/issues/2216)) ([7427e63](https://github.com/promptfoo/modelaudit/commit/7427e6306f7648ace484923c0e4160dd6b02a70e))

[Full comparison](https://github.com/promptfoo/modelaudit/compare/v0.3.0...v0.3.1)

</details>

## [0.3.0](https://github.com/promptfoo/modelaudit/compare/v0.2.61...v0.3.0) (2026-12-12)

<!-- release-note-source: 318123ac6661a80390905339a635b4c67388eb05 -->

<!-- release-note-entries: 4 -->

### Upgrade notes

- Python 3.10 is no longer supported. Upgrade to standard CPython 3.11–3.15 before installing ModelAudit. All supported versions now require `filelock>=4.3.3` for Hugging Face downloads.
- When ModelAudit and PickleScan release together, upgrading ModelAudit now requires at least the accompanying PickleScan version. If you pin `modelaudit-picklescan` separately, update that pin to include the new fixes.

### Other changes

- Text reports suggest next steps for incomplete scans caused by timeouts, missing dependencies or model shards, changed inputs or safety limits. Findings and exit codes stay the same. Diagnostics no longer warn about NumPy 2 by default. `modelaudit doctor --show-failed` reports h5py import errors even when the Keras scanners load. It suggests compatible builds for recognized NumPy binary incompatibilities.
- Use `--format sarif --sarif-baseline FILE` to label current findings as new, unchanged or updated against a previous ModelAudit report. Comparison preserves the scan's findings and exit code.

<details>
<summary>All changes</summary>

### ⚠ BREAKING CHANGES

- ModelAudit and PickleScan require Python 3.11 or newer.

### Features

- compare SARIF findings with an optional local baseline ([#2178](https://github.com/promptfoo/modelaudit/issues/2178)) ([0eaab26](https://github.com/promptfoo/modelaudit/commit/0eaab26de03e7298333e9aa4e39ee28c96e961a8))
- explain incomplete scans and optional parser failures ([#2185](https://github.com/promptfoo/modelaudit/issues/2185)) ([d41faa5](https://github.com/promptfoo/modelaudit/commit/d41faa564dae2ffba7db812d845da0b2ca56abe8))
- require Python 3.11 or newer ([#2179](https://github.com/promptfoo/modelaudit/issues/2179)) ([318123a](https://github.com/promptfoo/modelaudit/commit/318123ac6661a80390905339a635b4c67388eb05))

### Bug Fixes

- bound trusted pickle probe work and isolate scanner tests ([#2177](https://github.com/promptfoo/modelaudit/issues/2177)) ([a668b18](https://github.com/promptfoo/modelaudit/commit/a668b185b39b525ab04394e726c271a009179261))
- **release:** require the accompanying PickleScan version on joint releases ([#2186](https://github.com/promptfoo/modelaudit/issues/2186)) ([dcb083a](https://github.com/promptfoo/modelaudit/commit/dcb083a624f7b0f44c262fc6210bbc6ea01d73e5))

### Performance Improvements

- avoid repeated acronym backtracking in evidence parsing ([#2172](https://github.com/promptfoo/modelaudit/issues/2172)) ([2a72bc3](https://github.com/promptfoo/modelaudit/commit/2a72bc3cc3f766ca13cc26491df8ece17827f9b4))
- reuse assignment walks during call graph analysis ([#2182](https://github.com/promptfoo/modelaudit/issues/2182)) ([c34a48b](https://github.com/promptfoo/modelaudit/commit/c34a48bdfac8448d1c276ca5d09ee5f74e540bd8))
- reuse instruction paths for the original ZIP reader ([#2150](https://github.com/promptfoo/modelaudit/issues/2150)) ([f886a92](https://github.com/promptfoo/modelaudit/commit/f886a929a971570c1fa8c8fe9e14fdba34495b27))

[Full comparison](https://github.com/promptfoo/modelaudit/compare/v0.2.61...v0.3.0)

</details>

## [0.2.61](https://github.com/promptfoo/modelaudit/compare/v0.2.60...v0.2.61) (2026-12-10)

<!-- release-note-source: 59000a6ebff30b0a65dd21a2aaf6b33efbfc09e1 -->

<!-- release-note-entries: 4 -->

### Security

- ModelAudit Docker images now omit package managers, login and mount tools, Perl and shells while retaining SQLite and Debian package records. The full image still accepts Python commands.
- Preserve privacy and template checks for nested compressed tokenizers, including vocabulary files that also need binary security checks.
- Preserve tokenizer privacy and unsafe-template findings when scanning compressed tokenizer files through Hugging Face cache snapshot directories or streams.
- Upgrade Debian's login.defs and passwd for CVE-2026-135901 in all Docker images. Remove pip and ensurepip from the full and TensorFlow runtimes. Docker Compose now drops capabilities and mounts the root filesystem and model inputs read-only. The full image no longer replaces Python commands mentioning test_numpy.pkl with a file write.

<details>
<summary>All changes</summary>

### Bug Fixes

- **docker:** patch Debian shadow utilities and harden scanner runtimes ([#2144](https://github.com/promptfoo/modelaudit/issues/2144)) ([59000a6](https://github.com/promptfoo/modelaudit/commit/59000a6ebff30b0a65dd21a2aaf6b33efbfc09e1))
- **scanners:** preserve compressed Hugging Face tokenizer routing ([#2141](https://github.com/promptfoo/modelaudit/issues/2141)) ([a177365](https://github.com/promptfoo/modelaudit/commit/a177365037fd58efb1c323408fed57efec9eba82))
- **scanners:** preserve tokenizer checks in nested compressed archives ([#2115](https://github.com/promptfoo/modelaudit/issues/2115)) ([8741ae9](https://github.com/promptfoo/modelaudit/commit/8741ae9c9aa33446d8c1f61c1d46cde0ffc43c58))

[Full comparison](https://github.com/promptfoo/modelaudit/compare/v0.2.60...v0.2.61)

</details>

## [0.2.60](https://github.com/promptfoo/modelaudit/compare/v0.2.59...v0.2.60) (2026-12-08)

<!-- release-note-source: 6d80ca70e82f09456555fbe1768726a18f2849c9 -->

<!-- release-note-entries: 4 -->

### Security

- ModelAudit now requires `filelock>=4.3.3` on Python 3.11 and later. If Unix denies creation of a Hugging Face download lock, another account could previously use a symlink at that path to learn whether a private file exists. Version 4.3.3 closes this leak. Python 3.10 users should use private download and cache directories. [#2109](https://github.com/promptfoo/modelaudit/issues/2109)

### Other changes

- ModelAudit flags potentially sensitive terms in Hugging Face and SentencePiece tokenizer vocabularies. Use `--tokenizer-audit` to compare vocabulary with a local reference. Add `--tokenizer-control` to assess the effect of including a candidate dataset in tokenizer training. [#2085](https://github.com/promptfoo/modelaudit/issues/2085)
- The TensorFlow Docker image can scan SavedModels again, including models containing PyFunc operations. The image ships TensorFlow 2.22.0, and the `tensorflow` extra supports TensorFlow 2.22 on Python 3.11 and 3.12. [#2104](https://github.com/promptfoo/modelaudit/issues/2104)
- ModelAudit releases now publish Docker images for `linux/amd64` and `linux/arm64` at `ghcr.io/promptfoo/modelaudit`. Pull `latest` for the current stable release or pin a specific image by digest. [#2107](https://github.com/promptfoo/modelaudit/issues/2107)

<details>
<summary>All changes</summary>

### Features

- audit tokenizer vocabularies for privacy risks ([#2113](https://github.com/promptfoo/modelaudit/issues/2113)) ([6d80ca7](https://github.com/promptfoo/modelaudit/commit/6d80ca70e82f09456555fbe1768726a18f2849c9))

### Bug Fixes

- **deps:** require filelock 4.3.3 on Python 3.11 and later ([#2109](https://github.com/promptfoo/modelaudit/issues/2109)) ([ec5c9d9](https://github.com/promptfoo/modelaudit/commit/ec5c9d9a62612436d8f679ce68369914640a6995))
- **deps:** update dependency tensorflow to v2.22.0 ([#2104](https://github.com/promptfoo/modelaudit/issues/2104)) ([71fec2a](https://github.com/promptfoo/modelaudit/commit/71fec2a2eff6f5d6f62d9166ed6579ca4e7164c9))
- **docker:** publish multi-platform images from ModelAudit releases ([#2112](https://github.com/promptfoo/modelaudit/issues/2112)) ([582eb4c](https://github.com/promptfoo/modelaudit/commit/582eb4c9e9735d5fc52feb1112af3f36530b8b6e))

[Full comparison](https://github.com/promptfoo/modelaudit/compare/v0.2.59...v0.2.60)

</details>

## [0.2.59](https://github.com/promptfoo/modelaudit/compare/v0.2.58...v0.2.59) (2026-11-30)

<!-- release-note-source: 359e72d5813c330d29ff2894a76a2c3333110a80 -->

<!-- release-note-entries: 25 -->

### Upgrade notes

- Run the lightweight Docker image on Python 3.15. The full and TensorFlow images keep their existing Python versions. [#2065](https://github.com/promptfoo/modelaudit/issues/2065)
- The ModelAudit lockfile now selects PostHog 8. If you use a custom telemetry proxy, forward `/i/v1/analytics/events` and preserve the SDK headers and response before upgrading. [#2080](https://github.com/promptfoo/modelaudit/issues/2080)
- Enable ONNX graph scanning on Python 3.13–3.15 with the `onnx` and `all` extras. ONNX scanning requires onnx 1.23.2 or later across supported Python versions.
- GGUF/GGML scans now return `gguf_invalid_header` when the initial signature is unrecognized. A rejected file still has incomplete coverage. Consumers of `gguf_parse_incomplete` should also handle this new reason. The File Format Recognition check records the bytes read.
- PyTorch scans, including `--strict`, stop searching verified numeric tensor storage for standalone pickles. All scans check loading instructions and probe unverified storage. Update modelaudit-picklescan alongside ModelAudit for archive-local TorchScript source resolution.
- Remove ONNX weight outlier analysis from all scans, including the standalone weight distribution scanner. ONNX scans validate inline tensor sizes, graph structure, operators and external references.

### Security

- Detect dangerous deserialization targets in Keras FeatureSpace configurations, including standalone `.keras` files and preprocessors that name a callable in `class_name` (CVE-2025-1550).
- Detect executable fairseq convolution expressions assembled from same-document configuration references. Report incomplete coverage when those references cannot be inspected safely.
- Flag calls to Python 3.15’s `__lazy_import__` in plain or Base64-encoded pickle strings, including PyTorch storage members.
- JAX and Orbax checkpoint scans now report the number of paths skipped at the metadata depth limit and the first affected path. This bounds memory used by depth-limit reporting while preserving full paths for security findings.
- On POSIX systems, new `--output` and `--sbom` files are private to their owner even with a permissive umask. Overwriting a report preserves its permissions without enabling extra access inherited from the directory.
- Pickle scans and cached results use bounded reads when checking Python bytecode. A changed or nonregular cache file prevents the scanner from trusting the adjacent source.
- Pickle scans now check Python source encoding declarations before trusting a referenced module. They treat unsupported encodings and bytecode caches that could require excessive compilation of nested `finally` blocks as untrusted.
- Standalone archive scans now report dangerous JAX callbacks visible in large JSON files when the MXNet format probe is inconclusive. The scan still reports incomplete coverage beyond the inspection limit. ZIP, TAR and TorchServe MAR scans count these member bytes once.
- Upgrade the existing libzstd1 package in all Docker runtime images to include Debian's security fix for CVE-2026-124851.

### Other changes

- ModelAudit now scans sharded SafeTensors models on macOS using private APFS clones. For shards on another APFS volume, set `TMPDIR` to a private directory on that volume. If a streamed shard fails identity checks, ModelAudit reports incomplete coverage, withholds its hash and leaves the source file in place. [#2098](https://github.com/promptfoo/modelaudit/issues/2098)
- Accept scan options before file paths when omitting the `scan` command. Use `--` to scan files with names like `doctor` or `--version`.
- Avoid false critical security logs for file permission errors. Scanners that report these errors as operational failures now retain the failure reason even when the filename matches a suppressed rule.
- Caching PyTorch Hub models with many files in shared subdirectories uses fewer open file descriptors on Unix systems.
- Ignore passive URLs, domains, and IP addresses in model metadata and documentation. Continue reporting credential exposure, network calls, and configured remote destinations.
- Keras HDF5 scans now continue checking later layers for external references when a layer has an empty list of weight names.
- Legacy PyTorch scans can resolve the import warning for `_rebuild_tensor_v2` in a verified tensor state dictionary. This requires the installed PyTorch package and matching wheel hashes for its initializer and helper. ModelAudit rechecks that evidence on each scan.
- ModelAudit now inspects SentencePiece tokenizer vocabularies and normalization tables, including models whose vocabulary was extended after training, and reports incomplete validation for unsupported data.
- PyTorch ZIP reports link unverified storage blocks to dangerous calls found in their loading instructions. The troubleshooting guide explains how to provide readable pyannote source for callable analysis.
- Support standard CPython 3.15 and require modelaudit-picklescan 0.1.17 or newer to detect unsafe lazy imports. On Python 3.15, install the `h5` extra explicitly for Keras H5 scanning.

<details>
<summary>All changes</summary>

### Features

- support CPython 3.15 and detect deferred imports in pickle scans ([#2059](https://github.com/promptfoo/modelaudit/issues/2059)) ([59ea813](https://github.com/promptfoo/modelaudit/commit/59ea813feafac3b405a745bb2500b1db119fb182))
- validate recognized SentencePiece tokenizers ([#2046](https://github.com/promptfoo/modelaudit/issues/2046)) ([dba4c01](https://github.com/promptfoo/modelaudit/commit/dba4c01b42c1a7bc2302bee8ada1c044f2261bf8))

### Bug Fixes

- **cli:** accept scan options before model paths ([#2071](https://github.com/promptfoo/modelaudit/issues/2071)) ([f38da5c](https://github.com/promptfoo/modelaudit/commit/f38da5c9e4e1475833c9c5bd8689261b57a9e86a))
- **cli:** make new POSIX reports private ([#2076](https://github.com/promptfoo/modelaudit/issues/2076)) ([0d692a7](https://github.com/promptfoo/modelaudit/commit/0d692a7f5c93449868e6f8aa960b2391f472a059))
- **deps:** keep filelock updates compatible with Python 3.10 ([#2034](https://github.com/promptfoo/modelaudit/issues/2034)) ([2c999f5](https://github.com/promptfoo/modelaudit/commit/2c999f5d79de46b6af247a2acdafe7719ed952ab))
- **deps:** protect the Python 3.10 filelock compatibility check ([#2056](https://github.com/promptfoo/modelaudit/issues/2056)) ([ba1ff07](https://github.com/promptfoo/modelaudit/commit/ba1ff0711312c7c8fcb446b08b5508d84b91d189))
- **docker:** upgrade libzstd1 in runtime images ([#2094](https://github.com/promptfoo/modelaudit/issues/2094)) ([ed5b94f](https://github.com/promptfoo/modelaudit/commit/ed5b94f11e3312ab64e071dc7381a281eeb7b356))
- **fairseq:** inspect interpolated convolution expressions ([#2084](https://github.com/promptfoo/modelaudit/issues/2084)) ([2f134a0](https://github.com/promptfoo/modelaudit/commit/2f134a0def7d15c7d9494eecc29404e144fc528c))
- **gguf:** explain when a model file has an invalid header ([#2103](https://github.com/promptfoo/modelaudit/issues/2103)) ([fe41131](https://github.com/promptfoo/modelaudit/commit/fe411318eb58bc1e5f091eb5e0db5b47e3db59d4))
- ignore passive network references in model metadata ([#2091](https://github.com/promptfoo/modelaudit/issues/2091)) ([2bc7f12](https://github.com/promptfoo/modelaudit/commit/2bc7f129330f2f3792ef8f4a5e21b52444aeb745))
- **jax:** bound metadata traversal and depth-limit reports ([#2060](https://github.com/promptfoo/modelaudit/issues/2060)) ([743309c](https://github.com/promptfoo/modelaudit/commit/743309ca700bb30a1542b8562d590c33f2b766fa))
- **keras:** keep checking later layers after empty weight names ([#2089](https://github.com/promptfoo/modelaudit/issues/2089)) ([78fcd50](https://github.com/promptfoo/modelaudit/commit/78fcd50095cccd5dfa57990d459504da6d431df8))
- **keras:** share module checks and inspect FeatureSpace objects ([#2058](https://github.com/promptfoo/modelaudit/issues/2058)) ([1571871](https://github.com/promptfoo/modelaudit/commit/15718710f7e9134997b3d2b621d571f483a76a01))
- **onnx:** enable graph scanning on Python 3.13 through 3.15 ([#2068](https://github.com/promptfoo/modelaudit/issues/2068)) ([59730bd](https://github.com/promptfoo/modelaudit/commit/59730bd20b64e555424bd1196fa3bfef17df72e1))
- **onnx:** remove weight outlier analysis and validate inline tensor sizes ([#2093](https://github.com/promptfoo/modelaudit/issues/2093)) ([359e72d](https://github.com/promptfoo/modelaudit/commit/359e72d5813c330d29ff2894a76a2c3333110a80))
- **picklescan:** detect lazy import calls and share PyTorch literal matching ([#2069](https://github.com/promptfoo/modelaudit/issues/2069)) ([48c8bad](https://github.com/promptfoo/modelaudit/commit/48c8bad3f205faa9ee1fac978a9bfe36821e1f35))
- **picklescan:** share bounded reads for bytecode and scan cache validation ([#2075](https://github.com/promptfoo/modelaudit/issues/2075)) ([216377d](https://github.com/promptfoo/modelaudit/commit/216377ddb146f43073cc119ed9f1f80d32ff131f))
- **picklescan:** validate source encodings and limit bytecode recompilation ([#2078](https://github.com/promptfoo/modelaudit/issues/2078)) ([acde5b2](https://github.com/promptfoo/modelaudit/commit/acde5b22b023b6c7749204c48ebc2cfd59baad7e))
- pin macOS model shards with private APFS clones ([#2099](https://github.com/promptfoo/modelaudit/issues/2099)) ([4f4c9b0](https://github.com/promptfoo/modelaudit/commit/4f4c9b0b81937b8756e554df9aa5d9c8c8c413c8))
- preserve JAX findings in standalone archive scans ([#2057](https://github.com/promptfoo/modelaudit/issues/2057)) ([14bd3f1](https://github.com/promptfoo/modelaudit/commit/14bd3f1f042d7e0e0ba8584f892f971b7195c573))
- **pytorch:** clear warnings for verified legacy model loading ([#2101](https://github.com/promptfoo/modelaudit/issues/2101)) ([e4249ff](https://github.com/promptfoo/modelaudit/commit/e4249ff469f62195561606160cf935eea9a6d81c))
- **pytorch:** explain dangerous code in incomplete model scans ([#2102](https://github.com/promptfoo/modelaudit/issues/2102)) ([274dd1e](https://github.com/promptfoo/modelaudit/commit/274dd1eb1b4b780497df55634ace4aa1ce8f628b))
- **pytorch:** stop searching verified numeric weights for standalone pickles ([#2092](https://github.com/promptfoo/modelaudit/issues/2092)) ([342a28d](https://github.com/promptfoo/modelaudit/commit/342a28d5a60fc023553ff8b06a32644025afa112))
- **scanners:** report unreadable files without a false critical log ([#2070](https://github.com/promptfoo/modelaudit/issues/2070)) ([e50f9db](https://github.com/promptfoo/modelaudit/commit/e50f9db3b1f653922cf9211e636736e8b25b317a))
- **sources:** reuse pinned PyTorch Hub cache directories ([#2074](https://github.com/promptfoo/modelaudit/issues/2074)) ([65c3b0e](https://github.com/promptfoo/modelaudit/commit/65c3b0ea14f008f0927b263dec791050e318a59c))

[Full comparison](https://github.com/promptfoo/modelaudit/compare/v0.2.58...v0.2.59)

</details>

## [0.2.58](https://github.com/promptfoo/modelaudit/compare/v0.2.57...v0.2.58) (2026-11-20)

<!-- release-note-source: 9415dfd72ec870ed3506e6527718692adefcf2f8 -->

<!-- release-note-entries: 7 -->

### Other changes

- PyTorch ZIP scans avoid counting the same tensor-storage prefix twice against the hidden-pickle inspection work limit.
- README scans correctly classify visible hostnames near tokenizer and authentication terminology, avoiding unnecessary exhaustion of the endpoint inspection budget.
- Recognize extended SentencePiece vocabularies with BERT control tokens, complete endpoint analysis on larger model cards, count failed coverage checks in scan totals, and provide remediation guidance for missing framework source.
- Separate speculative hidden-pickle coverage in verified raw PyTorch tensors from default scan completion. Keep concrete payload findings and strict-mode incomplete coverage.
- Show incomplete coverage in scanner summaries and saved reports. Keep coverage evidence visible in nonverbose JSON and omit the success rate when coverage is incomplete.
- Treat low-confidence domains found only as passive WordPiece vocabulary tokens as informational. Preserve active and high-risk domain findings.
- Upgrade `modelaudit-picklescan` to 0.1.16 to avoid false positives for ordinary checkpoint loading operations when trusted framework libraries are installed. Upgrading ModelAudit alone can leave an older PickleScan version installed.

<details>
<summary>All changes</summary>

### Bug Fixes

- avoid rechecking identical PyTorch storage prefixes ([#2044](https://github.com/promptfoo/modelaudit/issues/2044)) ([80b1b0d](https://github.com/promptfoo/modelaudit/commit/80b1b0dd5de1e10934ae42935c5f8bb66043bfae))
- classify passive WordPiece domain tokens as informational ([#2050](https://github.com/promptfoo/modelaudit/issues/2050)) ([3e7dfa5](https://github.com/promptfoo/modelaudit/commit/3e7dfa5c967e557eab7130ae9b3757856b1f6029))
- finish tokenizer and model card scans and report incomplete checks ([#2042](https://github.com/promptfoo/modelaudit/issues/2042)) ([239e575](https://github.com/promptfoo/modelaudit/commit/239e5753281a6759bc73f4f202e2ffb6c0c78f5a))
- preserve hostname markers during endpoint classification ([#2047](https://github.com/promptfoo/modelaudit/issues/2047)) ([83fa9c9](https://github.com/promptfoo/modelaudit/commit/83fa9c9a22534376d982663af5c89a98438c5c60))
- preserve incomplete coverage in saved scan reports ([#2045](https://github.com/promptfoo/modelaudit/issues/2045)) ([9415dfd](https://github.com/promptfoo/modelaudit/commit/9415dfd72ec870ed3506e6527718692adefcf2f8))
- stop flagging normal PyTorch and Transformers checkpoints ([#2051](https://github.com/promptfoo/modelaudit/issues/2051)) ([f10748f](https://github.com/promptfoo/modelaudit/commit/f10748f32c5a2f5c1f3bd07ac283eab91a6ae12b))
- stop valid PyTorch models from failing scans ([#2043](https://github.com/promptfoo/modelaudit/issues/2043)) ([0513a46](https://github.com/promptfoo/modelaudit/commit/0513a46914eb5b19170c352be4e78e4a92ff994c))

[Full comparison](https://github.com/promptfoo/modelaudit/compare/v0.2.57...v0.2.58)

</details>

## [0.2.57](https://github.com/promptfoo/modelaudit/compare/v0.2.56...v0.2.57) (2026-11-18)

<!-- release-note-source: 754c59bb7c0b7de016efa2f0539c87980510db9c -->

<!-- release-note-entries: 11 -->

### Upgrade notes

If you already have ModelAudit installed, upgrade `modelaudit` and `modelaudit-picklescan` together to get both PyTorch fixes, including fewer false frame warnings and more accurate TorchScript findings.

```sh
python -m pip install --upgrade modelaudit==0.2.57 modelaudit-picklescan==0.1.15
```

### Security

- Avoid CVE-2026-112940 and CVE-2026-112914 in the filelock dependency. Python 3.11 and later require filelock 4.2.9 or newer. Python 3.10 uses 3.20.3, which remains affected by CVE-2026-112909 and CVE-2026-112910. [#2024](https://github.com/promptfoo/modelaudit/issues/2024)
- Detect GGUF control vectors that can trigger CVE-2026-126974 in affected llama.cpp loaders.
- Detect executable Python expressions in fairseq convolution configuration files.

<details>
<summary>Other changes</summary>

- Avoid incomplete Flax routing warnings on large ONNX weight sidecars when an existing full-file hash read rules out Flax checkpoint keys. The scanner retains coverage limits for unread bytes and independently verifies ONNX references. Direct scans can also rule out an impossible MessagePack length within a bounded prefix of a large external weight. [#2021](https://github.com/promptfoo/modelaudit/issues/2021)
- License reports give ambiguous `.pkl` files an informational reminder to check usage rights. CycloneDX includes the dataset property for a complete, statically verified sequence of training-example records. [#2023](https://github.com/promptfoo/modelaudit/issues/2023)
- Skops archives report pickle, joblib, and scikit-learn references in plain README documentation as informational. The CVE-2025-54886 finding for loader evidence recommends the upstream fix in skops 0.13.0. [#2028](https://github.com/promptfoo/modelaudit/issues/2028)
- Network references, example code, and public cryptocurrency receiving addresses in text READMEs are informational by default. Exposed credentials still produce alerts, and reports retain the underlying evidence. [#2030](https://github.com/promptfoo/modelaudit/issues/2030)
- ModelAudit reports a UUIDv4 used as a Bearer credential in a literal Authorization or Proxy-Authorization header, including headers quoted in README examples and configuration files. [#2032](https://github.com/promptfoo/modelaudit/issues/2032)
- ModelAudit distinguishes native TorchScript module and tensor reconstruction from Python imports after verifying the archive’s declaration and tensor state. A storage constructor’s installed call graph is reported as conditional in this context. Standalone pickles and unverified archives retain their security findings.
- PyTorch scans avoid a false oversized pickle frame warning when tensor bytes resemble an encoded pickle with an invalid persistent ID.
- Report when a manifest matches the Hugging Face download metadata format and the record cannot verify its associated artifact.

</details>

<details>
<summary>All changes</summary>

### Features

- support operator-reviewed README citations ([#2027](https://github.com/promptfoo/modelaudit/issues/2027)) ([593fc12](https://github.com/promptfoo/modelaudit/commit/593fc12661c7d81d79cbe6d3c6987633505c72fd))

### Bug Fixes

- **deps:** avoid affected filelock releases on Python 3.10–3.14 ([#2024](https://github.com/promptfoo/modelaudit/issues/2024)) ([7789737](https://github.com/promptfoo/modelaudit/commit/77897370647d5f2c7872b104430830b275129434))
- detect executable fairseq convolution configs ([#2040](https://github.com/promptfoo/modelaudit/issues/2040)) ([9b7e620](https://github.com/promptfoo/modelaudit/commit/9b7e620a9e4ced6fdfb848001a4c7c03398228b8))
- detect GGUF control vector integer overflow ([#2041](https://github.com/promptfoo/modelaudit/issues/2041)) ([754c59b](https://github.com/promptfoo/modelaudit/commit/754c59bb7c0b7de016efa2f0539c87980510db9c))
- **licenses:** qualify rights notices for pickle files ([#2023](https://github.com/promptfoo/modelaudit/issues/2023)) ([2e41982](https://github.com/promptfoo/modelaudit/commit/2e419823e3c8875857142b048016f0bb82d9fc9f))
- **manifest:** identify Hugging Face download records ([#2026](https://github.com/promptfoo/modelaudit/issues/2026)) ([8cd89b4](https://github.com/promptfoo/modelaudit/commit/8cd89b44c2fb1c5d1ca481dbbc14b9588c0b6c86))
- **picklescan:** qualify frame warnings from encoded probes ([#2022](https://github.com/promptfoo/modelaudit/issues/2022)) ([098e156](https://github.com/promptfoo/modelaudit/commit/098e15605af4e789185ee70d9cf7a39f69dba687))
- **pytorch:** attribute verified legacy TorchScript controls to the native loader ([#2025](https://github.com/promptfoo/modelaudit/issues/2025)) ([78936e3](https://github.com/promptfoo/modelaudit/commit/78936e307bbd71320f9d6e2d8f335dddbc3e3fa5))
- **release:** generate release metadata from protected inputs ([#2031](https://github.com/promptfoo/modelaudit/issues/2031)) ([fd1e50c](https://github.com/promptfoo/modelaudit/commit/fd1e50cc02d7235a40aed311542455ee997d6ddc))
- **routing:** rule out Flax while hashing large ONNX weights ([#2021](https://github.com/promptfoo/modelaudit/issues/2021)) ([57d052f](https://github.com/promptfoo/modelaudit/commit/57d052f0ff83cd26d688923f61ddcfbaef080be8))
- **secrets:** recognize UUIDv4 credentials in explicit Bearer headers ([#2032](https://github.com/promptfoo/modelaudit/issues/2032)) ([a8f900f](https://github.com/promptfoo/modelaudit/commit/a8f900fd42c14adf37c1f6c377ed215503eb4945))
- **skops:** report README loader references as informational ([#2028](https://github.com/promptfoo/modelaudit/issues/2028)) ([9374fc7](https://github.com/promptfoo/modelaudit/commit/9374fc78bccd8fa6d15ec212f09566c738168c73))
- **text:** report README examples and public addresses as informational ([#2030](https://github.com/promptfoo/modelaudit/issues/2030)) ([3fc0883](https://github.com/promptfoo/modelaudit/commit/3fc0883046ddaf30d987f6e8988b632839eac62a))

### Dependency updates

- The repository lockfile updates `opentelemetry-api` from 1.45.1 to 1.45.2, which fixes a denial of service in trace context parsing. [#2038](https://github.com/promptfoo/modelaudit/pull/2038) · [Security advisory](https://github.com/advisories/GHSA-mf5v-w3w3-f6cg)

### Reverts

- remove operator-reviewed README citations ([f5924ad](https://github.com/promptfoo/modelaudit/commit/f5924ad63acd2ac67359c74e287d149602e6215c))

[Full comparison](https://github.com/promptfoo/modelaudit/compare/v0.2.56...v0.2.57)

</details>

## [0.2.56](https://github.com/promptfoo/modelaudit/compare/v0.2.55...v0.2.56) (2026-11-09)

<!-- release-note-source: 8580203074372f6749ce018943bf5710c78eab0f -->

<!-- release-note-entries: 39 -->

### Highlights

- Keep the highest failed severity and its explanation when combining checks for one asset. Summaries that include informational findings now identify them as findings. [#1949](https://github.com/promptfoo/modelaudit/issues/1949)
- Avoid incomplete GGUF, GGML, and sharded model scans and skipped file hashes on Windows when an unchanged file reports different creation times through its path and its open handle. [#1971](https://github.com/promptfoo/modelaudit/issues/1971)

### Upgrade notes

- When `OPENAI_API_KEY` is set, `modelaudit scan` can send selected warning or critical README/model-card findings and available document text to OpenAI. The submitted content can include secrets. Run `modelaudit scan ./model --no-triage` to keep the scan local. Advice goes to stderr and does not change reports, verdicts, or exit codes. [#1924](https://github.com/promptfoo/modelaudit/issues/1924)
- ModelAudit also supports installations pinned to PickleScan 0.1.13. To receive the updated source-snapshot checks and pickle invocation diagnostics in this release, upgrade `modelaudit-picklescan` to at least 0.1.14 within the supported 0.1 series. [#1951](https://github.com/promptfoo/modelaudit/pull/1951) [#1931](https://github.com/promptfoo/modelaudit/issues/1931)
- Run the lightweight Docker image on Python 3.14, with pip confined to the build stage. The full image stays on Python 3.13 for TensorFlow compatibility. [#1936](https://github.com/promptfoo/modelaudit/issues/1936)

### Security

- Upgrade zlib in all Docker runtime images to include the Debian security fix. [#1939](https://github.com/promptfoo/modelaudit/issues/1939)

<details>
<summary>Other changes</summary>

- Reduce false alerts for passive model-card links, image attributes, standard misuse notices, and arXiv IDs containing port-like numbers. Preserve alerts in executable or configuration contexts and report incomplete coverage when parsing limits are reached. [#1912](https://github.com/promptfoo/modelaudit/issues/1912)
- Report routine setup commands, local inference endpoints, and documentation links in README and model-card examples as informational. Preserve alerts for suspicious destinations and documented clone-and-execute sequences. [#1913](https://github.com/promptfoo/modelaudit/issues/1913)
- Validate legacy Bitcoin address checksums before reporting a match, so unrelated identifiers such as notebook IDs do not trigger embedded-secret alerts. [#1947](https://github.com/promptfoo/modelaudit/issues/1947)
- Continue checking README and model-card URLs and credentials after a malformed link. [#1948](https://github.com/promptfoo/modelaudit/issues/1948)
- Reduce false network findings for pinned package versions, clock fields, and CSS dimensions. Suspicious port findings identify the port without inferring which service is running. [#1950](https://github.com/promptfoo/modelaudit/issues/1950)
- Recognize SentencePiece tokenizers with large trainer symbol lists and complete tiktoken rank files sharing the XGBoost model extension. [#1952](https://github.com/promptfoo/modelaudit/issues/1952)
- Attribute CVE-2025-32434 to the affected legacy PyTorch TAR loader. ZIP checkpoints still report individual pickle findings. [#1953](https://github.com/promptfoo/modelaudit/issues/1953)
- Avoid routing large native archives such as static libraries to the CoreML scanner when their bytes contain an impossible protobuf wire type. [#1954](https://github.com/promptfoo/modelaudit/issues/1954)
- Scan Python requirement manifests as text, including constraints such as `torch>=2.10.0` that could previously route to the pickle scanner. [#1955](https://github.com/promptfoo/modelaudit/issues/1955)
- With `modelaudit-picklescan` 0.1.14 or later in the supported 0.1 series, invalid non-ASCII protocol 0 persistent IDs in tensor storage no longer produce nested persistent-ID findings. [#1956](https://github.com/promptfoo/modelaudit/issues/1956)
- For storage-ID validation in large PyTorch tensor batches and legacy TorchScript v1 parameter mappings, upgrade both ModelAudit and `modelaudit-picklescan` (0.1.14 or later within the supported 0.1 series). [#1957](https://github.com/promptfoo/modelaudit/issues/1957)
- Explain when JSON parsing limits interrupt SafeTensors header validation and when YAML safe loading prevents template extraction. [#1958](https://github.com/promptfoo/modelaudit/issues/1958)
- Avoid checkpoint routing errors on logs, JSON Lines datasets, tokenizer vocabularies, PCM audio, and native binaries. Keep inspecting possible serialized payloads in mixed-format files. [#1959](https://github.com/promptfoo/modelaudit/issues/1959)
- Stop flagging licenses as incompatible solely because they lack OSI approval. Distinguish Creative Commons Attribution from ShareAlike and NonCommercial declarations, recognize RAIL names at word boundaries, and count each file once when reporting deprecated identifiers. [#1960](https://github.com/promptfoo/modelaudit/issues/1960)
- Jinja chat templates no longer trigger injection findings solely for declaring a formatter macro. Macro defaults and bodies are still scanned. [#1961](https://github.com/promptfoo/modelaudit/issues/1961)
- Recognize Tekken v7 vocabularies and large SafeTensors weight indexes during JSON routing. Ambiguous files still report incomplete coverage. [#1962](https://github.com/promptfoo/modelaudit/issues/1962)
- Attribute README and model-card network findings to their documentation source. Recognize passive SQL comparisons, local client examples, maintenance and classifier terminology, usage restrictions, and contact details. Preserve alerts for active uses. [#1963](https://github.com/promptfoo/modelaudit/issues/1963)
- Recognize model shard indexes, chat templates, added-token maps, Core ML package manifests, Transformers processor configurations, ModelOpt quantization and sparse-attention configurations, and Hugging Face download tree records when reporting datasets with unspecified licenses. [#1964](https://github.com/promptfoo/modelaudit/issues/1964)
- Recognize SafeTensors files whose header length resembles a pickle. Preserve warnings for reachable pickle extension lookups. [#1965](https://github.com/promptfoo/modelaudit/issues/1965)
- Correct SafeTensors missing-shard reports for manifest-declared zero-based single-shard files and mixed Hugging Face range and local scans. Report unverified tensor assignments separately from confirmed index mismatches. [#1966](https://github.com/promptfoo/modelaudit/issues/1966)
- Recognize declaration-only compiler output in legacy TorchScript ZIP archives when scanning for embedded Python code. [#1967](https://github.com/promptfoo/modelaudit/issues/1967)
- Reduce false injection findings from sentence punctuation, formatting instructions, and routine macro declarations in oversized GGUF chat templates. Report the matching signature and source offset alongside incomplete analysis. [#1968](https://github.com/promptfoo/modelaudit/issues/1968)
- Recognize one-byte F8_E4M3 tensors in GGUF files and validate their payload bounds. [#1970](https://github.com/promptfoo/modelaudit/issues/1970)
- Recognize NUL removal in the reviewed Flint chat template and record its digest in the passing check. Modified templates keep the existing obfuscation check. Describe benign classifier and GPU maintenance terms in model cards as documentation references at INFO severity. [#1992](https://github.com/promptfoo/modelaudit/issues/1992)
- With the updated standalone PickleScan package, ModelAudit reports the original byte positions of pickle references found after the opcode budget, including repeated occurrences of the same global. [#1997](https://github.com/promptfoo/modelaudit/issues/1997)
- Informational port findings in model cards and other documentation now describe the port as a documented reference. [#2000](https://github.com/promptfoo/modelaudit/issues/2000)
- Recognize large SafeTensors shard indexes as model metadata during dataset license checks. Index files containing training records still receive dataset license checks. [#2000](https://github.com/promptfoo/modelaudit/issues/2000)
- Model-card findings now classify a responsible AI disclosure about possible malware generation as informational when it appears as a standalone misuse bullet. [#2003](https://github.com/promptfoo/modelaudit/issues/2003)
- Avoid an inconclusive Flax finding on ONNX external-data files up to 128 MiB when a complete scan rules out all supported checkpoint keys. [#2008](https://github.com/promptfoo/modelaudit/issues/2008)
- ModelScope text-generation descriptors with a matching Transformers causal language model configuration are now recognized as model metadata in dataset license reports. [#2009](https://github.com/promptfoo/modelaudit/issues/2009)
- Preserve pickle findings and their original locations when a displayed byte offset is oversized. Imports at other offsets retain their own checks. [#2012](https://github.com/promptfoo/modelaudit/issues/2012)
- With the updated standalone PickleScan package, scans of pickle files with many repeated global references retain fewer bookkeeping entries. [#2018](https://github.com/promptfoo/modelaudit/issues/2018)
- With the updated standalone PickleScan package, NumPy reconstruction checks avoid repeated copies when a file contains many consecutive pickle streams. [#2019](https://github.com/promptfoo/modelaudit/issues/2019)

</details>

<details>
<summary>All changes</summary>

### Features

- **release:** build reviewed package notes with Towncrier ([#1981](https://github.com/promptfoo/modelaudit/issues/1981)) ([828ee0a](https://github.com/promptfoo/modelaudit/commit/828ee0ac4ca180b40357c0fb3cc68b3d19b70652))
- triage documentation findings when an API key is set ([#1924](https://github.com/promptfoo/modelaudit/issues/1924)) ([ef6335d](https://github.com/promptfoo/modelaudit/commit/ef6335de8deda9724602c285a85b75ccbd33d17a))

### Bug Fixes

- attribute license warnings to declared restrictions ([#1960](https://github.com/promptfoo/modelaudit/issues/1960)) ([195a5d1](https://github.com/promptfoo/modelaudit/commit/195a5d17888629bec858f89e2165ba7f4e8b065d))
- classify routine README examples as informational ([#1913](https://github.com/promptfoo/modelaudit/issues/1913)) ([5d2ae48](https://github.com/promptfoo/modelaudit/commit/5d2ae48f91f61065bc2c7e5b34ab5ff68f12c667))
- **deps:** bump brotlicffi from 1.2.0.2 to 1.2.1.0 ([#1929](https://github.com/promptfoo/modelaudit/issues/1929)) ([6f28a21](https://github.com/promptfoo/modelaudit/commit/6f28a21d85668aef5b1d12765c04ddca9913bb3a))
- **deps:** update dependency towncrier to v26 ([#1995](https://github.com/promptfoo/modelaudit/issues/1995)) ([adbe769](https://github.com/promptfoo/modelaudit/commit/adbe76929df860e8e127b9f88d52dc0d3f3f1d09))
- distinguish documented network references from model behavior ([#1963](https://github.com/promptfoo/modelaudit/issues/1963)) ([032e33b](https://github.com/promptfoo/modelaudit/commit/032e33bf263c3ffefe3bc07b8d68d37c9809d265))
- distinguish network endpoints from version, clock, and CSS literals ([#1950](https://github.com/promptfoo/modelaudit/issues/1950)) ([8f2aae3](https://github.com/promptfoo/modelaudit/commit/8f2aae374dd395ba4f706cc26eb4ccc3d2e74e8c))
- distinguish prompt prose from oversized GGUF template injection ([#1968](https://github.com/promptfoo/modelaudit/issues/1968)) ([850f24a](https://github.com/promptfoo/modelaudit/commit/850f24a7c0a541e68f6528ae8bdeda3d817b266e))
- **docker:** upgrade zlib in runtime images ([#1939](https://github.com/promptfoo/modelaudit/issues/1939)) ([5923bb5](https://github.com/promptfoo/modelaudit/commit/5923bb5a92bf6fc209e63d4ce6d17c824b3d450f))
- **gguf:** recognize F8_E4M3 tensors ([#1970](https://github.com/promptfoo/modelaudit/issues/1970)) ([17b685a](https://github.com/promptfoo/modelaudit/commit/17b685ae8dfd2a6d6a11cce6375826b27efb125e))
- handle Windows file timestamps across paths and descriptors ([#1971](https://github.com/promptfoo/modelaudit/issues/1971)) ([1d69b9f](https://github.com/promptfoo/modelaudit/commit/1d69b9f942f5950bc53fd62408bf2f29d69ab1f7))
- **jinja:** stop flagging formatter macro declarations ([#1961](https://github.com/promptfoo/modelaudit/issues/1961)) ([d20ea2c](https://github.com/promptfoo/modelaudit/commit/d20ea2ccf19c6866a031dc9463c7f8df5dd87523))
- **licenses:** recognize corroborated ModelScope generation descriptors ([#2009](https://github.com/promptfoo/modelaudit/issues/2009)) ([b91e786](https://github.com/promptfoo/modelaudit/commit/b91e786a93a72618ab9bf12858462ba793a3da2b))
- **licenses:** recognize model repository JSON metadata ([#1964](https://github.com/promptfoo/modelaudit/issues/1964)) ([2b3b090](https://github.com/promptfoo/modelaudit/commit/2b3b09029575e2c32337a4e9c318f770bd516b7b))
- **metadata:** continue scanning after malformed URLs ([#1948](https://github.com/promptfoo/modelaudit/issues/1948)) ([5be6d04](https://github.com/promptfoo/modelaudit/commit/5be6d04d663efb83046c6c59abe44f5e88459599))
- **pickle:** retain findings with oversized display positions ([#2012](https://github.com/promptfoo/modelaudit/issues/2012)) ([8580203](https://github.com/promptfoo/modelaudit/commit/8580203074372f6749ce018943bf5710c78eab0f))
- **picklescan:** describe non-allowlisted globals used in invocations ([#1951](https://github.com/promptfoo/modelaudit/issues/1951)) ([4b7cd0a](https://github.com/promptfoo/modelaudit/commit/4b7cd0ab91d5daca7f7ce3c6ee3e008963bd3de4))
- **picklescan:** preserve reference positions across the opcode budget ([#1997](https://github.com/promptfoo/modelaudit/issues/1997)) ([c700103](https://github.com/promptfoo/modelaudit/commit/c700103b8026998a640280c9d4c703758d4ed0dc))
- **picklescan:** refresh report context and explain stability failures ([#1931](https://github.com/promptfoo/modelaudit/issues/1931)) ([f9d9fff](https://github.com/promptfoo/modelaudit/commit/f9d9fffba0fad3e3cfbbebb3596f33773b238273))
- **picklescan:** reject non-ASCII protocol 0 persistent IDs ([#1956](https://github.com/promptfoo/modelaudit/issues/1956)) ([e4cfd66](https://github.com/promptfoo/modelaudit/commit/e4cfd667dea45175f0cb87e63c4c490d53d502f5))
- **picklescan:** report observed Latin-1 codec requests ([#1969](https://github.com/promptfoo/modelaudit/issues/1969)) ([76e1a8c](https://github.com/promptfoo/modelaudit/commit/76e1a8c9b754070e002893445fcf4cc868e6736f))
- **picklescan:** validate storage IDs in large PyTorch checkpoints ([#1957](https://github.com/promptfoo/modelaudit/issues/1957)) ([adc0dc4](https://github.com/promptfoo/modelaudit/commit/adc0dc47eea2e5843221143b07062cdd9ced4c44))
- preserve text routing for requirements manifests ([#1955](https://github.com/promptfoo/modelaudit/issues/1955)) ([ec2adab](https://github.com/promptfoo/modelaudit/commit/ec2adabb7223b6378f432d2be22e0e9d914d290d))
- **pytorch:** recognize legacy TorchScript declaration-only source ([#1967](https://github.com/promptfoo/modelaudit/issues/1967)) ([27f33f4](https://github.com/promptfoo/modelaudit/commit/27f33f44ff734082b1866430bd5435e839b10f79))
- **pytorch:** scope weights-only CVE attribution to the legacy TAR loader ([#1953](https://github.com/promptfoo/modelaudit/issues/1953)) ([7a89b2e](https://github.com/promptfoo/modelaudit/commit/7a89b2e673fb7296ba525a25022d202f409ca508))
- recognize legacy Tekken and large SafeTensors index JSON ([#1962](https://github.com/promptfoo/modelaudit/issues/1962)) ([4d01d9e](https://github.com/promptfoo/modelaudit/commit/4d01d9e9b7092e94300a80900567dfdf41a570db))
- **release:** keep late fragments pending and validate reviewed notes ([#2004](https://github.com/promptfoo/modelaudit/issues/2004)) ([5bdb30b](https://github.com/promptfoo/modelaudit/commit/5bdb30b549a888c36eb13eb503e8eaada16dc333))
- **release:** preserve reviewed notes on metadata retries ([#2005](https://github.com/promptfoo/modelaudit/issues/2005)) ([0def9d8](https://github.com/promptfoo/modelaudit/commit/0def9d8c41906b82fd98ae499c18212bf76cd37b))
- **results:** preserve severity and evidence in consolidated checks ([#1949](https://github.com/promptfoo/modelaudit/issues/1949)) ([3bc0474](https://github.com/promptfoo/modelaudit/commit/3bc04748a19654c706c99b7524b136eef3e43ae3))
- **routing:** distinguish SafeTensors lengths from pickle streams ([#1965](https://github.com/promptfoo/modelaudit/issues/1965)) ([1560c53](https://github.com/promptfoo/modelaudit/commit/1560c53241fd1090e8dac05ee2b2022ac4ec5308))
- **routing:** recognize validated tokenizer model files ([#1952](https://github.com/promptfoo/modelaudit/issues/1952)) ([d2fa4f9](https://github.com/promptfoo/modelaudit/commit/d2fa4f96976d3872c76b8f9dc45439074cb79d55))
- **routing:** reject invalid CoreML wire types in large native archives ([#1954](https://github.com/promptfoo/modelaudit/issues/1954)) ([0eda93a](https://github.com/promptfoo/modelaudit/commit/0eda93aea02cfad383c0f1e885e160af25a3403c))
- **routing:** rule out checkpoint formats on auxiliary files ([#1959](https://github.com/promptfoo/modelaudit/issues/1959)) ([5b12a90](https://github.com/promptfoo/modelaudit/commit/5b12a9004a4e2efb2d9e189245bc7af1ed8d0f85))
- **routing:** rule out Flax on bounded ONNX external weights ([#2008](https://github.com/promptfoo/modelaudit/issues/2008)) ([4c12818](https://github.com/promptfoo/modelaudit/commit/4c12818761dddfef78ff7db8695b5e932f9ba51b))
- **scanners:** classify large shard indexes and describe documented ports ([#2000](https://github.com/promptfoo/modelaudit/issues/2000)) ([8514611](https://github.com/promptfoo/modelaudit/commit/8514611b575eb596cb8ce5de76a94fbd2f7353db))
- **scanners:** distinguish parse limits and safe loader failures from invalid syntax ([#1958](https://github.com/promptfoo/modelaudit/issues/1958)) ([3998b8a](https://github.com/promptfoo/modelaudit/commit/3998b8aa87b103241d2e0b2a0e204c04295a8839))
- **scanners:** recognize reviewed Flint NUL removal and clarify model-card findings ([#1992](https://github.com/promptfoo/modelaudit/issues/1992)) ([8dc0a00](https://github.com/promptfoo/modelaudit/commit/8dc0a0081dea8188900375f530768840a442fcb9))
- **secrets:** validate legacy Bitcoin address checksums ([#1947](https://github.com/promptfoo/modelaudit/issues/1947)) ([62f6b2c](https://github.com/promptfoo/modelaudit/commit/62f6b2c34634c4ed45f4a600b6b6b71ee1a7cf16))
- **text:** distinguish responsible AI misuse disclosures from malware behavior ([#2003](https://github.com/promptfoo/modelaudit/issues/2003)) ([70810c1](https://github.com/promptfoo/modelaudit/commit/70810c1d065e2ffa494de3e2d1bd4e353472f772))
- **text:** reduce model-card false positives ([#1912](https://github.com/promptfoo/modelaudit/issues/1912)) ([c48e5f7](https://github.com/promptfoo/modelaudit/commit/c48e5f7584716f4d703a5e8a4b6134856d99acac))
- verify SafeTensors shard coverage against observed members ([#1966](https://github.com/promptfoo/modelaudit/issues/1966)) ([6eed2b6](https://github.com/promptfoo/modelaudit/commit/6eed2b68a3608c85d36bb954f50de5553bed91f7))

### Performance Improvements

- **picklescan:** avoid redundant work when building reports ([#2001](https://github.com/promptfoo/modelaudit/issues/2001)) ([a5ef97b](https://github.com/promptfoo/modelaudit/commit/a5ef97b1121147a5b1f88c2de89b7b76eafff332))
- **picklescan:** avoid repeated copies while traversing pickle streams ([#2019](https://github.com/promptfoo/modelaudit/issues/2019)) ([e4230d6](https://github.com/promptfoo/modelaudit/commit/e4230d65d09fd7eefc96b50b19a68be353704cb1))
- **picklescan:** bound reference tracking and avoid reducer operand copies ([#2018](https://github.com/promptfoo/modelaudit/issues/2018)) ([31d8520](https://github.com/promptfoo/modelaudit/commit/31d85203686d18affc3dfb664d683b9956c46a8d))

[Full comparison](https://github.com/promptfoo/modelaudit/compare/v0.2.55...v0.2.56)

</details>

## [0.2.55](https://github.com/promptfoo/modelaudit/compare/v0.2.54...v0.2.55) (2026-11-06)

### Highlights

- ModelAudit supports standard CPython 3.14 on Linux, macOS, and Windows. Use `metadata --table-limit` to control the number of directory entries in a metadata table.
- GGUF scans validate tensor bounds for additional ggml types and check interleaved row groups per matrix. ONNX scans retain weight coverage through bounded control-flow analysis and report incomplete coverage when a weight path cannot be established.
- Metadata JSON stays on stdout when YAML extraction falls back. Directory tables and `--security-only` retain extraction errors. Consolidated pickle results preserve individual coverage notices and member locations.

### Upgrade notes

- In Python scan results, `success` now measures completion. A completed scan can return `success=True` alongside security findings. Consumers that block a model on findings should inspect the reported issues and checks. In the CLI, exit code 1 signals security findings and 2 signals a scan error.
- Building the native pickle scanner from source requires Rust 1.85 or newer. Installing a supported prebuilt wheel does not require Rust.
- Docker runtime images include Debian APT security updates.

<details>
<summary>All changes</summary>

### Features

- **metadata:** make directory table display limits configurable ([#1896](https://github.com/promptfoo/modelaudit/issues/1896)) ([df49ca9](https://github.com/promptfoo/modelaudit/commit/df49ca90c5a10095ea405e4d769f0a18eb09210a))
- **python:** support standard CPython 3.14 in ModelAudit ([#1908](https://github.com/promptfoo/modelaudit/issues/1908)) ([58a6784](https://github.com/promptfoo/modelaudit/commit/58a67841beb8eab124dcfad457bb281597d50e75))

### Bug Fixes

- **ci:** restore Click 8.5 scanning and Windows fixtures ([#1906](https://github.com/promptfoo/modelaudit/issues/1906)) ([f996f12](https://github.com/promptfoo/modelaudit/commit/f996f12c7f3b3f338844a4380639cadc095a9c1f))
- **ci:** run branch coverage on Python 3.11 ([#1921](https://github.com/promptfoo/modelaudit/issues/1921)) ([8220211](https://github.com/promptfoo/modelaudit/commit/8220211638eca66875f73eb80d7eaa07c976a7eb))
- **deps:** update rust crate pyo3 to 0.30.0 ([#1914](https://github.com/promptfoo/modelaudit/issues/1914)) ([415819f](https://github.com/promptfoo/modelaudit/commit/415819fa0b58d097dd201c0fa3f41eba33431c78))
- **gguf:** recognize the remaining ggml tensor types ([#1909](https://github.com/promptfoo/modelaudit/issues/1909)) ([a5cbeca](https://github.com/promptfoo/modelaudit/commit/a5cbeca11d6ad3e2c9a93dd7501eddf339a36dbf))
- **gguf:** validate interleaved row groups per matrix ([#1920](https://github.com/promptfoo/modelaudit/issues/1920)) ([6a6bdba](https://github.com/promptfoo/modelaudit/commit/6a6bdba5c13def3b3368a1198bbbfde0d6d4b666))
- improve scanner coverage and preserve per-member diagnostics ([#1942](https://github.com/promptfoo/modelaudit/issues/1942)) ([71aa359](https://github.com/promptfoo/modelaudit/commit/71aa359096c83f84b8fc3831171f63ccb6a60d47))
- **metadata:** keep YAML fallback warnings out of JSON stdout ([#1895](https://github.com/promptfoo/modelaudit/issues/1895)) ([c25b6ee](https://github.com/promptfoo/modelaudit/commit/c25b6ee3b3640f7707469e930a2b319ee0f61e76))
- **metadata:** preserve extraction errors in filtered and directory output ([#1888](https://github.com/promptfoo/modelaudit/issues/1888)) ([3873627](https://github.com/promptfoo/modelaudit/commit/3873627dc8644797eb39127e3a859e5f23d6d2e7))
- **onnx:** preserve bounded control-flow weight coverage ([#1848](https://github.com/promptfoo/modelaudit/issues/1848)) ([3cdd9e0](https://github.com/promptfoo/modelaudit/commit/3cdd9e05c07593c6c68f86f214b192354877d943))
- **picklescan:** restore Click 8.5 detection and Windows test portability ([#1864](https://github.com/promptfoo/modelaudit/issues/1864)) ([2838c99](https://github.com/promptfoo/modelaudit/commit/2838c9978c2254ae699c63712b311b2491d047a7))
- **picklescan:** support standard CPython 3.14 ([#1907](https://github.com/promptfoo/modelaudit/issues/1907)) ([5cda52b](https://github.com/promptfoo/modelaudit/commit/5cda52b0698109e479d10394579cf2128bf3d577))
- **results:** report completed scans with security findings as successful ([#1941](https://github.com/promptfoo/modelaudit/issues/1941)) ([d37d506](https://github.com/promptfoo/modelaudit/commit/d37d506844d3a2107dd4c4a1a4d120a375f2821e))
- **routing:** avoid pickle false positives on license text ([#1911](https://github.com/promptfoo/modelaudit/issues/1911)) ([6128247](https://github.com/promptfoo/modelaudit/commit/6128247b084f3bb64724706ab037c7de8ab242f5))

[Detailed scanner changes at the release tag](https://github.com/promptfoo/modelaudit/blob/v0.2.55/CHANGELOG.md#unreleased) · [Full comparison](https://github.com/promptfoo/modelaudit/compare/v0.2.54...v0.2.55)

</details>

## [0.2.54](https://github.com/promptfoo/modelaudit/compare/v0.2.53...v0.2.54) (2026-10-06)

### Security

- Require GitPython 3.2.0 or newer in the `mlflow`, `all-ci`, and `all` extras and lockfile to fix `Remote.pull()` refspec option injection ([GHSA-f9j4-qggq-h239](https://github.com/gitpython-developers/GitPython/security/advisories/GHSA-f9j4-qggq-h239)).
- Require AnyIO 4.14.2 or newer in published package dependencies as well as the lockfile.

### Upgrade notes

- Scan evidence, diagnostics, and exported reports now include original credential values and configured debug paths. If you share these outputs, apply your masking policy before forwarding them.
- Callers that imported `redact_huggingface_url_for_display` or `redact_huggingface_urls_in_text` from `modelaudit.utils.sources.huggingface` or `huggingface_paths` must replace those imports with their own display policy. The two exports were removed.
- Use emitted source keys for `file_metadata` lookups; ordinary keys remain raw, while oversized source identifiers use consistent bounded identifiers. Previously masked keys are no longer aliases. Metadata values and per-source associations remain intact.
- Preserve bounded producer identity metadata separately from raw stream, Hugging Face, MLflow and directory-owner evidence, retaining historical finding fingerprints, check grouping and SBOM component semantics through saved-result round trips. Long or normalized MLflow source locations carry a stable digest within the existing display bound.

### Fixed

- Avoid repeatedly decoding literal-free scalar pickle streams during nested PyTorch storage discovery, preserving nested payload detection and scan limits.
- Preserve UTF-8 pickle GLOBAL discovery in numeric PyTorch storage operands on Python 3.10–3.12.
- Avoid incomplete PyTorch ZIP storage discovery for benign complete literals, verified padding, and impossible length-prefixed tensor bytes when no hidden payload is present.
- Preserve hidden-pickle detection across storage probe limits, nested literals, long global names, and memoized operands; report incomplete coverage without discarding suspicious or malicious verdicts when inspection limits are reached.
- Preserve benign Unicode metadata when checking line continuations without retaining a per-character copy.
- Avoid duplicate padding charges when PyTorch ZIP storage probing retries a CRC mismatch.
- Bound repeated PyTorch literal URL validation and report incomplete coverage when its shared allowance is exhausted.
- Bound malformed PyTorch GLOBAL recovery across fallback passes and preserve benign protocol-0 FLOAT operands.
- Preserve native SafeTensors routing when a valid bounded header also resembles an FDICT zlib stream.
- Avoid false incomplete pickle scans when Python lazily refreshes an import-directory cache after a change made before scanning.

### Features

- preserve raw evidence in scan output and diagnostics ([#1870](https://github.com/promptfoo/modelaudit/issues/1870)) ([86c40e4](https://github.com/promptfoo/modelaudit/commit/86c40e49b97fcc6b87b6cc44ef5e7fa15f715844))

### Bug Fixes

- avoid PyTorch storage prefix discovery gaps ([#1853](https://github.com/promptfoo/modelaudit/issues/1853)) ([fd02475](https://github.com/promptfoo/modelaudit/commit/fd024759e36f50da5d36d1d5923ad1c4cabb160d))
- **deps:** enforce GitPython and AnyIO security floors ([#1857](https://github.com/promptfoo/modelaudit/issues/1857)) ([b80c705](https://github.com/promptfoo/modelaudit/commit/b80c70516e446b48ef3e86d94910db9000539ecb))
- **picklescan:** bound repeated scalar probe work ([#1878](https://github.com/promptfoo/modelaudit/issues/1878)) ([3b63c24](https://github.com/promptfoo/modelaudit/commit/3b63c240906122cbd95f573baa3c82901a38b0cf))
- refresh importer snapshots between pickle scans ([#1877](https://github.com/promptfoo/modelaudit/issues/1877)) ([9b60dd2](https://github.com/promptfoo/modelaudit/commit/9b60dd239f7b0bd20a6016afda97275c7b40bb4f))
- **safetensors:** preserve native FDICT-shaped headers ([#1863](https://github.com/promptfoo/modelaudit/issues/1863)) ([2a5185a](https://github.com/promptfoo/modelaudit/commit/2a5185a32a3993ac6188b20a04fe6cec7cc2eddc))

## [0.2.53](https://github.com/promptfoo/modelaudit/compare/v0.2.52...v0.2.53) (2026-10-03)

### Security

- Upgrade gzip, PCRE2, SQLite, and Perl in Docker runtime images to pick up Debian security fixes.
- Upgrade locked AnyIO to 4.15.1 and GitPython to 3.1.62 to address dependency audit advisories.
- Inspect hidden ZIP archives and malicious pickle payloads in legacy GGML model variants.
- Stop reporting a ZIP polyglot for GGUF/GGML files whose tensor data merely contains an end-of-central-directory signature.
- Upgrade Debian util-linux packages in all Docker runtime images to remediate CVE-2026-53615.
- Preserve model-card network alerts when documented image examples contain code outside the reviewed generated forms.

### Bug Fixes

- avoid C&C signal for check_input_dim identifiers ([#1847](https://github.com/promptfoo/modelaudit/issues/1847)) ([f906f9a](https://github.com/promptfoo/modelaudit/commit/f906f9a90a0dc692a4d1dd5af69bf267aa47b04c))
- **cache:** ignore macOS file access-time events ([#1821](https://github.com/promptfoo/modelaudit/issues/1821)) ([b5341b5](https://github.com/promptfoo/modelaudit/commit/b5341b5a35c86edba3b315af92ea2a431700156b))
- **cache:** isolate Windows probes and stabilize nightly checks ([#1782](https://github.com/promptfoo/modelaudit/issues/1782)) ([47f94ee](https://github.com/promptfoo/modelaudit/commit/47f94eef3feba8e74c517114094e035c7ea837e8))
- **cache:** keep Windows probes out of concurrently scanned trees ([#1795](https://github.com/promptfoo/modelaudit/issues/1795)) ([c29586b](https://github.com/promptfoo/modelaudit/commit/c29586b09a29f7cf8bbba6e9e4a0a74e006cc27f))
- **cache:** preserve locked probes under directory aliases ([#1787](https://github.com/promptfoo/modelaudit/issues/1787)) ([caa2afe](https://github.com/promptfoo/modelaudit/commit/caa2afea1c2d961aef19d1b149f0c9b8fe20c72f))
- **cache:** preserve macOS entries during ancestor churn ([#1800](https://github.com/promptfoo/modelaudit/issues/1800)) ([2c3512b](https://github.com/promptfoo/modelaudit/commit/2c3512b97cf01ecbce632873cf6e1e17a64b75c3))
- **cache:** preserve Windows source fingerprint cache hits ([#1793](https://github.com/promptfoo/modelaudit/issues/1793)) ([f27ebac](https://github.com/promptfoo/modelaudit/commit/f27ebacdd4008eedf902f6ab87d9d5420a5fa66b))
- **cache:** update scan-result entries atomically on hits ([#1809](https://github.com/promptfoo/modelaudit/issues/1809)) ([a9720c0](https://github.com/promptfoo/modelaudit/commit/a9720c0af126fd2bc3f3c2f76228320336103202))
- **ci:** accept rotated pinned checkout digests ([#1799](https://github.com/promptfoo/modelaudit/issues/1799)) ([704e070](https://github.com/promptfoo/modelaudit/commit/704e07022f814953ebbf1cadb583cda29b58e6eb))
- **ci:** increase nightly correctness shard capacity ([#1866](https://github.com/promptfoo/modelaudit/issues/1866)) ([7bb0378](https://github.com/promptfoo/modelaudit/commit/7bb03789e0d821709a1d994d778617a715c2251b))
- **ci:** route hash timing test to performance lane ([#1824](https://github.com/promptfoo/modelaudit/issues/1824)) ([b4c10f2](https://github.com/promptfoo/modelaudit/commit/b4c10f2fe39a253c9d10f60fea3b8803c850db8d))
- compact ONNX runtime lineage fanout ([#1845](https://github.com/promptfoo/modelaudit/issues/1845)) ([4b7ebbc](https://github.com/promptfoo/modelaudit/commit/4b7ebbc4e179d20b1a864c6eb9b7ab2ffdee6010))
- **deps:** bump anyio from 4.13.0 to 4.14.2 ([#1855](https://github.com/promptfoo/modelaudit/issues/1855)) ([e635b8a](https://github.com/promptfoo/modelaudit/commit/e635b8ac950964d473742fe70f1bc45995d200cc))
- **deps:** bump gitpython from 3.1.51 to 3.1.54 ([#1786](https://github.com/promptfoo/modelaudit/issues/1786)) ([32de965](https://github.com/promptfoo/modelaudit/commit/32de965e4345b9749e6cd8bb88f5a7e01a08933b))
- **deps:** bump oauthlib from 3.3.1 to 4.0.0 ([#1860](https://github.com/promptfoo/modelaudit/issues/1860)) ([72d3777](https://github.com/promptfoo/modelaudit/commit/72d3777374f23165d63b6c28bb510cc2de07cd23))
- **deps:** harden audit coverage and vulnerable packages ([#1808](https://github.com/promptfoo/modelaudit/issues/1808)) ([995767e](https://github.com/promptfoo/modelaudit/commit/995767ed16bda0f6019d27b02239ed308dd669b6))
- **deps:** prevent incompatible XGBoost Renovate upgrades ([#1810](https://github.com/promptfoo/modelaudit/issues/1810)) ([ee2025e](https://github.com/promptfoo/modelaudit/commit/ee2025e3a65273b8ae3aa4f7dbb313dffac3dd89))
- **deps:** update dependency xgboost to &gt;=3.4,&lt;3.5 ([#1805](https://github.com/promptfoo/modelaudit/issues/1805)) ([e84cf95](https://github.com/promptfoo/modelaudit/commit/e84cf9566c5a6da144a17ebe7a3e30812a60184b))
- **docker:** upgrade vulnerable runtime Debian packages ([#1849](https://github.com/promptfoo/modelaudit/issues/1849)) ([fafb9fb](https://github.com/promptfoo/modelaudit/commit/fafb9fb1cbd215d8152f9863dab4c6fd4764f5ce))
- **docker:** upgrade vulnerable util-linux runtime packages ([#1813](https://github.com/promptfoo/modelaudit/issues/1813)) ([521e941](https://github.com/promptfoo/modelaudit/commit/521e94164e0e1b7ce488f0b405b7ab48404776cd))
- downgrade passive model metadata URLs ([#1837](https://github.com/promptfoo/modelaudit/issues/1837)) ([de299cf](https://github.com/promptfoo/modelaudit/commit/de299cfebc3e3597b50f98b01bb598dea408b321))
- **ggml:** detect embedded ZIP polyglot payloads ([#1780](https://github.com/promptfoo/modelaudit/issues/1780)) ([9631527](https://github.com/promptfoo/modelaudit/commit/9631527b3e81e0458fe9e0242c3178af406bfa5f))
- ignore ONNX tensor bytes for network text ([#1840](https://github.com/promptfoo/modelaudit/issues/1840)) ([12c6287](https://github.com/promptfoo/modelaudit/commit/12c6287d655cd97ba46833c6fa31f8e983ea7a4e))
- install tomli for Python 3.10 runtime ([#1843](https://github.com/promptfoo/modelaudit/issues/1843)) ([242e08b](https://github.com/promptfoo/modelaudit/commit/242e08b71c454c6e573c2ba9a060138b5a40920f))
- **joblib:** fail closed on inconclusive warning scans ([#1796](https://github.com/promptfoo/modelaudit/issues/1796)) ([a54bddc](https://github.com/promptfoo/modelaudit/commit/a54bddcb3b35feaa2d1678246da3e6bc8fbe3890))
- **mlflow:** restore SQL-backed registry support ([#1818](https://github.com/promptfoo/modelaudit/issues/1818)) ([3e4e3c9](https://github.com/promptfoo/modelaudit/commit/3e4e3c9619c07eda82543c7c288858d25d695dd9))
- **network:** block README remote-code trust bypasses ([#1788](https://github.com/promptfoo/modelaudit/issues/1788)) ([65111fe](https://github.com/promptfoo/modelaudit/commit/65111fe16b263a31e989ba327f1c84ff84c6f964))
- **network:** preserve detections in README environment files ([#1790](https://github.com/promptfoo/modelaudit/issues/1790)) ([5c1b267](https://github.com/promptfoo/modelaudit/commit/5c1b2671f372655177992fda5a35039b602d67a9))
- **network:** reject side-effectful model-card image examples ([#1825](https://github.com/promptfoo/modelaudit/issues/1825)) ([56417b8](https://github.com/promptfoo/modelaudit/commit/56417b801fc83cde10ba6d2046441af3c9636b50))
- **picklescan:** avoid scalar storage pickle false positives ([#1842](https://github.com/promptfoo/modelaudit/issues/1842)) ([7408ed1](https://github.com/promptfoo/modelaudit/commit/7408ed1ac48a202ba931a2d6efc5ac79dde4d8ed))
- **picklescan:** diagnose Windows call-graph source-stability failures ([#1789](https://github.com/promptfoo/modelaudit/issues/1789)) ([89b5024](https://github.com/promptfoo/modelaudit/commit/89b50246fc9226770d46b26e8582a6d161dc0244))
- **picklescan:** preserve nested storage probe coverage ([#1846](https://github.com/promptfoo/modelaudit/issues/1846)) ([28ad1c9](https://github.com/promptfoo/modelaudit/commit/28ad1c9b5c7b98d76b4b3db466f5c55526fd3fa7))
- **picklescan:** safely parse bounded PyTorch tensor batches ([#1783](https://github.com/promptfoo/modelaudit/issues/1783)) ([705059c](https://github.com/promptfoo/modelaudit/commit/705059c4280056a4b72106fbd474c00e270ecf0b))
- preserve caller-owned Hugging Face cache sidecars ([#1792](https://github.com/promptfoo/modelaudit/issues/1792)) ([eeb0be6](https://github.com/promptfoo/modelaudit/commit/eeb0be69336e668f2b7c341fd2d90886bb43ccdd))
- preserve ONNX shape provenance during weight analysis ([#1838](https://github.com/promptfoo/modelaudit/issues/1838)) ([54d14c3](https://github.com/promptfoo/modelaudit/commit/54d14c3ad15ca8dd3ef41f2454163e0b834f855f))
- preserve PyTorch storage import trust ([#1841](https://github.com/promptfoo/modelaudit/issues/1841)) ([a2f040e](https://github.com/promptfoo/modelaudit/commit/a2f040e5af66bde03cc31ffc3ee545dd8d96fa26))
- recognize bounded official image downloads in model cards ([#1784](https://github.com/promptfoo/modelaudit/issues/1784)) ([64d4f52](https://github.com/promptfoo/modelaudit/commit/64d4f5238573f8d96283ebb241e6ae42258f1140))
- remove tensor_name_count retention budget dimension for remote SafeTensors ([#1822](https://github.com/promptfoo/modelaudit/issues/1822)) ([4c24e17](https://github.com/promptfoo/modelaudit/commit/4c24e1701c456b2bd9256e4d09429fcacd1075fa))
- safely suppress verified Hugging Face model-card image examples ([#1791](https://github.com/promptfoo/modelaudit/issues/1791)) ([6ee2b36](https://github.com/promptfoo/modelaudit/commit/6ee2b368f029d8a9858363938068cbde766b2e2e))
- scan encoded pickle metadata within byte budget ([#1839](https://github.com/promptfoo/modelaudit/issues/1839)) ([169cd17](https://github.com/promptfoo/modelaudit/commit/169cd177a6769d5f461abc75f645bea5f5a2260d))
- **tests:** preserve fail-closed multi-array Joblib scans ([#1819](https://github.com/promptfoo/modelaudit/issues/1819)) ([217f127](https://github.com/promptfoo/modelaudit/commit/217f1270cfa115c6409823556e5170487930fb64))
- treat CoreML license references as informational ([#1852](https://github.com/promptfoo/modelaudit/issues/1852)) ([604bed5](https://github.com/promptfoo/modelaudit/commit/604bed57db2352116ff9099933e560e301d1ef11))
- trust complete legacy PyTorch storage layout ([#1850](https://github.com/promptfoo/modelaudit/issues/1850)) ([08d9fee](https://github.com/promptfoo/modelaudit/commit/08d9fee29cf671705b892ed8bb20d9e5625f742b))
- validate manual release versions before outputs ([#1794](https://github.com/promptfoo/modelaudit/issues/1794)) ([13431f6](https://github.com/promptfoo/modelaudit/commit/13431f61124178250e79552a3770de024b796a54))
- Avoid incomplete ONNX weight analysis when Gather nodes read dimensions from Shape outputs.
- Avoid incomplete ONNX weight analysis when large runtime-activation fanout only adds dynamic bookkeeping lineage.
- Treat documentation, license, and repository links in verified pickle and ONNX metadata as informational across supported Python versions while preserving active and unknown network destinations.
- Preserve incomplete-scan diagnostics for malformed or unsupported ZIP data in GGUF/GGML files, including cached scans.
- Report incomplete coverage when a GGUF/GGML source changes during scanning.
- Preserve caller-owned Hugging Face cache sidecars during streaming cleanup.
- Keep incomplete Joblib NumPy-wrapper scans failed closed when embedded pickle analysis also reports warnings.
- Upgrade XGBoost to 3.4 on Python 3.12+ while retaining XGBoost 3.2 on Python 3.10 and 3.11.
- Restore SQL-backed MLflow model registries and upgrade their vulnerable SQL parser.
- Remove `tensor_name_count` as a retention budget dimension for remote SafeTensors streaming; the `result_bytes` cap already bounds aggregate serialized size, so large multi-shard models (e.g. 141 shards) no longer fail closed prematurely.
- Avoid false-positive `urllib` network findings for model cards whose only `urlopen` use is the documented `Image.open(urlopen(...))` sample-image example.
- Upgrade vulnerable locked dependencies, use the hardened MLflow tracking client, and audit all installed CI extras.
- Avoid network false positives for bounded README examples that download sample images over HTTPS from Hugging Face.
- Preserve network security findings in README-named environment files.
- Preserve README network detections when Transformers examples enable or dynamically configure remote code execution, including through `generate(custom_generate=...)`.
- Avoid ONNX network false positives from tensor payload bytes while preserving metadata URL/IP ownership and fail-closed coverage for truncated structured extraction or unknown protobuf fields.
- Preserve Windows source-fingerprint cache hits while continuing to reject swapped or modified files.
- Prevent Windows cache identity probes from creating locked temporary files inside scanned directories.
- Preserve locked Windows cache probes reached through directory aliases while clearing stale scan results.
- Place cross-volume Windows cache identity probes near the volume root instead of the nearest ancestor of the scanned path, so a probe can no longer appear inside a directory tree that a concurrent scan is walking.
- Keep published scan-result cache entries readable when concurrent or interrupted hits update access metadata.
- Preserve macOS scan-result cache entries during unrelated temporary-file churn while rejecting replaced source files and directories.
- Keep macOS scan-result caching enabled when hashing updates a model file's access time.
- Keep scanning referenced PyTorch storage members when hidden pickle, encoded literal, frame-first, or malformed-separator payloads cross trusted probe boundaries.
- Preserve call-graph coverage for source-backed builtin aliases and non-canonical stdlib mailbox constructors.
- Scan all bounded encoded pickle metadata that fits the decoded-byte budget, avoiding incomplete PyTorch ZIP coverage on harmless small encoded tokens.
- Install `tomli` for Python 3.10 runtime environments so no-default-groups scanner installs can read ModelAudit TOML configuration.
- Avoid command-and-control false positives for generated TorchScript `_check_input_dim` identifiers while preserving actionable `check_in` detections.
- Avoid incomplete legacy PyTorch storage-layout findings after validating storage bytes when separate source-backed rebuild warnings remain.
- Treat passive built-in CoreML license-reference URLs as informational while preserving active metadata URL and command detections.
- Require `modelaudit-picklescan>=0.1.11` so root upgrades receive the released scanner fixes.

## [0.2.52](https://github.com/promptfoo/modelaudit/compare/v0.2.51...v0.2.52) (2026-07-22)

### Bug Fixes

- **cache:** retry transient identity barrier churn ([#1778](https://github.com/promptfoo/modelaudit/issues/1778)) ([72c8d22](https://github.com/promptfoo/modelaudit/commit/72c8d228876ef90f861ebdc58773dc3184d09548))
- **deps:** update GitPython to 3.1.51 ([#1774](https://github.com/promptfoo/modelaudit/issues/1774)) ([e9b331b](https://github.com/promptfoo/modelaudit/commit/e9b331b06cf0b48faa561493fb1a695fd9d3dc5c))
- **deps:** update pyasn1 to 0.6.4 ([#1772](https://github.com/promptfoo/modelaudit/issues/1772)) ([df81361](https://github.com/promptfoo/modelaudit/commit/df81361f6df8e10a22ac71f81ee2ca15f0fcc12a))
- **deps:** update setuptools to 83.0.0 ([#1773](https://github.com/promptfoo/modelaudit/issues/1773)) ([8c805ff](https://github.com/promptfoo/modelaudit/commit/8c805fff4a6edf5f913f2cf23c5e04dde6567b9c))
- harden GGUF/ZIP polyglot detection ([#1775](https://github.com/promptfoo/modelaudit/issues/1775)) ([665ed3a](https://github.com/promptfoo/modelaudit/commit/665ed3ab7c452f639c74e976c23ff0b92ea746d0))
- harden LZ4-compressed Joblib inspection ([#1776](https://github.com/promptfoo/modelaudit/issues/1776)) ([fac0ede](https://github.com/promptfoo/modelaudit/commit/fac0edee89427e05cff7d8dffec343c1140c7755)); thanks to @PowerliftLog for the report
- keep root-only release branches componentless ([#1766](https://github.com/promptfoo/modelaudit/issues/1766)) ([9b8c2ce](https://github.com/promptfoo/modelaudit/commit/9b8c2ce04388bc0b1d57d51d7cdad726ad27a9e6))
- **picklescan:** recognize uv bytes-encoded package overlays ([#1777](https://github.com/promptfoo/modelaudit/issues/1777)) ([e9910fa](https://github.com/promptfoo/modelaudit/commit/e9910fac59db6fe0d286504cc6b85ac380617e0a))
- recover root release provenance safely ([#1770](https://github.com/promptfoo/modelaudit/issues/1770)) ([1e0dcb6](https://github.com/promptfoo/modelaudit/commit/1e0dcb6e273a13aaa86f36a39b4586b0d2e3a97a))
- resolve CodeQL quality and logging findings ([#1769](https://github.com/promptfoo/modelaudit/issues/1769)) ([573bbd8](https://github.com/promptfoo/modelaudit/commit/573bbd859501147413b2804df09299dc749e3e0c))

## [0.2.51](https://github.com/promptfoo/modelaudit/compare/v0.2.50...v0.2.51) (2026-07-20)

### Bug Fixes

- recover root release build and PyPI smoke gates ([#1764](https://github.com/promptfoo/modelaudit/issues/1764)) ([fa350d9](https://github.com/promptfoo/modelaudit/commit/fa350d96d2e00e0d54c47f282b7f8e0f9660e077))

## [0.2.50](https://github.com/promptfoo/modelaudit/compare/v0.2.49...v0.2.50) (2026-07-20)

### Security

- validate Windows MLflow staging hardlinks with native file identities so aliases outside the staging tree fail closed
- treat protocol-relative report sources as remote identifiers before any Windows UNC filesystem probe
- reject premature pickle `STOP` opcodes inside Joblib NumPy wrapper streams and fail closed when wrapper validation cannot complete

### Bug Fixes

- **cache:** reuse stat without breaking public overrides ([#1732](https://github.com/promptfoo/modelaudit/issues/1732)) ([39cd664](https://github.com/promptfoo/modelaudit/commit/39cd664e3093eaf6e6b8e02ae78f4dd8c8174e3d))
- **cli:** handle startup interrupts gracefully ([#1723](https://github.com/promptfoo/modelaudit/issues/1723)) ([839c7cf](https://github.com/promptfoo/modelaudit/commit/839c7cfc501b147af30bdd284e2e3612410f6f0b))
- deep-merge partial auth config updates ([#1721](https://github.com/promptfoo/modelaudit/issues/1721)) ([8f33995](https://github.com/promptfoo/modelaudit/commit/8f3399506f8104135ed06effc34f490a68e1df7e))
- **deps:** update PyTorch to 2.13.0 for CVE-2025-3000; PyTorch-containing extras now require macOS 14 or newer on Apple Silicon and standard (GIL-enabled) CPython 3.13 or Python 3.10-3.12; CPython 3.13t is unsupported, while core-only remains available on macOS 11-13
- **deps:** require Click 8.3.3 or newer to address PYSEC-2026-2132
- **deps:** require `modelaudit-picklescan>=0.1.9` so root upgrades receive the released scanner fixes
- **deps:** update NumPy to 2.5 on Python 3.12+ while retaining NumPy 2.4 on Python 3.11, matching NumPy's supported Python versions ([#1706](https://github.com/promptfoo/modelaudit/issues/1706)) ([eeba9b8](https://github.com/promptfoo/modelaudit/commit/eeba9b84db3b1e1e257892f6a0ccaf1bd5530dce))
- **hashing:** adapt reads near scan deadlines ([#1734](https://github.com/promptfoo/modelaudit/issues/1734)) ([f23e1c0](https://github.com/promptfoo/modelaudit/commit/f23e1c030d4bdf24eb4052a0af0db8ff322ac7d1))
- **picklescan:** preserve POSIX ctime checks ([#1719](https://github.com/promptfoo/modelaudit/issues/1719)) ([cbde525](https://github.com/promptfoo/modelaudit/commit/cbde5250755288d783467420990bd9c5c15e4631))
- **picklescan:** resolve reviewed runtime `hasattr` guards without losing call-graph sinks
- **picklescan:** restore standalone CI ([#1742](https://github.com/promptfoo/modelaudit/issues/1742)) ([88632fe](https://github.com/promptfoo/modelaudit/commit/88632fe3eb113416e34cb911952ce0a56779e4fb))
- restore cross-platform nightly CI safety ([#1704](https://github.com/promptfoo/modelaudit/issues/1704)) ([9df81da](https://github.com/promptfoo/modelaudit/commit/9df81dab9aed308024b814afddb617eee6ab3b1a))

## [0.2.49](https://github.com/promptfoo/modelaudit/compare/v0.2.48...v0.2.49) (2026-06-25)

### Bug Fixes

- **picklescan:** restore Windows call-graph detection via cross-view stat identity ([#1715](https://github.com/promptfoo/modelaudit/issues/1715)) ([51c0074](https://github.com/promptfoo/modelaudit/commit/51c00742ad1c090e5a3f61c1f0c6662e66d06a40))

## [0.2.48](https://github.com/promptfoo/modelaudit/compare/v0.2.47...v0.2.48) (2026-06-24)

### Bug Fixes

- accept gzip-framed NeMo archives ([#1634](https://github.com/promptfoo/modelaudit/issues/1634)) ([7be6b46](https://github.com/promptfoo/modelaudit/commit/7be6b46a20c9689f3a6dd48530691d155998f0fb))
- audit dependencies for source changes ([#1535](https://github.com/promptfoo/modelaudit/issues/1535)) ([bf1e109](https://github.com/promptfoo/modelaudit/commit/bf1e1094fb493742de61e50f8a4cce1facb638bb))
- avoid exact-budget cloud pickle false positives ([#1595](https://github.com/promptfoo/modelaudit/issues/1595)) ([350baa0](https://github.com/promptfoo/modelaudit/commit/350baa02bb17541c38733e1adc7a4407743df6d7))
- bind direct shard cache to siblings ([#1543](https://github.com/promptfoo/modelaudit/issues/1543)) ([45bf167](https://github.com/promptfoo/modelaudit/commit/45bf1671e369f64ad9b397a9e00f31999a872d71))
- bound executorch zip scanning ([#1546](https://github.com/promptfoo/modelaudit/issues/1546)) ([ff9e1ae](https://github.com/promptfoo/modelaudit/commit/ff9e1aef042e847ed20a5dbd14c96a8550e3b467))
- bound jinja scalar range render probes ([#1553](https://github.com/promptfoo/modelaudit/issues/1553)) ([c00542e](https://github.com/promptfoo/modelaudit/commit/c00542e55de047877614931ddb2cb36058933bca))
- bound joblib decompression output ([#1522](https://github.com/promptfoo/modelaudit/issues/1522)) ([98f41b1](https://github.com/promptfoo/modelaudit/commit/98f41b1aa49ea4aac061319a9b2f8204d5bb7e7c))
- bound keras zip config traversal ([#1555](https://github.com/promptfoo/modelaudit/issues/1555)) ([6e6ba57](https://github.com/promptfoo/modelaudit/commit/6e6ba57bfe0d9fbbef5ab7b8116432353daca8b2))
- bound manifest jinja collection traversal ([#1561](https://github.com/promptfoo/modelaudit/issues/1561)) ([23b6ca2](https://github.com/promptfoo/modelaudit/commit/23b6ca20a2c857eeb37f0835aa6d2e60c4f8b31e))
- bound OCI layer extraction budgets ([#1566](https://github.com/promptfoo/modelaudit/issues/1566)) ([5f96b42](https://github.com/promptfoo/modelaudit/commit/5f96b4237dc2a9144f5b3dd8a96056efae71e06c))
- bound picklescan pytorch zip members ([#1569](https://github.com/promptfoo/modelaudit/issues/1569)) ([322c01b](https://github.com/promptfoo/modelaudit/commit/322c01b5be89e22043cee4f414eeebb502a59df6))
- bound protocol0 line operands ([#1534](https://github.com/promptfoo/modelaudit/issues/1534)) ([95e27df](https://github.com/promptfoo/modelaudit/commit/95e27dff409b0229bd3f3984a87759640a012454))
- bound sevenzip member name collection ([#1574](https://github.com/promptfoo/modelaudit/issues/1574)) ([fb36ad8](https://github.com/promptfoo/modelaudit/commit/fb36ad8077012985b1137f04ebd78be8cac3823d))
- bound stream analysis reads ([#1525](https://github.com/promptfoo/modelaudit/issues/1525)) ([d44deb8](https://github.com/promptfoo/modelaudit/commit/d44deb828deaf6659ee679752d47a4486303db93))
- bound weight distribution tensor extraction ([#1581](https://github.com/promptfoo/modelaudit/issues/1581)) ([dc0051c](https://github.com/promptfoo/modelaudit/commit/dc0051c5bd1fa22f3779b94e9624a78f46da37d1))
- calibrate legacy PyTorch storage persistent IDs ([#1652](https://github.com/promptfoo/modelaudit/issues/1652)) ([4a28b7f](https://github.com/promptfoo/modelaudit/commit/4a28b7f7a7eb5f7a91b44e1cd49f95af427c39e7))
- calibrate onnx custom domain findings ([149cde4](https://github.com/promptfoo/modelaudit/commit/149cde43764eaa91d8d6b20f6da66ca9d4987a92))
- calibrate validated ONNX alternate framing ([59ec990](https://github.com/promptfoo/modelaudit/commit/59ec990ec55f4cab8457038fe2635baac8febc51))
- **ci:** raise test job timeout for instrumented main lane ([#1625](https://github.com/promptfoo/modelaudit/issues/1625)) ([94e98ca](https://github.com/promptfoo/modelaudit/commit/94e98cae032cd075d785c52ced2c1db4742f4dc3))
- clarify and enforce telemetry privacy ([#1592](https://github.com/promptfoo/modelaudit/issues/1592)) ([33186db](https://github.com/promptfoo/modelaudit/commit/33186dbcf2ba0335d48271891b1fde32e466595c))
- classify pytorch zip symlink targets ([#1573](https://github.com/promptfoo/modelaudit/issues/1573)) ([c7e1699](https://github.com/promptfoo/modelaudit/commit/c7e1699d4b874f02e0e8eb99c881a36cbda1c927))
- classify tar link escapes as symlinks ([#1578](https://github.com/promptfoo/modelaudit/issues/1578)) ([edb65b2](https://github.com/promptfoo/modelaudit/commit/edb65b2df849474c6a1576baf14713e5de195042))
- classify text sidecar security findings ([#1465](https://github.com/promptfoo/modelaudit/issues/1465)) ([a3a561c](https://github.com/promptfoo/modelaudit/commit/a3a561c991e24fee864a7b0a37a29069cba4a7ca))
- **cli:** make streaming dry runs non-executing ([c0059d8](https://github.com/promptfoo/modelaudit/commit/c0059d8189e5d3ef1b94764f38360218050b3820))
- close authorization evidence redaction gaps ([#1596](https://github.com/promptfoo/modelaudit/issues/1596)) ([4606b59](https://github.com/promptfoo/modelaudit/commit/4606b59ee684edba81538a3305dd3f35d2276b42))
- close JIT replay review gaps ([#1519](https://github.com/promptfoo/modelaudit/issues/1519)) ([69928bc](https://github.com/promptfoo/modelaudit/commit/69928bc749bc07f4693510f274881025391ddcb1))
- close network redaction follow-up gaps ([#1518](https://github.com/promptfoo/modelaudit/issues/1518)) ([c6fa017](https://github.com/promptfoo/modelaudit/commit/c6fa0175f3771665c8f4f1cb066f8badb0a71a24))
- **cloud:** bound directory analysis before download ([#1621](https://github.com/promptfoo/modelaudit/issues/1621)) ([7bf4531](https://github.com/promptfoo/modelaudit/commit/7bf4531facd640eba05bf324a15d7f599cea01f7))
- constrain direct sharded symlink expansion ([#1463](https://github.com/promptfoo/modelaudit/issues/1463)) ([9a9f1df](https://github.com/promptfoo/modelaudit/commit/9a9f1dfd6dd760adddd20e775d6f039933c36941))
- contain cloud object download paths ([#1541](https://github.com/promptfoo/modelaudit/issues/1541)) ([17efed9](https://github.com/promptfoo/modelaudit/commit/17efed9c294b55d89344ade0a714aedfa6f05e9e))
- contain mlflow download return paths ([#1563](https://github.com/promptfoo/modelaudit/issues/1563)) ([4239134](https://github.com/promptfoo/modelaudit/commit/423913409542aa6e4c3fc5eccffb2d6b1cb1f218))
- contextualize SafeTensors license metadata ([#1661](https://github.com/promptfoo/modelaudit/issues/1661)) ([0904a91](https://github.com/promptfoo/modelaudit/commit/0904a91c414eac1bcc6cffdef528c56d160cc5fa))
- deduplicate onnx custom domain findings ([#1656](https://github.com/promptfoo/modelaudit/issues/1656)) ([2bca0c0](https://github.com/promptfoo/modelaudit/commit/2bca0c063a724239e6e74a3a6664ef7cdc9ab3c5))
- **deps:** require msgpack 1.2.1 ([#1705](https://github.com/promptfoo/modelaudit/issues/1705)) ([d028a15](https://github.com/promptfoo/modelaudit/commit/d028a154fa42a752bead01d2c58f9b343e4205cf))
- **deps:** update rust crate pyo3 to 0.29.0 [security] ([#1677](https://github.com/promptfoo/modelaudit/issues/1677)) ([a2fe49c](https://github.com/promptfoo/modelaudit/commit/a2fe49cd7fe9ef3c8d2946d1bac90344631441b2))
- detect explicit keras get_file tar extraction ([#1556](https://github.com/promptfoo/modelaudit/issues/1556)) ([e15963f](https://github.com/promptfoo/modelaudit/commit/e15963f3355aa85d04e9d7c766e7591450c56fb3))
- detect flax msgpack byte keys ([#1548](https://github.com/promptfoo/modelaudit/issues/1548)) ([e640403](https://github.com/promptfoo/modelaudit/commit/e640403c8490ebfe99abd0a723e1993ff986b1c5))
- detect operator archive Python execution paths ([#1538](https://github.com/promptfoo/modelaudit/issues/1538)) ([ae81048](https://github.com/promptfoo/modelaudit/commit/ae810485e9339aeeb2c55ff7958996ae82006fea))
- detect pickle binunicode8 setitem abuse ([#1524](https://github.com/promptfoo/modelaudit/issues/1524)) ([43d2fb8](https://github.com/promptfoo/modelaudit/commit/43d2fb80731878757b307e3fc018f7097b072fae))
- disable unsafe metadata deserialization ([#1523](https://github.com/promptfoo/modelaudit/issues/1523)) ([5cf4945](https://github.com/promptfoo/modelaudit/commit/5cf4945de43de7f977cce985410a9bb6bacce4a7))
- discover hidden executorch pickle members ([#1547](https://github.com/promptfoo/modelaudit/issues/1547)) ([1f2059f](https://github.com/promptfoo/modelaudit/commit/1f2059f72095fbc2ce44a1090eef3c2a70f152f7))
- dispatch logical model directory scanners ([45532e3](https://github.com/promptfoo/modelaudit/commit/45532e39a9d426cbc6696789cddc03c8735e2ef5))
- distrust Keras artifact runtime versions ([#1559](https://github.com/promptfoo/modelaudit/issues/1559)) ([fd38c3b](https://github.com/promptfoo/modelaudit/commit/fd38c3b2a480d555230372df0f55d8160b5c15a5))
- **docker:** preserve native architecture fallback ([#1690](https://github.com/promptfoo/modelaudit/issues/1690)) ([8a466f4](https://github.com/promptfoo/modelaudit/commit/8a466f454f696ef811db3e63a358abb370555a0c))
- **docker:** update Python digest and honor target architecture ([#1687](https://github.com/promptfoo/modelaudit/issues/1687)) ([303f7c1](https://github.com/promptfoo/modelaudit/commit/303f7c189158b9af2a5101c2130b662dc019008a))
- enforce MLflow acquisition budgets ([#1442](https://github.com/promptfoo/modelaudit/issues/1442)) ([0d38924](https://github.com/promptfoo/modelaudit/commit/0d3892483e8a74d1c0c1c4dd71da9b4395a5b63e))
- enforce MLflow artifact backend allowlist ([#1564](https://github.com/promptfoo/modelaudit/issues/1564)) ([74ebeae](https://github.com/promptfoo/modelaudit/commit/74ebeae05bed7218e02221149437210f5c425143))
- escape text output controls ([#1580](https://github.com/promptfoo/modelaudit/issues/1580)) ([164bbb9](https://github.com/promptfoo/modelaudit/commit/164bbb9f45094928cb8fb25f79b868e4c8e791cb))
- exclude Hugging Face cache sidecars ([00dcc11](https://github.com/promptfoo/modelaudit/commit/00dcc11f8b1db3b917be989e8c5ce38273bfa839))
- fail closed on capped DVC outputs ([#1472](https://github.com/promptfoo/modelaudit/issues/1472)) ([f854808](https://github.com/promptfoo/modelaudit/commit/f85480861e06d5a4868758d5306bd37e65fea07c))
- fail closed on invalid joblib trusted tails ([#1554](https://github.com/promptfoo/modelaudit/issues/1554)) ([4e957b0](https://github.com/promptfoo/modelaudit/commit/4e957b012a21e113c30a1bc8d54089a0db14f75c))
- fail closed on nested protocol0 operand limits ([#1536](https://github.com/promptfoo/modelaudit/issues/1536)) ([c018c26](https://github.com/promptfoo/modelaudit/commit/c018c2652b55dec69aaa391882862f4c455bd8bd))
- fail closed on raw detector errors ([#1457](https://github.com/promptfoo/modelaudit/issues/1457)) ([85e7c8c](https://github.com/promptfoo/modelaudit/commit/85e7c8c26d95da65b6ba6802e1859e79a42de473))
- fail closed on unresolved DVC outputs ([#1488](https://github.com/promptfoo/modelaudit/issues/1488)) ([d3dd63f](https://github.com/promptfoo/modelaudit/commit/d3dd63ffaafa1436c38788522e575ec258a0f9c7))
- fail closed when keras h5 lacks h5py ([#1432](https://github.com/promptfoo/modelaudit/issues/1432)) ([0e81de7](https://github.com/promptfoo/modelaudit/commit/0e81de7a8f98fb9b5e658c9af24351fdadd29f3c))
- fail gated Hugging Face acquisitions honestly ([#1646](https://github.com/promptfoo/modelaudit/issues/1646)) ([8192304](https://github.com/promptfoo/modelaudit/commit/819230475df9d07810b040fb1098e1f1d7145727))
- **gguf:** calibrate metadata string findings ([f3e77e4](https://github.com/promptfoo/modelaudit/commit/f3e77e459c1b5e8e48248d5ef0ab13207b77a351))
- harden cloud acquisition routing budgets ([#1540](https://github.com/promptfoo/modelaudit/issues/1540)) ([d958807](https://github.com/promptfoo/modelaudit/commit/d95880729eba446a4e35be2ba05e2f1e7e89cad8))
- harden Flax regex streaming ([#1600](https://github.com/promptfoo/modelaudit/issues/1600)) ([0c69e69](https://github.com/promptfoo/modelaudit/commit/0c69e696807a2654455c245c739e9843faa6e49a))
- harden JFrog redirect targets ([#1520](https://github.com/promptfoo/modelaudit/issues/1520)) ([ea54e39](https://github.com/promptfoo/modelaudit/commit/ea54e39af35f7cc76ad4627c6ea1a68c6c7a0acb))
- harden Keras H5 CVE coverage ([#1558](https://github.com/promptfoo/modelaudit/issues/1558)) ([54fd488](https://github.com/promptfoo/modelaudit/commit/54fd488a0776db54022cb86070179ff72fbc4a94))
- harden large tokenizer JSON EOF ownership proof ([#1695](https://github.com/promptfoo/modelaudit/issues/1695)) ([9edbaba](https://github.com/promptfoo/modelaudit/commit/9edbaba60d54ae50606576ab14674d776319d101))
- harden NeMo Hydra helper arguments ([#1565](https://github.com/promptfoo/modelaudit/issues/1565)) ([787a1ab](https://github.com/promptfoo/modelaudit/commit/787a1abdf8a01474ca3e2d15f143ff25ac7e07b6))
- harden NeMo Hydra I/O analysis ([#1426](https://github.com/promptfoo/modelaudit/issues/1426)) ([6670ad3](https://github.com/promptfoo/modelaudit/commit/6670ad3fb77ec08fa186066382ff8ad0f9a40eb1))
- harden pickle CVE stream probing ([#1603](https://github.com/promptfoo/modelaudit/issues/1603)) ([76352d7](https://github.com/promptfoo/modelaudit/commit/76352d787e712d52833a72b985321d09094e3bfb))
- harden picklescan spec resolution ([#1568](https://github.com/promptfoo/modelaudit/issues/1568)) ([b5b1355](https://github.com/promptfoo/modelaudit/commit/b5b1355528383bde54f20448ff49c14d64acd97d))
- harden R named argument detection ([#1510](https://github.com/promptfoo/modelaudit/issues/1510)) ([5c4c4ae](https://github.com/promptfoo/modelaudit/commit/5c4c4ae4236bfa315ae9c03c5c2b4087b96c219f))
- harden streamed TAR and NeMo inspection ([#1665](https://github.com/promptfoo/modelaudit/issues/1665)) ([c52b914](https://github.com/promptfoo/modelaudit/commit/c52b914baa281dcd250e594942fe0d7889771ca2))
- harden telemetry privacy redaction ([#1579](https://github.com/promptfoo/modelaudit/issues/1579)) ([532ae59](https://github.com/promptfoo/modelaudit/commit/532ae5969abe887bd67f67ba71c75d80ae2821c6))
- **huggingface:** avoid probes for selection-skipped shards ([#1633](https://github.com/promptfoo/modelaudit/issues/1633)) ([94a89df](https://github.com/promptfoo/modelaudit/commit/94a89df713b6c5a3c1c7d025ad13a1906fff2c54))
- inspect large ONNX models without full reads ([#1664](https://github.com/promptfoo/modelaudit/issues/1664)) ([5befbef](https://github.com/promptfoo/modelaudit/commit/5befbef2ff38bbdfa959ca18845ac0fc273be243))
- invalidate pickle cache on source changes ([#1447](https://github.com/promptfoo/modelaudit/issues/1447)) ([beac45c](https://github.com/promptfoo/modelaudit/commit/beac45c4b7d5c5920f36192072eacab45c126f18))
- isolate legacy pytorch storage controls ([#1699](https://github.com/promptfoo/modelaudit/issues/1699)) ([1a9b556](https://github.com/promptfoo/modelaudit/commit/1a9b556ad33bfb7ef89dfa2514f209e38f9f8674))
- **jinja:** require executable SSTI context ([#1647](https://github.com/promptfoo/modelaudit/issues/1647)) ([4cd9a18](https://github.com/promptfoo/modelaudit/commit/4cd9a182cb573577f19e5e95cd17c06d136b80f7))
- **jit:** bound alias replay before safe runpy calls ([#1685](https://github.com/promptfoo/modelaudit/issues/1685)) ([7bd62ec](https://github.com/promptfoo/modelaudit/commit/7bd62ecc06f4db1058b95fb2966da09c94ba1b65))
- **jit:** bound passive reference replay ([#1681](https://github.com/promptfoo/modelaudit/issues/1681)) ([e542e54](https://github.com/promptfoo/modelaudit/commit/e542e54c7ffa86717ddec359d51073fb8fdc5426))
- keep sentencepiece tokenizers out of xgboost routing ([5ac9efc](https://github.com/promptfoo/modelaudit/commit/5ac9efc938837108b3f76b3c82669cfb939fe5d0))
- **llamafile:** stream executable runtime coverage ([#1622](https://github.com/promptfoo/modelaudit/issues/1622)) ([8d6c486](https://github.com/promptfoo/modelaudit/commit/8d6c4864fe2ea833ceaef1b9803d225afb1e8d69))
- **manifest:** fail closed on scan timeout ([#1615](https://github.com/promptfoo/modelaudit/issues/1615)) ([c769097](https://github.com/promptfoo/modelaudit/commit/c7690976719aabdd3152948a26c1ec07d9294b1f))
- **onnx:** classify custom operator domains ([#1614](https://github.com/promptfoo/modelaudit/issues/1614)) ([d5a6ac2](https://github.com/promptfoo/modelaudit/commit/d5a6ac28f751ad5f917ee38506e8ac6f4834ad96))
- **onnx:** reduce weight anomaly noise ([#1608](https://github.com/promptfoo/modelaudit/issues/1608)) ([d5ae100](https://github.com/promptfoo/modelaudit/commit/d5ae1005f87bd5c1ea2c81b910638965860bd3b2))
- paginate large Hugging Face inventories ([e393dc0](https://github.com/promptfoo/modelaudit/commit/e393dc0fce399497e3652cca50686f6442364e18))
- **pickle:** bound legacy PyTorch control streams ([#1619](https://github.com/promptfoo/modelaudit/issues/1619)) ([e407fb4](https://github.com/promptfoo/modelaudit/commit/e407fb4fbc9837cea928ef20a95d34c4b0a9c42a))
- **pickle:** require source proof for framework metadata ([bb38b74](https://github.com/promptfoo/modelaudit/commit/bb38b74f0e94375a0bdce2ade8bc4b51537e857c))
- **picklescan:** bound hidden ZIP probe bytes ([#1624](https://github.com/promptfoo/modelaudit/issues/1624)) ([e8dc55e](https://github.com/promptfoo/modelaudit/commit/e8dc55e25df5c8aad789339d2f228ea35bc84432))
- **picklescan:** close encoded protocol0 probe gaps ([#1594](https://github.com/promptfoo/modelaudit/issues/1594)) ([dfaedd1](https://github.com/promptfoo/modelaudit/commit/dfaedd1f0a1d8d2a47f1a6bacd5dd2945a7407ed))
- **picklescan:** fail closed at nested depth limits ([#1583](https://github.com/promptfoo/modelaudit/issues/1583)) ([5eb7390](https://github.com/promptfoo/modelaudit/commit/5eb7390d2a59af2060a613398679df972fe883b0))
- **picklescan:** fail closed on unverifiable stream boundaries ([#1521](https://github.com/promptfoo/modelaudit/issues/1521)) ([9cd9e67](https://github.com/promptfoo/modelaudit/commit/9cd9e67ebb0f09d962ded57168d0a9b6ca4513a1))
- **picklescan:** harden encoded byte probes ([#1604](https://github.com/promptfoo/modelaudit/issues/1604)) ([f8192be](https://github.com/promptfoo/modelaudit/commit/f8192be4a633978fbb22bb6869979adf5be29dbf))
- **picklescan:** ignore short base64 collisions ([#1617](https://github.com/promptfoo/modelaudit/issues/1617)) ([1d1a93d](https://github.com/promptfoo/modelaudit/commit/1d1a93da9ab66de4bd60a9a4bee2cf2abdae16c7))
- **picklescan:** mirror cached path importer semantics ([#1683](https://github.com/promptfoo/modelaudit/issues/1683)) ([b948f8c](https://github.com/promptfoo/modelaudit/commit/b948f8c519d3fd3348589131c03574b79407a2d3))
- **picklescan:** preserve nested INST limit findings ([#1585](https://github.com/promptfoo/modelaudit/issues/1585)) ([68d1d19](https://github.com/promptfoo/modelaudit/commit/68d1d1925c51be18a83e7bb7e8577e0f5df31c1c))
- **picklescan:** reject padded short payload bypasses ([#1626](https://github.com/promptfoo/modelaudit/issues/1626)) ([4edcac0](https://github.com/promptfoo/modelaudit/commit/4edcac010b51d04ebd734df63f5005204569eb7c))
- **picklescan:** resolve loaded extension exports directly ([#1620](https://github.com/promptfoo/modelaudit/issues/1620)) ([ab6e58e](https://github.com/promptfoo/modelaudit/commit/ab6e58ebe587197b2b46866c69f7d41d75e08a55))
- **picklescan:** safely filter inert URL metadata ([#1658](https://github.com/promptfoo/modelaudit/issues/1658)) ([8a55653](https://github.com/promptfoo/modelaudit/commit/8a5565379e7bd1248c0680c47d1e70e294f27b6b))
- **picklescan:** scan encoded byte literals ([#1602](https://github.com/promptfoo/modelaudit/issues/1602)) ([21956ab](https://github.com/promptfoo/modelaudit/commit/21956abfe97ec8312bb4f6312b5da99ec0fa640e))
- **picklescan:** validate canonical PyTorch ZIP tensor rebuilds ([#1680](https://github.com/promptfoo/modelaudit/issues/1680)) ([2f188ad](https://github.com/promptfoo/modelaudit/commit/2f188ad3b47ee6c378e68adaade2bb114ea47557))
- preflight generic zip entry limits ([#1549](https://github.com/promptfoo/modelaudit/issues/1549)) ([9da67c9](https://github.com/promptfoo/modelaudit/commit/9da67c962dedec5e2405265d9568b82c5ccfbdb6))
- preserve active HF correlation findings ([#1551](https://github.com/promptfoo/modelaudit/issues/1551)) ([603c782](https://github.com/promptfoo/modelaudit/commit/603c782fb8d4b0120be430589a4a1ca046b76709))
- preserve active HF findings ([#1601](https://github.com/promptfoo/modelaudit/issues/1601)) ([29af2de](https://github.com/promptfoo/modelaudit/commit/29af2dedd63f5901a206417dd758fba6ed95d9af))
- preserve default scanner read caps ([#1542](https://github.com/promptfoo/modelaudit/issues/1542)) ([c55de21](https://github.com/promptfoo/modelaudit/commit/c55de216637b0ca341cd6659d915d1cc2c4f5e2c))
- preserve ONNX external data in HF streaming ([#1635](https://github.com/promptfoo/modelaudit/issues/1635)) ([67fd0d4](https://github.com/promptfoo/modelaudit/commit/67fd0d4e0f30ece4e9f712c71c71e96cba67d041))
- preserve OpenVINO companions in HF streaming ([#1642](https://github.com/promptfoo/modelaudit/issues/1642)) ([2a2aebc](https://github.com/promptfoo/modelaudit/commit/2a2aebc00b9fed261325dcd3d7da5bdd989d3ccd))
- preserve unusual docs filenames in formatter ([#1533](https://github.com/promptfoo/modelaudit/issues/1533)) ([e1b066d](https://github.com/promptfoo/modelaudit/commit/e1b066d431a89a071a29243de6355cdbca26cf79))
- prevent CatBoost credential-redaction ReDoS ([#1584](https://github.com/promptfoo/modelaudit/issues/1584)) ([493436e](https://github.com/promptfoo/modelaudit/commit/493436e795be760b8dcec031d4d60e9a044091f1))
- preview Hugging Face dry-run scans ([#1645](https://github.com/promptfoo/modelaudit/issues/1645)) ([fd40a81](https://github.com/promptfoo/modelaudit/commit/fd40a81e74f5b999ca425829ec11abe2594d39da))
- **pytorch:** aggregate exact pickle opcodes ([#1611](https://github.com/promptfoo/modelaudit/issues/1611)) ([3728964](https://github.com/promptfoo/modelaudit/commit/37289644f219a57e4c043dcc083c3eea434aaca3))
- **pytorch:** distinguish producer metadata from runtime CVEs ([#1643](https://github.com/promptfoo/modelaudit/issues/1643)) ([beb34c6](https://github.com/promptfoo/modelaudit/commit/beb34c6940cd69b42069040633b4e9219c584d52))
- **pytorch:** stream bounded analysis of large legacy shards ([93c0e5b](https://github.com/promptfoo/modelaudit/commit/93c0e5b4554bdb4a9153bf4712f5bb0fe7c9405e))
- **pytorch:** trust referenced storage members ([#1654](https://github.com/promptfoo/modelaudit/issues/1654)) ([3a4f64b](https://github.com/promptfoo/modelaudit/commit/3a4f64bf6c05c32bc77b662cf0b6d23e0575bac7))
- recognize GGUF BF16 tensor type ([#1632](https://github.com/promptfoo/modelaudit/issues/1632)) ([05443d2](https://github.com/promptfoo/modelaudit/commit/05443d25a163db86f4e0bee32f30c0309f2d559c))
- reconcile cross-directory model shards ([#1587](https://github.com/promptfoo/modelaudit/issues/1587)) ([b143688](https://github.com/promptfoo/modelaudit/commit/b143688a933c275ce1ef3c64e9e15c99b08b4671))
- redact authorization evidence variants ([#1544](https://github.com/promptfoo/modelaudit/issues/1544)) ([f3ad852](https://github.com/promptfoo/modelaudit/commit/f3ad8528a813cc1077e9ba40f91ad747ceab38df))
- redact CatBoost evidence secrets ([#1428](https://github.com/promptfoo/modelaudit/issues/1428)) ([5e56d8a](https://github.com/promptfoo/modelaudit/commit/5e56d8a3d72d6bbc5b4d00d941ae36cf4082c3da))
- redact exported source identifiers ([#1530](https://github.com/promptfoo/modelaudit/issues/1530)) ([6f4407d](https://github.com/promptfoo/modelaudit/commit/6f4407d7f28f7dd61a6f520a493bf85c1a68123f))
- redact Keras and TensorFlow scanner evidence ([#1560](https://github.com/promptfoo/modelaudit/issues/1560)) ([8e9d119](https://github.com/promptfoo/modelaudit/commit/8e9d119c3bd20f08ca3b5cecfb00c785bc04bc90))
- redact keras h5 lambda previews ([#1435](https://github.com/promptfoo/modelaudit/issues/1435)) ([9830ef6](https://github.com/promptfoo/modelaudit/commit/9830ef6048690eae5ee147d1bc2fbe64677dc011))
- redact mlflow download errors ([#1562](https://github.com/promptfoo/modelaudit/issues/1562)) ([5067f88](https://github.com/promptfoo/modelaudit/commit/5067f88d0f87b642a0025d289d3a9e7d91e2bf99))
- redact network finding snippets ([#1438](https://github.com/promptfoo/modelaudit/issues/1438)) ([36f26f0](https://github.com/promptfoo/modelaudit/commit/36f26f0d850e76248c3361e33df5a56bd5e5372d))
- redact stream source urls ([#1429](https://github.com/promptfoo/modelaudit/issues/1429)) ([77b2295](https://github.com/promptfoo/modelaudit/commit/77b2295632110f0f80ed4afd87c863f06860352d))
- reduce JIT script detector false positives and negatives ([#1513](https://github.com/promptfoo/modelaudit/issues/1513)) ([0984542](https://github.com/promptfoo/modelaudit/commit/0984542a4522c668af337796e0694802f68a0d05))
- reject cleartext remote model sources ([#1527](https://github.com/promptfoo/modelaudit/issues/1527)) ([6524032](https://github.com/promptfoo/modelaudit/commit/6524032a8ee7e3cd50cdd4f17ee958ec383357b3))
- reject jfrog folder local path collisions ([#1552](https://github.com/promptfoo/modelaudit/issues/1552)) ([e22f4e1](https://github.com/promptfoo/modelaudit/commit/e22f4e1736fb8ad86e4254e5f6db60df37ec6976))
- reject symlinked CLI report outputs ([#1485](https://github.com/promptfoo/modelaudit/issues/1485)) ([d4003a6](https://github.com/promptfoo/modelaudit/commit/d4003a6d946f91e831b13021430c08002322d7da))
- reject undersized nested pickle budgets ([#1532](https://github.com/promptfoo/modelaudit/issues/1532)) ([0ce9bf3](https://github.com/promptfoo/modelaudit/commit/0ce9bf37a4a26e50c9c7d1a10d2023ee12cb7755))
- report complete Hugging Face inventory capabilities ([#1648](https://github.com/promptfoo/modelaudit/issues/1648)) ([d8888d1](https://github.com/promptfoo/modelaudit/commit/d8888d1f313bcf75d017b7d92a76a9b66d9d7d45))
- require defusedxml for pmml parsing ([#1570](https://github.com/promptfoo/modelaudit/issues/1570)) ([b8053d6](https://github.com/promptfoo/modelaudit/commit/b8053d68a5f71e3265e2811e4f4cf3e2c710d05d))
- require explicit opt-in for PyTorch weight loading ([#1582](https://github.com/promptfoo/modelaudit/issues/1582)) ([067dcba](https://github.com/promptfoo/modelaudit/commit/067dcba728b2007633588de5e7a1dcd16bee5ecb))
- restore cross-platform scanner baselines ([#1597](https://github.com/promptfoo/modelaudit/issues/1597)) ([2484ac7](https://github.com/promptfoo/modelaudit/commit/2484ac7e8374e0b5819cac46fafa7df7ba3548e3))
- restore main CI coverage ([#1606](https://github.com/promptfoo/modelaudit/issues/1606)) ([c81db69](https://github.com/promptfoo/modelaudit/commit/c81db697363f5b50187a1b555b8adcf2f2a38c0d))
- restrict auth bearer token hosts ([#1539](https://github.com/promptfoo/modelaudit/issues/1539)) ([838f250](https://github.com/promptfoo/modelaudit/commit/838f25046fb94fe018b18a5a2a84e4aef3ed969e))
- restrict manual docker publish tags ([#1526](https://github.com/promptfoo/modelaudit/issues/1526)) ([1abc856](https://github.com/promptfoo/modelaudit/commit/1abc85662fbe1f6340e1fd61568d45637b0d2829))
- restrict progress hook egress ([#1571](https://github.com/promptfoo/modelaudit/issues/1571)) ([bc9419e](https://github.com/promptfoo/modelaudit/commit/bc9419e4d53cabc45d3e189d4eed910482a35c3f))
- **results:** isolate nested member integrity hashes ([#1666](https://github.com/promptfoo/modelaudit/issues/1666)) ([50e2df3](https://github.com/promptfoo/modelaudit/commit/50e2df398a8165f03cb8435fef30be0e7474a75c))
- **results:** propagate inconclusive file coverage ([#1672](https://github.com/promptfoo/modelaudit/issues/1672)) ([4ab592f](https://github.com/promptfoo/modelaudit/commit/4ab592f8c66b35dcc2ea799c2d676f3e47900972))
- route protocol-less binary pickles ([#1577](https://github.com/promptfoo/modelaudit/issues/1577)) ([ff68cb0](https://github.com/promptfoo/modelaudit/commit/ff68cb0f8296f582fce3dba1a0a210e71654a99a))
- **routing:** bound tokenizer json scanner selection ([#1638](https://github.com/promptfoo/modelaudit/issues/1638)) ([e47be19](https://github.com/promptfoo/modelaudit/commit/e47be19b696c270074bf7d8b5e2fa7026fbaf192))
- **routing:** classify tokenizer text before binary formats ([#1629](https://github.com/promptfoo/modelaudit/issues/1629)) ([067717d](https://github.com/promptfoo/modelaudit/commit/067717d1d80e464f024f1783436f9998fac7b14e))
- **routing:** keep media out of serialized scanners ([0a65650](https://github.com/promptfoo/modelaudit/commit/0a65650a2f8c26540f38634b4414b4cf10319d1b))
- **routing:** keep text assets out of Flax MessagePack ([34cad20](https://github.com/promptfoo/modelaudit/commit/34cad20e4d6a6876052aea0da19ed7ab9d2fc29a))
- **routing:** prefer validated safetensors framing ([#1612](https://github.com/promptfoo/modelaudit/issues/1612)) ([2f782ba](https://github.com/promptfoo/modelaudit/commit/2f782ba1f18ab5aac4716c8c7ac6f0a16f0c6f60))
- **rules:** attribute format mismatches to s901 ([#1613](https://github.com/promptfoo/modelaudit/issues/1613)) ([22bc654](https://github.com/promptfoo/modelaudit/commit/22bc654b6a01dd396c45ea1428a73ddac866ad3a))
- **safetensors:** accept current tensor dtypes ([#1610](https://github.com/promptfoo/modelaudit/issues/1610)) ([fd6f0ea](https://github.com/promptfoo/modelaudit/commit/fd6f0ea7cad91bc5a5323e233508c43b6309178c))
- **safetensors:** accept empty tensor offsets ([#1607](https://github.com/promptfoo/modelaudit/issues/1607)) ([9d547bb](https://github.com/promptfoo/modelaudit/commit/9d547bb730e12929ee99aaa3b01a14ac8ddcd460))
- **safetensors:** prefer bounded framing over zlib magic ([#1623](https://github.com/promptfoo/modelaudit/issues/1623)) ([54b01e1](https://github.com/promptfoo/modelaudit/commit/54b01e1dd75b01130cff445091825454580f3252))
- scan ExecuTorch raw payload indicators ([#1545](https://github.com/promptfoo/modelaudit/issues/1545)) ([c37246d](https://github.com/promptfoo/modelaudit/commit/c37246df53f563fcbd46c6a7fb408de9da3d9741))
- scan model links in oci layers ([#1567](https://github.com/promptfoo/modelaudit/issues/1567)) ([f85e0ef](https://github.com/promptfoo/modelaudit/commit/f85e0efc54b23c0fe296f6fe2202620b882f5ca8))
- **scripts:** contain corpus QA output paths ([#1618](https://github.com/promptfoo/modelaudit/issues/1618)) ([a33b710](https://github.com/promptfoo/modelaudit/commit/a33b710a4516047855f61958b9c763f68eeb9623))
- **scripts:** quote whitelist model ids safely ([#1616](https://github.com/promptfoo/modelaudit/issues/1616)) ([8f57897](https://github.com/promptfoo/modelaudit/commit/8f57897760c963f4caadc59dbca2fcaa13812cd9))
- sniff Hugging Face selective downloads ([#1412](https://github.com/promptfoo/modelaudit/issues/1412)) ([9576eb7](https://github.com/promptfoo/modelaudit/commit/9576eb7d3db0f3a3ea9f4e621e4c783f777f8f57))
- stream Flax msgpack analysis ([#1589](https://github.com/promptfoo/modelaudit/issues/1589)) ([0c13d9e](https://github.com/promptfoo/modelaudit/commit/0c13d9ea1f25cf2f94d6dfb6f58e03d7a48351a3))
- stream Hugging Face SafeTensors shard headers ([#1667](https://github.com/promptfoo/modelaudit/issues/1667)) ([e6186dc](https://github.com/promptfoo/modelaudit/commit/e6186dccc1fde80dbdd02e959330a5dcccba5b0f))
- stream large Flax MessagePack tensors ([16e1bec](https://github.com/promptfoo/modelaudit/commit/16e1beca3cccc26041be064b8c1b951845842cfd))
- stream large Keras HDF5 inspection ([0ff7b62](https://github.com/promptfoo/modelaudit/commit/0ff7b6260628dfd9a3bc2f31c52f725ad808ec3d))
- strictly pin picklescan maturin backend ([#1531](https://github.com/promptfoo/modelaudit/issues/1531)) ([ac07522](https://github.com/promptfoo/modelaudit/commit/ac07522e39398d94e334fbc3d688a6ec5b10dff2))
- **text:** contextualize tokenizer vocabulary indicators ([#1653](https://github.com/promptfoo/modelaudit/issues/1653)) ([13431e4](https://github.com/promptfoo/modelaudit/commit/13431e4388136a4d510ff328928e54a049d6d200))
- **text:** deduplicate model-card indicators ([#1631](https://github.com/promptfoo/modelaudit/issues/1631)) ([5ff4247](https://github.com/promptfoo/modelaudit/commit/5ff42477ad03f71a216210eb35b4f6a7ea2a97d6))
- **text:** ignore pip version pins in documentation ([#1630](https://github.com/promptfoo/modelaudit/issues/1630)) ([45e6d62](https://github.com/promptfoo/modelaudit/commit/45e6d6207140a19330ffdbee81e1e6fc3285496b))
- **text:** validate basic auth credential context ([#1669](https://github.com/promptfoo/modelaudit/issues/1669)) ([a675581](https://github.com/promptfoo/modelaudit/commit/a675581e3a448a0ddade29d3b051c1d5fbb6b56e))
- tolerate picklescan reports without private metadata ([cdc8b8b](https://github.com/promptfoo/modelaudit/commit/cdc8b8b6989dbe2b67675765599cb6361124630d))
- validate hf direct url paths ([#1550](https://github.com/promptfoo/modelaudit/issues/1550)) ([def9169](https://github.com/promptfoo/modelaudit/commit/def9169bd2f7ab06d6e094023a52ab6c575bfbc7))
- validate OCI layer member metadata ([#1444](https://github.com/promptfoo/modelaudit/issues/1444)) ([a7235e1](https://github.com/promptfoo/modelaudit/commit/a7235e1018ece31a93d531e064667ec371d4bea4))
- validate pickle getattr reconstruction ([c6c4713](https://github.com/promptfoo/modelaudit/commit/c6c4713f3240012888ad5d8915bf5726e4e86c6d))
- verify rustup installer in docker builds ([#1529](https://github.com/promptfoo/modelaudit/issues/1529)) ([51f2336](https://github.com/promptfoo/modelaudit/commit/51f2336ed16d65876032539f4e4a9f047f030dff))

### Performance Improvements

- **hashing:** read in 8 MB chunks instead of 8 KB ([#1709](https://github.com/promptfoo/modelaudit/issues/1709)) ([6caa259](https://github.com/promptfoo/modelaudit/commit/6caa259d3c2e8260d23d6500519ae28a58922fa3))

### Documentation

- add agent trace lessons ([#1627](https://github.com/promptfoo/modelaudit/issues/1627)) ([cadc17d](https://github.com/promptfoo/modelaudit/commit/cadc17d2e85a150fcb8a6571b17448c7b77ce2fc))

### Bug Fixes

- require patched py7zr 1.1.3 for 7z support and preserve bounded nested format probes when it signals per-member completion
- require patched `msgpack>=1.2.1` so default and optional installs avoid the `Unpacker` reuse crash advisory
- stream large TAR and compressed-TAR model archives through TAR-specific inspection instead of generic whole-file read rejection, bound shared nested NeMo work after aggregate-budget exhaustion, preserve reachable findings at TAR and compressed-wrapper scan limits, preserve trusted HDF5 findings when overlapping TAR routing is inconclusive, prove compressed-stream ownership before bounding HDF5 user-block scans, and cap accepted compressed-wrapper zero padding
- prove large valid Hugging Face `tokenizer.json` files with bounded EOF streaming so they do not fail closed as MXNet/JAX overlap, while explicitly failing closed when ownership exceeds the EOF proof cap
- require executable pickle context before reporting URL-only S310 network findings while preserving reducer and loader detections
- refresh vulnerable aiohttp, cryptography, and required MLflow lock entries detected by dependency audit
- preserve native-architecture Rust installer selection for Docker builds that do not expose BuildKit's `TARGETARCH` argument
- require and bundle `modelaudit-picklescan>=0.1.7` so root releases and source-built Docker images cannot run with the pre-hardening call-graph resolver
- publish and verify coordinated `modelaudit-picklescan` releases before uploading a dependent root release
- keep result-cache resolution fingerprints aligned with cached misses, symlink-sensitive lexical paths, loaded-package and namespace source-precedence contexts, bounded `FileFinder` summaries, archive-validated `zipimporter` state, and startup-frozen distribution roots so shared scans cannot reuse stale origin trust or fail on metadata-only finder removal
- stream Hugging Face SafeTensors shard headers with bounded range reads instead of downloading tensor payload bodies
- keep JIT alias replay linear, including multiline builtin-helper continuations, as alias state grows while preserving bounded analysis for attacker-controlled model content
- inspect oversized ONNX protobuf structure from descriptor-bound, memory- and result-bounded file-backed reads; preserve external-data security checks while explicitly reporting deferred schema, raw-detector, weight-analysis, and content-hash coverage
- treat dotted package versions in README and model-card pip install commands as informational without downgrading active URLs
- bound embedded Python assignment-line probes, deduplicate exact extraction windows, and fast-path proven passive priority references without weakening incomplete-analysis reporting
- avoid CLI crashes when redirected stdout or stderr use legacy encodings that cannot represent styled separator glyphs
- suppress canonical PyTorch tensor rebuild warnings only inside validated unloaded-runtime ZIP storage context when paired with the coordinated `modelaudit-picklescan` fix, while older allowed picklescan versions continue to fail closed with the warning
- keep nested archive and PyTorch ZIP member hashes separate from parent artifact integrity hashes across JSON, cache, SARIF, SBOM, and streaming scans
- suppress installed source-trusted inert Hugging Face training metadata and safe NumPy RNG-state reconstruction noise while keeping default-install, unresolved, rebound, or shadowed PyTorch ZIP framework metadata suspicious unless trusted source can be inspected
- contextualize SafeTensors license metadata so ordinary embedded license text does not produce URL or long-value noise while preserving malformed and executable metadata detections
- reconstruct bounded wrapped SafeTensors license base64 tails and fail closed on residual URL encodings before suppressing metadata URL and length findings
- validate Basic Auth credentials only in bounded authorization-header context with decodable username/password tokens
- propagate file-level inconclusive and incomplete-coverage metadata into aggregate success, strict JSON, exit-code, and cache semantics
- preserve declared ONNX external data sidecars during Hugging Face streaming scans
- inspect large Keras HDF5 models through file-backed metadata traversal instead of rejecting them at the generic whole-file read cap; aggregate `content_hash` is omitted for these large file-backed HDF5 scans
- paginate and bound large Hugging Face repository inventories before streaming so unfiltered scans preserve complete coverage
- dispatch logical model directories through their owning scanners, preserving bounded complete SavedModel asset probes before supplemental child-file coverage
- stream large Flax MessagePack tensor bodies by declared length without tripping the 512 MiB decode budget
- avoid critical pickle `getattr` findings for proven Ultralytics `Detect.forward` reconstruction while preserving unsafe traversal controls
- detect GGUF curl short-option remote fetches, ignore spaced Python attribute calls, and truncate large tokenizer metadata arrays with explicit counts
- require concrete GGUF metadata evidence for S902 findings instead of flagging benign URLs, chat-template syntax, slashes, or pipes
- deduplicate repeated ONNX custom-operator domain findings into bounded per-domain reports while preserving affected-file evidence
- avoid Hugging Face streaming body probes for declared-suffix artifacts excluded by scanner selection while preserving selected renamed content routes
- exclude Hugging Face local-dir cache sidecars from scan inventory, routing, issue locations, and SBOM components while preserving hidden artifact scanning
- keep strongly identified SentencePiece tokenizer `.model` artifacts, including custom-unknown models with disabled special tokens, out of XGBoost routing while preserving fail-closed `.model` ambiguity for malformed tails.
- tolerate picklescan reports that omit private metadata
- stream bounded Llamafile runtime coverage across preview gaps and report incomplete runtime reads or bounds
- skip PyTorch ZIP tensor storage members referenced by `data.pkl` during hidden-pickle discovery while preserving fail-closed coverage for ambiguous storage layouts
- stream bounded PyTorch ZIP and legacy pickle metadata analysis for oversized legacy `.pt` and `.bin` shards instead of stopping at the generic read-size cap
- distinguish PyTorch checkpoint producer-version metadata from active runtime CVE applicability, resolve runtime torch metadata only from trusted install roots, report unknown runtime applicability explicitly, carry same-revision repository SafeTensors inventory into PyTorch pickle applicability details, and preserve artifact-level pickle and tensor-structure findings
- omit isolated C&C vocabulary tokens from strongly identified tokenizer vocabularies while preserving active network and command findings
- downgrade filename/content mismatch findings only after an alternate ONNX scanner validates the protobuf format while keeping malformed, spoofed, polyglot, and incomplete routes actionable
- restrict Jinja SSTI indicators to executable template spans so prose mentions of request handling do not produce critical findings
- treat canonical storage persistent IDs as informational only after legacy PyTorch framing, storage tuples, and storage payloads validate completely
- prefer validated SafeTensors framing over invalid pickle and weak-magic collisions while retaining security-bearing pickle overlaps
- preview Hugging Face repository and direct-file scans under `--dry-run` without downloading or scanning, backed by an opt-in pinned false-positive regression harness
- make Hugging Face streaming dry runs emit metadata-only previews without artifact downloads, scanner execution, or full scan-result JSON
- report gated or unauthorized Hugging Face acquisitions as failed, inconclusive source outcomes without claiming artifact coverage, and preserve partial findings from interrupted Hugging Face streaming scans
- show Hugging Face preview access notices when selected gated files have unknown sizes
- treat known ONNX Runtime `com.microsoft` optimized-export operators as low-noise vendor metadata while preserving S1111 for unknown custom domains and ambiguous vendor claims
- recognize current GGUF IQ3_S, IQ4_XS, and BF16 tensor types while preserving bounded inconclusive handling for unsupported or malformed tensor metadata
- scope both ONNX weight scanners to bounded semantic weight lineage across nested graphs, control flow, local functions, constants, Gather/Einsum, and static views; fail closed on ambiguous or sparse coverage; and evaluate extreme tails per conceptual output without suppressing repeated malicious patterns or flagging clean heavy tails
- derive PyTorch ZIP pickle opcode summaries from exact opcode evidence instead of matching substrings in finding text
- accept current SafeTensors FP8, sub-byte float, and complex tensors
- reject corpus-QA lock identifiers and paths that escape download, member, or tool-output roots
- assign ONNX custom operator domains to the dedicated S1111 framework rule instead of the HTTP-client S302 rule
- emit Hugging Face whitelist model IDs and organization summaries as safe generated Python
- preserve bounded and fail-closed SafeTensors routing when header lengths resemble compression magic
- allow equal offsets for supported empty SafeTensors tensors while preserving deterministic range checks and rejecting native size overflow
- attribute core file-type validation failures directly to S901 instead of message-matching unrelated rules
- fail closed when manifest scanning exceeds its configured timeout
- stop cloud directory analysis as soon as download size or object-count budgets are exhausted
- preserve sanitized CatBoost command context in SARIF without exposing injected or neighboring credential values
- redact values compared against sensitive keys in generic exports and literal credential comparisons in CatBoost evidence
- preserve critical PyTorch malformed-ZIP symlink findings, valid Python 3.10 streamed ZIP64 descriptors, and selected subtype findings from complete nested and concatenated HDF5 user-block ZIPs while retaining bounded fail-closed preflight checks and avoiding structure-only ZIP route probes
- classify unsafe PyTorch ZIP symlink targets as critical archive-link findings while preserving safe relative links
- recognize canonical legacy PyTorch pickle-stream boundaries without treating raw tensor storage as incomplete pickle, binary-tail, or CVE coverage
- restore pickle CVE scan throughput, reprobe malformed stream separators, and route four-byte protocol-0 Joblib operands correctly
- bound manifest embedded-Jinja template collection while preserving findings across deep branches, cycles, and shared YAML aliases
- bound Jinja static render analysis and fail closed on CPU-heavy aliased, recursive, container-wrapped, and arithmetic range probes when sandbox workers are unavailable
- restrict auth bearer-token validation to trusted Promptfoo API hosts unless custom hosts are explicitly configured
- escape terminal and Unicode formatting controls in human-readable CLI output
- disable unsafe Joblib and NumPy object metadata deserialization
- keep concrete active execution, runtime-extension, and blacklist findings from being downgraded by Hugging Face whitelists
- keep same-fragment command/network correlations and relayed fail-closed findings active across Hugging Face whitelists
- validate Joblib NumPy wrapper state and scan resumed pickle opcodes around raw array payloads without flagging inert array bytes.
- bound CatBoost command-evidence redaction work and cover distant, shell-concatenated, wrapped, and netrc curl credentials
- use credential-free, cross-platform cloud routing filenames without changing native object-key suffix semantics
- encode native cloud object keys into collision-resistant, prefix-safe Windows paths and reject out-of-target listings
- fail closed on unsafe cloud object paths, parent-directory swaps, and download destination aliases
- discover extensionless pickle payloads inside ExecuTorch ZIP archives with bounded structural probing, including repeated protocol-0 comment-token evasions
- report TAR external link escapes with the dedicated symlink rule code, resolve link targets from their correct archive bases, and avoid retaining passing checks for benign link floods
- bind direct sharded-model cache entries to sibling shard and selected model configuration content fingerprints, and strengthen cache configuration hashes
- fail closed on PMML XML parsing when defusedxml is unavailable instead of using the stdlib parser
- reject ambiguous, lossy, SDK-invalid, or traversal-bearing Hugging Face direct file URLs, redact rejected URL secrets, and preserve platform-valid filenames
- scan safe OCI layer links with model-looking member names instead of treating link metadata as complete coverage
- preserve scanner read caps when core max_file_size is unlimited
- reject untrusted JFrog redirect hostnames unless explicitly allowed, block non-public IP targets, suppress ambient netrc credentials, and isolate redirect authentication and cookies
- restrict manual Docker publishes to validated immutable version tags and their matching Git release refs before registry login or push
- harden cloud acquisition size caps, HTTPS/R2 auto-default routing, and directory metadata failures
- detect operator attrgetter, itemgetter, and methodcaller archive-member Python paths to command execution while preserving benign accessor names
- redact Keras and TensorFlow scanner detail fields that echo model-controlled configs, code indicators, archive members, and external references.
- route security-relevant protocol-less binary pickle streams through pickle analysis even when file suffixes are misleading
- avoid routing complete benign cloud objects as protocol-less pickle prefixes when they exactly consume the content-sniff budget
- redact folded, placeholder-adjacent, proxy, and camel-case authorization evidence with scheme-bearing values without hiding benign counters
- bound Keras ZIP config traversal for CVE detectors and fail closed when config.json coverage budgets are exhausted
- redact MLflow registry, source, telemetry, and client exception credentials before logging, printing, or analytics export
- bound 7z member-name collection before archive entry-limit failures
- bound remote streaming-analysis reads and report actual received-byte coverage for truncated objects
- avoid sending raw model identifiers, source paths, object keys, issue locations, or free-form errors in telemetry
- cover Keras H5 callable metadata and module references, align CVE-2025-1550 attribution, and scope HDF5 external-reference checks to Keras weight trees
- require explicit boolean opt-in before weight-distribution scans call torch.load and bound primitive PyTorch ZIP fallback extraction
- fail closed when OCI layer TAR metadata, member counts, or cumulative extracted bytes exceed inspection budgets
- fail closed on JFrog folder downloads whose selected artifacts use unsafe, colliding, or overlapping local paths
- keep complete bounded UTF-8 text assets out of Flax MessagePack routing while preserving fail-closed scalar-stream coverage
- detect dangerous textual byte keys in Flax MessagePack checkpoints
- bound Joblib decompression output to the configured scanner read budget
- redact credential-bearing source identifiers in exported SARIF and SBOM reports
- reconcile validated streamed shard families across staging directories and add an explicit opt-in for local cross-directory shards
- stream Flax MessagePack containers with bounded traversal, object, and metadata-key handling instead of a whole-file size cutoff
- bound ExecuTorch ZIP metadata and member scans while preserving eligible pickle detections across archive limits and mutations
- close JIT replay alias, probe-budget, and compound-clause context gaps without suppressing dangerous browser or native-library calls
- detect `BINUNICODE8` literals and bounded concatenated-stream abuse in pickle CVE-2026-24747 SETITEM analysis without treating byte literals as `STACK_GLOBAL` names
- reject MLflow downloads that replace or escape private staging, hide behind directory links, expose special files, or retain external hardlinks, and report safety refusals without success telemetry
- scan raw payload indicators inside signature-valid ExecuTorch binaries and launcher-prefixed archives before reporting them clean
- detect Keras get_file tar extraction from effective call arguments without relying on URL suffixes
- reject cleartext HTTP cloud storage and PyTorch Hub model sources
- preserve dangerous JIT embedded-Python findings after benign member overwrites while bounding replay and suppression analysis
- treat Keras StringLookup external vocabularies with fixed-looking archive metadata as runtime risk instead of trusting artifact-supplied versions
- fail closed when capped DVC pointer outputs are not otherwise covered, change during verification, exceed bounded tail verification, or exhaust shared scan budgets
- preserve registrable network domains and redact delimiter-split credentials in bounded finding evidence
- preserve executable text-sidecar network findings for f-string calls, standard command wrappers, port-qualified Docker registries, and bounded xargs downloads while keeping prose references informational.
- require explicit public progress hook egress hosts and reject internal webhook and SMTP destinations before sending scan details.
- stabilize cache identity capture for compressed wrapper scans on Darwin `/private` path aliases and during unrelated temporary-file churn.
- fail closed on over-entry, oversized, inconsistent, hidden-entry, or trailing-record generic ZIP directories before `zipfile` materializes their entries, keep PyTorch ZIP budgets and loading on one descriptor, and validate generic ZIP symlinks against archive-root containment.
- detect interpolated Hydra helper configs, legacy Hydra global-state aliases, and unsafe local or remote NeMo model-loader paths.
- bound per-tensor and cumulative weight-distribution extraction before materializing PyTorch, HDF5, TensorFlow, and ONNX payloads
- keep bounded ExecuTorch ZIP snapshots seekable on Python 3.10 so benign and malicious pickle members remain analyzable

## [0.2.47](https://github.com/promptfoo/modelaudit/compare/v0.2.46...v0.2.47) (2026-06-05)

### Bug Fixes

- bind cache reads and writes to scanned file identity ([#1458](https://github.com/promptfoo/modelaudit/issues/1458)) ([860adab](https://github.com/promptfoo/modelaudit/commit/860adabe039437fcee6811a9cef561816ba25e74))
- redact MetaGraph evidence previews ([#1473](https://github.com/promptfoo/modelaudit/issues/1473)) ([58139d9](https://github.com/promptfoo/modelaudit/commit/58139d98cd6c20ddadc379ee476f2e51aa4b798e))
- redact Torch7 evidence examples ([#1467](https://github.com/promptfoo/modelaudit/issues/1467)) ([646857b](https://github.com/promptfoo/modelaudit/commit/646857bdd54f78334e79eb38896d3e0991810fca))

## [0.2.46](https://github.com/promptfoo/modelaudit/compare/v0.2.45...v0.2.46) (2026-06-05)

### Bug Fixes

- address runpy review edge cases ([#1401](https://github.com/promptfoo/modelaudit/issues/1401)) ([995f978](https://github.com/promptfoo/modelaudit/commit/995f9784529bda2f2e8e1154b38749ce3e316c56))
- analyze ambiguous protobuf routing candidates ([#1302](https://github.com/promptfoo/modelaudit/issues/1302)) ([411b6ee](https://github.com/promptfoo/modelaudit/commit/411b6eed16079f7fe74b3d9a1ecca2058e9bf407))
- avoid ambient TensorFlow proto imports ([#1406](https://github.com/promptfoo/modelaudit/issues/1406)) ([601003d](https://github.com/promptfoo/modelaudit/commit/601003def9254625f9a89ca50485dca4101757eb))
- avoid duplicate sharded scans and preserve metadata ([#1231](https://github.com/promptfoo/modelaudit/issues/1231)) ([83a0ce5](https://github.com/promptfoo/modelaudit/commit/83a0ce53a117ae1d65913bf3888a964680006d58))
- avoid framed process string false positives ([#1400](https://github.com/promptfoo/modelaudit/issues/1400)) ([9aae65a](https://github.com/promptfoo/modelaudit/commit/9aae65ae332f639b1654ce83ccb8a804a69f06f2))
- avoid pickle meta-path source probing ([#1493](https://github.com/promptfoo/modelaudit/issues/1493)) ([a31df76](https://github.com/promptfoo/modelaudit/commit/a31df7630614cf35d47031c92e4d735eb049c33e))
- block 7z symlinks before extraction ([#1462](https://github.com/promptfoo/modelaudit/issues/1462)) ([73152a0](https://github.com/promptfoo/modelaudit/commit/73152a010a8d61813522c9efa36f68fd0d88a6ff))
- block torch.load on vulnerable prereleases ([06125e5](https://github.com/promptfoo/modelaudit/commit/06125e5c1dd13c109d616ab206d13b2302aed9c4))
- bound directory metadata extraction ([#1470](https://github.com/promptfoo/modelaudit/issues/1470)) ([3dd9ceb](https://github.com/promptfoo/modelaudit/commit/3dd9ceb080f00c243a6061c05f286d0edae9cff6))
- bound GGUF declared collections ([#1316](https://github.com/promptfoo/modelaudit/issues/1316)) ([3ceb138](https://github.com/promptfoo/modelaudit/commit/3ceb13834ec89c1ddf668dcd20b2e9d179f5c520))
- bound jax and flax metadata scans ([#1500](https://github.com/promptfoo/modelaudit/issues/1500)) ([1f794df](https://github.com/promptfoo/modelaudit/commit/1f794dfe29f1a54e0bbc7a6f86ea16a415d3ce91))
- bound jinja sandbox render probes ([#1419](https://github.com/promptfoo/modelaudit/issues/1419)) ([6a6534b](https://github.com/promptfoo/modelaudit/commit/6a6534b1541fb892898edc777ed3143a5eea2520))
- bound native picklescan state simulation ([#1501](https://github.com/promptfoo/modelaudit/issues/1501)) ([f4c9cdf](https://github.com/promptfoo/modelaudit/commit/f4c9cdf0f13141e31f285d6d9fd249e6af90dd4b))
- bound OCI layer decompression ([#1443](https://github.com/promptfoo/modelaudit/issues/1443)) ([fd76fb1](https://github.com/promptfoo/modelaudit/commit/fd76fb1bddf0e08276f94dc3939b5bf7cdf660f1))
- bound Orbax directory checkpoint scanning ([#1414](https://github.com/promptfoo/modelaudit/issues/1414)) ([22a9ffa](https://github.com/promptfoo/modelaudit/commit/22a9ffaf3b4e697e21d11f139be739fb2261da7c))
- bound PyTorch ZIP version probes ([#1512](https://github.com/promptfoo/modelaudit/issues/1512)) ([196fb46](https://github.com/promptfoo/modelaudit/commit/196fb461f60d84916873189fb3b23a817a7f54ca))
- bound SavedModel graph traversal ([#1491](https://github.com/promptfoo/modelaudit/issues/1491)) ([b42fffb](https://github.com/promptfoo/modelaudit/commit/b42fffb6b06edc2ed92cc6b87295c3e5c13e5dea))
- bound SavedModel keras metadata parsing ([#1466](https://github.com/promptfoo/modelaudit/issues/1466)) ([b2eddc4](https://github.com/promptfoo/modelaudit/commit/b2eddc42affb16d6adeb7571b75cc9e9a57535a3))
- **cache:** key advanced shard allowlists ([#1248](https://github.com/promptfoo/modelaudit/issues/1248)) ([336148a](https://github.com/promptfoo/modelaudit/commit/336148a4736f3039b58b2d7ae525380ac4ad4c1c))
- cap PyTorch ZIP entry processing ([#1455](https://github.com/promptfoo/modelaudit/issues/1455)) ([e74da5b](https://github.com/promptfoo/modelaudit/commit/e74da5bccb6bca49fd12ae9107f17a552f7e0850))
- **ci:** avoid performance gating in Windows nightly ([#1264](https://github.com/promptfoo/modelaudit/issues/1264)) ([c01b42a](https://github.com/promptfoo/modelaudit/commit/c01b42a3551dd808be5afe4eaf1bd09d650a0630))
- classify incomplete CatBoost analysis correctly ([388565b](https://github.com/promptfoo/modelaudit/commit/388565b8e3fa28c7214f7a3e50cd68b885895aa2))
- classify incomplete OCI layer scans correctly ([#1291](https://github.com/promptfoo/modelaudit/issues/1291)) ([25aae73](https://github.com/promptfoo/modelaudit/commit/25aae7351247a6193941750890ada9b538b4edd3))
- classify incomplete pickle analysis and stream coverage ([#1310](https://github.com/promptfoo/modelaudit/issues/1310)) ([e20518f](https://github.com/promptfoo/modelaudit/commit/e20518f1dda61a1b1e4dcebdd90399978c9e3cff))
- classify incomplete PMML analysis correctly ([#1293](https://github.com/promptfoo/modelaudit/issues/1293)) ([a3b2cfe](https://github.com/promptfoo/modelaudit/commit/a3b2cfe6f866160f4e5bc67fe4057c311f8c817a))
- classify incomplete R serialized analysis correctly ([#1312](https://github.com/promptfoo/modelaudit/issues/1312)) ([9439adc](https://github.com/promptfoo/modelaudit/commit/9439adc87de190c319edc764720837c23a42e619))
- classify incomplete RKNN and Torch7 analysis correctly ([#1289](https://github.com/promptfoo/modelaudit/issues/1289)) ([6d0ad24](https://github.com/promptfoo/modelaudit/commit/6d0ad244b799a8681822ffab8ab7839e359e67aa))
- classify incomplete Skops coverage correctly ([#1298](https://github.com/promptfoo/modelaudit/issues/1298)) ([d618584](https://github.com/promptfoo/modelaudit/commit/d6185841a55ce00de004a79d4ee5c105f3afb23c))
- classify incomplete TAR member coverage correctly ([#1299](https://github.com/promptfoo/modelaudit/issues/1299)) ([0cb11b1](https://github.com/promptfoo/modelaudit/commit/0cb11b19e0b6cd80a14e42e4f99172938ab15e16))
- classify incomplete TorchServe analysis correctly ([#1297](https://github.com/promptfoo/modelaudit/issues/1297)) ([f443b02](https://github.com/promptfoo/modelaudit/commit/f443b02c024b188e08914b485a30c7ec197ac7ad))
- classify incomplete weight analysis correctly ([#1313](https://github.com/promptfoo/modelaudit/issues/1313)) ([e4138c1](https://github.com/promptfoo/modelaudit/commit/e4138c10402cc5e7f58c59b7a296c917d0d82978))
- classify incomplete ZIP and Keras coverage correctly ([#1300](https://github.com/promptfoo/modelaudit/issues/1300)) ([c350ab9](https://github.com/promptfoo/modelaudit/commit/c350ab93982a016815f1c5d91b5f5f15e5d47d66))
- classify PyTorch binary code patterns as findings ([#1497](https://github.com/promptfoo/modelaudit/issues/1497)) ([e9c6c0a](https://github.com/promptfoo/modelaudit/commit/e9c6c0afd456290f00a48e5796e0fb2b40043838))
- classify sevenzip probe limits as inconclusive ([#1296](https://github.com/promptfoo/modelaudit/issues/1296)) ([d7e1ad1](https://github.com/promptfoo/modelaudit/commit/d7e1ad1a03acaa97e7b0115c6e91a21736d54a16))
- classify unavailable binary artifact reads correctly ([#1305](https://github.com/promptfoo/modelaudit/issues/1305)) ([bc4e6b2](https://github.com/promptfoo/modelaudit/commit/bc4e6b27cdaf1a85610b94bdf8c69d3a34a6e370))
- classify unavailable CNTK and LightGBM reads correctly ([#1303](https://github.com/promptfoo/modelaudit/issues/1303)) ([26fcf41](https://github.com/promptfoo/modelaudit/commit/26fcf41c68d6062f9eaf2e29b72174ae656894de))
- classify unavailable Joblib reads correctly ([#1309](https://github.com/promptfoo/modelaudit/issues/1309)) ([5b56384](https://github.com/promptfoo/modelaudit/commit/5b56384ade28af193ab09e95e1d43992d4ad9f11))
- classify unavailable manifest and text reads correctly ([#1307](https://github.com/promptfoo/modelaudit/issues/1307)) ([5b50c71](https://github.com/promptfoo/modelaudit/commit/5b50c71e3c4bda4cbd99a0d4bc6c2ed97a1cc460))
- classify unavailable metadata reads correctly ([#1308](https://github.com/promptfoo/modelaudit/issues/1308)) ([fa4cdb0](https://github.com/promptfoo/modelaudit/commit/fa4cdb05c2d12f3a1c7ffb39abbdc981ef6ad72b))
- classify unavailable MetaGraph reads correctly ([#1304](https://github.com/promptfoo/modelaudit/issues/1304)) ([c00de0b](https://github.com/promptfoo/modelaudit/commit/c00de0ba3ddbe3acd18c6dd1c336fa09d14532f2))
- classify unavailable MXNet reads correctly ([#1301](https://github.com/promptfoo/modelaudit/issues/1301)) ([a7b8e27](https://github.com/promptfoo/modelaudit/commit/a7b8e272bada1164be86a7b2aea996e5f76268ad))
- classify unavailable serialized model reads correctly ([#1306](https://github.com/promptfoo/modelaudit/issues/1306)) ([113ba27](https://github.com/promptfoo/modelaudit/commit/113ba27b6365aec4eba5027ad580d2d1e2d0f0c8))
- classify unavailable TFLite analysis correctly ([#1311](https://github.com/promptfoo/modelaudit/issues/1311)) ([c3e1607](https://github.com/promptfoo/modelaudit/commit/c3e1607fc0b98fea60db8b112f9d63021870a0a5))
- **cloud:** enforce size caps on cached downloads ([#1507](https://github.com/promptfoo/modelaudit/issues/1507)) ([8f38004](https://github.com/promptfoo/modelaudit/commit/8f380044dc892351cdfbf6f765a22612c28cc976))
- confirm ONNX python_operator findings against the parsed graph ([#1254](https://github.com/promptfoo/modelaudit/issues/1254)) ([#1260](https://github.com/promptfoo/modelaudit/issues/1260)) ([beb71cd](https://github.com/promptfoo/modelaudit/commit/beb71cdf8e70961f8a949e854cc80ec164ac7d75))
- contain SBOM symlink hashing ([#1476](https://github.com/promptfoo/modelaudit/issues/1476)) ([f147ebc](https://github.com/promptfoo/modelaudit/commit/f147ebc275b92f328a97ab8002273213577efd9d))
- **core:** group HF cache shard symlinks ([#1252](https://github.com/promptfoo/modelaudit/issues/1252)) ([91f833d](https://github.com/promptfoo/modelaudit/commit/91f833d29d6f4714cad22646ce5947b19ebd2583))
- cover embedded browser and ctypes edges ([#1402](https://github.com/promptfoo/modelaudit/issues/1402)) ([ce31f2f](https://github.com/promptfoo/modelaudit/commit/ce31f2ff3316bfb66c89f3084eec58a1939f0379))
- cover patched PyTorch weight-load versions ([#1482](https://github.com/promptfoo/modelaudit/issues/1482)) ([4c0bdb3](https://github.com/promptfoo/modelaudit/commit/4c0bdb3ce7867e8b14779f873fbea205f5ce29e1))
- detect asyncio subprocess launches in embedded Python ([#1366](https://github.com/promptfoo/modelaudit/issues/1366)) ([f520c0d](https://github.com/promptfoo/modelaudit/commit/f520c0db8430e66e073445f68898d26741f5fec4))
- detect disguised PyTorch ZIP executables ([#1318](https://github.com/promptfoo/modelaudit/issues/1318)) ([00bc356](https://github.com/promptfoo/modelaudit/commit/00bc356079fe8ecc8f9c504bfa310c0a33958a8d))
- detect dynamic picklescan protocol hooks ([#1375](https://github.com/promptfoo/modelaudit/issues/1375)) ([400c132](https://github.com/promptfoo/modelaudit/commit/400c132628dd4cd31e243e4e9c46cdb5af1db46a))
- detect dynamic TorchServe handler primitives ([#1471](https://github.com/promptfoo/modelaudit/issues/1471)) ([5c28aee](https://github.com/promptfoo/modelaudit/commit/5c28aee887787a0f9be7d93fafec3a3ae38a9c4c))
- detect embedded runpy execution calls ([#1372](https://github.com/promptfoo/modelaudit/issues/1372)) ([1f9a8d5](https://github.com/promptfoo/modelaudit/commit/1f9a8d59d19d480b685ad5966f5b1be4969e085c))
- detect embedded webbrowser launch calls ([#1373](https://github.com/promptfoo/modelaudit/issues/1373)) ([f1b2df6](https://github.com/promptfoo/modelaudit/commit/f1b2df68a72273431fc9bead749980bc3f7d7edd))
- detect Keras weights-only external HDF5 refs ([69810c2](https://github.com/promptfoo/modelaudit/commit/69810c21cf07c3ce711c57d320bbf9955d83bba0))
- detect namespace-hidden archive Python calls ([#1317](https://github.com/promptfoo/modelaudit/issues/1317)) ([ae2deb3](https://github.com/promptfoo/modelaudit/commit/ae2deb3d3da5fe7323e71ea1f547c8add485927a))
- detect NeMo torch extension targets ([edb642c](https://github.com/promptfoo/modelaudit/commit/edb642c9aa3eb76f37ac7380bbc74087c6d462c6))
- detect newline-separated picklescan calls ([#1481](https://github.com/promptfoo/modelaudit/issues/1481)) ([8dcbbb1](https://github.com/promptfoo/modelaudit/commit/8dcbbb1776e68d1317b0f8c94807ebb20bac24cc))
- detect obscured GGUF chat templates ([#1315](https://github.com/promptfoo/modelaudit/issues/1315)) ([8d184c9](https://github.com/promptfoo/modelaudit/commit/8d184c915809415c959545ce2692ff5781a3ca16))
- detect os process launches in embedded Python ([#1363](https://github.com/promptfoo/modelaudit/issues/1363)) ([642fd4c](https://github.com/promptfoo/modelaudit/commit/642fd4cb9033d377ac6f8cd56bd8f054d13d2daf))
- disable sampled large-file scan caching ([#1459](https://github.com/promptfoo/modelaudit/issues/1459)) ([0ddbb93](https://github.com/promptfoo/modelaudit/commit/0ddbb93bd9dea19af83e8453d32b2c5e5b0425d7))
- enforce cloud download size caps ([#1407](https://github.com/promptfoo/modelaudit/issues/1407)) ([10e1342](https://github.com/promptfoo/modelaudit/commit/10e1342522d83366d840b55983d385d3e692239b))
- enforce Hugging Face download budgets ([#1413](https://github.com/promptfoo/modelaudit/issues/1413)) ([1587131](https://github.com/promptfoo/modelaudit/commit/1587131c5aa32eea32a8f8011c69e9056d97050d))
- enforce huggingface file size budget ([#1410](https://github.com/promptfoo/modelaudit/issues/1410)) ([7f55f52](https://github.com/promptfoo/modelaudit/commit/7f55f5230c8e750cbcaed51d0d9993968ea2fc47))
- enforce JFrog download size budgets ([#1416](https://github.com/promptfoo/modelaudit/issues/1416)) ([9cb392f](https://github.com/promptfoo/modelaudit/commit/9cb392f8e039c7bfd68bcddb00f9553d8488d747))
- enforce PyTorch Hub download budgets ([#1452](https://github.com/promptfoo/modelaudit/issues/1452)) ([d8e74fa](https://github.com/promptfoo/modelaudit/commit/d8e74fae9ff10fa794f04cfcb069ae5228ca23e5))
- fail closed on embedded Python JIT budget gaps ([#1502](https://github.com/promptfoo/modelaudit/issues/1502)) ([09a4844](https://github.com/promptfoo/modelaudit/commit/09a4844081e16afbba8c0bf5e84c4854ef90b52f))
- fail closed on embedded weights without h5py ([#1433](https://github.com/promptfoo/modelaudit/issues/1433)) ([463bc2c](https://github.com/promptfoo/modelaudit/commit/463bc2c34a938d3bfd8e997dc8b99441216b597f))
- fail closed on empty Hugging Face repo listings ([#1411](https://github.com/promptfoo/modelaudit/issues/1411)) ([1cbb8aa](https://github.com/promptfoo/modelaudit/commit/1cbb8aa5749ad5ec2223f8012bdb5595a4576770))
- fail closed on encoded nested probe cap ([6633dac](https://github.com/promptfoo/modelaudit/commit/6633dac9d284b4f3bcd994349cb2d16306e01842))
- fail closed on executable ZIP scanner gaps ([#1487](https://github.com/promptfoo/modelaudit/issues/1487)) ([889db72](https://github.com/promptfoo/modelaudit/commit/889db727469ce16caaebed66f650cc27b3b1e643))
- fail closed on hf streaming extensionless listings ([#1492](https://github.com/promptfoo/modelaudit/issues/1492)) ([d70dec4](https://github.com/promptfoo/modelaudit/commit/d70dec43130671a1821bcdd65b982e2c5db6968c))
- fail closed on incomplete Flax traversal ([#1295](https://github.com/promptfoo/modelaudit/issues/1295)) ([335d06c](https://github.com/promptfoo/modelaudit/commit/335d06cc06bbc1e4c2a43d9abf76760b97362849))
- fail closed on incomplete JAX analysis ([#1292](https://github.com/promptfoo/modelaudit/issues/1292)) ([a3558f1](https://github.com/promptfoo/modelaudit/commit/a3558f15aa89273cd21604dc38ac9e5e5155e5b5))
- fail closed on incomplete PyTorch ZIP scans ([65faa90](https://github.com/promptfoo/modelaudit/commit/65faa90034da9862bb8a89b4001e9bf180d03101))
- fail closed on malformed SavedModel metadata ([#1464](https://github.com/promptfoo/modelaudit/issues/1464)) ([60d5307](https://github.com/promptfoo/modelaudit/commit/60d530763b925edee382bef34800c94b3e5ece34))
- fail closed on NumPy object pickle skips ([#1460](https://github.com/promptfoo/modelaudit/issues/1460)) ([59c52b1](https://github.com/promptfoo/modelaudit/commit/59c52b17eb0f41e41a54c41f0db53061e67e7e29))
- fail closed on oversized standalone Jinja templates ([#1283](https://github.com/promptfoo/modelaudit/issues/1283)) ([76f221e](https://github.com/promptfoo/modelaudit/commit/76f221e431a32687a299482d230521750fa35bc3))
- fail closed on partial cloud metadata ([#1404](https://github.com/promptfoo/modelaudit/issues/1404)) ([70db661](https://github.com/promptfoo/modelaudit/commit/70db661626572c128600842a1f0a0172c790fa7c))
- fail closed on pickle import reference truncation ([#1449](https://github.com/promptfoo/modelaudit/issues/1449)) ([5ddac28](https://github.com/promptfoo/modelaudit/commit/5ddac28195813e8f5cb425a158b7c1f5d03caa79))
- fail closed on protocol 5 pickle buffers ([#1450](https://github.com/promptfoo/modelaudit/issues/1450)) ([e696a1f](https://github.com/promptfoo/modelaudit/commit/e696a1ff9452c9b9a7156325a1ff791f8ecd8ac6))
- fail closed on StringLookup external vocab metadata ([#1484](https://github.com/promptfoo/modelaudit/issues/1484)) ([b994dc3](https://github.com/promptfoo/modelaudit/commit/b994dc3f5f02b119c2359790dedbf7e9a345b087))
- fail closed on truncated CNTK string analysis ([#1290](https://github.com/promptfoo/modelaudit/issues/1290)) ([c6ee60f](https://github.com/promptfoo/modelaudit/commit/c6ee60f435bab3cd9df6f37267fab757eb3af866))
- fail closed on unavailable Keras ZIP scanner ([#1474](https://github.com/promptfoo/modelaudit/issues/1474)) ([0183a9e](https://github.com/promptfoo/modelaudit/commit/0183a9e71a8778c8050f4aac8cf84860e0a7c618))
- fail unsafe keras h5 lambda ambiguity ([#1434](https://github.com/promptfoo/modelaudit/issues/1434)) ([548d0f2](https://github.com/promptfoo/modelaudit/commit/548d0f20610820d9fc3189281b870e520ac227a4))
- flag import-only custom pickle globals ([#1499](https://github.com/promptfoo/modelaudit/issues/1499)) ([ca3a476](https://github.com/promptfoo/modelaudit/commit/ca3a4768b2dd691fb03f98da24d17a655a378162))
- flag keras fixed-boundary prereleases ([#1431](https://github.com/promptfoo/modelaudit/issues/1431)) ([0f6ea92](https://github.com/promptfoo/modelaudit/commit/0f6ea928115fae440065a4a12fc7dac2650a0f4f))
- flag native keras config modules ([#1430](https://github.com/promptfoo/modelaudit/issues/1430)) ([440fe18](https://github.com/promptfoo/modelaudit/commit/440fe18afd5bf99de3f1344cb76aa6600890c053))
- flag oversized pickle frames as tampered ([#1448](https://github.com/promptfoo/modelaudit/issues/1448)) ([c4758fd](https://github.com/promptfoo/modelaudit/commit/c4758fdc66dd831e346a5445c60a02c55fe6186a))
- harden asyncio subprocess review follow-up ([#1398](https://github.com/promptfoo/modelaudit/issues/1398)) ([31077f3](https://github.com/promptfoo/modelaudit/commit/31077f33ee1b4e31d1c82aca036a01b166b31fc0))
- harden embedded ctypes/browser analysis after [#1402](https://github.com/promptfoo/modelaudit/issues/1402) ([#1403](https://github.com/promptfoo/modelaudit/issues/1403)) ([0d37ebc](https://github.com/promptfoo/modelaudit/commit/0d37ebc6980e706d629c8de481fef12de032de56))
- harden embedded Python builtin alias detection ([#1420](https://github.com/promptfoo/modelaudit/issues/1420)) ([fadceb3](https://github.com/promptfoo/modelaudit/commit/fadceb38e1b4287301555534d73ef0215d9d2ba9))
- harden Keras ZIP external reference analysis ([#1423](https://github.com/promptfoo/modelaudit/issues/1423)) ([a0e00cf](https://github.com/promptfoo/modelaudit/commit/a0e00cf4dd633fca3320354310b68fb90bfe494d))
- harden Keras ZIP version attribution ([#1424](https://github.com/promptfoo/modelaudit/issues/1424)) ([57ca7f3](https://github.com/promptfoo/modelaudit/commit/57ca7f3fc27ecbd4980f10d6efc229038fcbc7a5))
- harden Keras ZIP wrapper traversal ([#1425](https://github.com/promptfoo/modelaudit/issues/1425)) ([713eb4d](https://github.com/promptfoo/modelaudit/commit/713eb4db979a355c6f08d04154f80dc2ee8a4322))
- harden late embedded Python replay analysis ([#1446](https://github.com/promptfoo/modelaudit/issues/1446)) ([6b625ff](https://github.com/promptfoo/modelaudit/commit/6b625ff994c50eb4aac006fcfd9a7e6607aa246c))
- harden legacy JAX checkpoint routing ([#1397](https://github.com/promptfoo/modelaudit/issues/1397)) ([4db8d50](https://github.com/promptfoo/modelaudit/commit/4db8d50254d99cb8eaed8afb0c3af8c5601b83cd))
- harden mixed Keras H5 Lambda analysis ([#1422](https://github.com/promptfoo/modelaudit/issues/1422)) ([6d1ba2e](https://github.com/promptfoo/modelaudit/commit/6d1ba2eacc949c16f79c4b9d6393feee46e7f095))
- harden MXNet overlap routing after merge audit ([#1378](https://github.com/promptfoo/modelaudit/issues/1378)) ([4e55dd0](https://github.com/promptfoo/modelaudit/commit/4e55dd07a2d7028e3e68178c5754d51f0ccbad14))
- harden NeMo Hydra interpolation analysis ([#1427](https://github.com/promptfoo/modelaudit/issues/1427)) ([099417a](https://github.com/promptfoo/modelaudit/commit/099417a03fb197535f2ba45214d836044d4b20ae))
- harden PyTorch Hub streaming cleanup ([#1454](https://github.com/promptfoo/modelaudit/issues/1454)) ([2f11b7c](https://github.com/promptfoo/modelaudit/commit/2f11b7cb43a68024e9d944ab3e5ce27957bd0c94))
- harden standalone Keras H5 external reference analysis ([#1421](https://github.com/promptfoo/modelaudit/issues/1421)) ([64e643f](https://github.com/promptfoo/modelaudit/commit/64e643ff954a7daa2664685b487bdcbf5a7b86cc))
- harden structured Jinja size handling ([#1418](https://github.com/promptfoo/modelaudit/issues/1418)) ([1165a0e](https://github.com/promptfoo/modelaudit/commit/1165a0e2a0bdf0f2babd985cb40f68c62a74a73e))
- honor compatible header alias routing ([#1272](https://github.com/promptfoo/modelaudit/issues/1272)) ([ee9611e](https://github.com/promptfoo/modelaudit/commit/ee9611e48113cd3c81ec405175bfcb090dd4e62d))
- include supported PyTorch Hub artifacts ([#1453](https://github.com/promptfoo/modelaudit/issues/1453)) ([a3e1616](https://github.com/promptfoo/modelaudit/commit/a3e16167f2f55445780daf5ad82ba4ba8820b05d))
- keep docker digest updates CI-compatible ([#1258](https://github.com/promptfoo/modelaudit/issues/1258)) ([406ed50](https://github.com/promptfoo/modelaudit/commit/406ed504be547961a2d4a95048eff32d37b64d05))
- keep shard siblings within scan root ([a1efccb](https://github.com/promptfoo/modelaudit/commit/a1efccbe5298d6de8725f88335228f8de3b39a2e))
- **keras:** redact authorization detail aliases ([#1511](https://github.com/promptfoo/modelaudit/issues/1511)) ([18de054](https://github.com/promptfoo/modelaudit/commit/18de0547a499b2779e823f7f379b9262d0fcec9f))
- **manifest:** fail closed on cloud URL read errors ([#1396](https://github.com/promptfoo/modelaudit/issues/1396)) ([cf1da88](https://github.com/promptfoo/modelaudit/commit/cf1da887a66c6fb21cc9ceacae89c2854f210793))
- mark compressed partial scans inconclusive ([#1286](https://github.com/promptfoo/modelaudit/issues/1286)) ([39b8f58](https://github.com/promptfoo/modelaudit/commit/39b8f586b29f77b248feff4948a76ab030f12207))
- mark oversized structured Jinja templates incomplete ([6662d3d](https://github.com/promptfoo/modelaudit/commit/6662d3d489a10764a24c5310965d4f9d9f3a9b74))
- mark truncated pickle binary tails incomplete ([#1445](https://github.com/promptfoo/modelaudit/issues/1445)) ([cae15c4](https://github.com/promptfoo/modelaudit/commit/cae15c4698cb0a641354778ebe4849fcaa9e0e1e))
- **nemo:** fail closed on linked load semantics ([#1377](https://github.com/promptfoo/modelaudit/issues/1377)) ([b952e4b](https://github.com/promptfoo/modelaudit/commit/b952e4b970acd9c4e315afb325adb7b0b7fbcee5))
- omit SafeTensors custom metadata from security view ([#1440](https://github.com/promptfoo/modelaudit/issues/1440)) ([23e7c44](https://github.com/promptfoo/modelaudit/commit/23e7c448e6c8706dca850848f0f8c6744f9e877c))
- **onnx:** scan function default graphs ([#1273](https://github.com/promptfoo/modelaudit/issues/1273)) ([10c57ed](https://github.com/promptfoo/modelaudit/commit/10c57ed00fd7b2fc1e5f9623b4b920e1f23b629f))
- **onnx:** scan nested Python operators ([#1265](https://github.com/promptfoo/modelaudit/issues/1265)) ([40850e3](https://github.com/promptfoo/modelaudit/commit/40850e3e1a5ea4396c45034a3766390f6e263e5a))
- preflight 7z extraction budgets ([bf7f3de](https://github.com/promptfoo/modelaudit/commit/bf7f3de9001a7dd6e4c8d5fc1706dd51a7732280))
- preserve Flax routing across ambiguous prefixes ([#1379](https://github.com/promptfoo/modelaudit/issues/1379)) ([b3438b8](https://github.com/promptfoo/modelaudit/commit/b3438b8d30070d7ec7b1ed8325429b28445ed706))
- preserve visible JAX findings in oversized JSON ([#1380](https://github.com/promptfoo/modelaudit/issues/1380)) ([39afcf0](https://github.com/promptfoo/modelaudit/commit/39afcf05e7149086bbbd8477b2e33ff52704ed3e))
- redact code evidence in scanner findings ([#1495](https://github.com/promptfoo/modelaudit/issues/1495)) ([1c2855e](https://github.com/promptfoo/modelaudit/commit/1c2855ebbe9a42a32919d3d054549a91c88afafe))
- redact compound credential evidence ([4a0a364](https://github.com/promptfoo/modelaudit/commit/4a0a364c03bc68a76fdfcdc6d4ab215909f864db))
- redact flax msgpack evidence ([#1409](https://github.com/promptfoo/modelaudit/issues/1409)) ([66c55cb](https://github.com/promptfoo/modelaudit/commit/66c55cb92b8299d3d04cb78d09ca84b1edbd4082))
- redact Keras evidence secrets ([#1475](https://github.com/promptfoo/modelaudit/issues/1475)) ([37eda4e](https://github.com/promptfoo/modelaudit/commit/37eda4e69404458d14aeba95f64a03de97761891))
- redact keras zip finding details ([#1436](https://github.com/promptfoo/modelaudit/issues/1436)) ([b90d08d](https://github.com/promptfoo/modelaudit/commit/b90d08dcb0532bc5ad2bcc7ab1818f3522aad8f0))
- redact LightGBM evidence excerpts ([#1437](https://github.com/promptfoo/modelaudit/issues/1437)) ([fed2313](https://github.com/promptfoo/modelaudit/commit/fed23134c5cffea10c98e644c6c3d61ef0fa1fb7))
- redact metadata secret previews ([#1439](https://github.com/promptfoo/modelaudit/issues/1439)) ([a96f83a](https://github.com/promptfoo/modelaudit/commit/a96f83af949114e6c1adebb9bf05a5e60c9ae368))
- redact network URL path tokens ([fa5fd17](https://github.com/promptfoo/modelaudit/commit/fa5fd1734651ada47d3329cd8b1abaf4f7954fee))
- redact R serialized executable samples ([#1456](https://github.com/promptfoo/modelaudit/issues/1456)) ([7c3e10c](https://github.com/promptfoo/modelaudit/commit/7c3e10c4e810042c9fea4de75d6e57a0e0365869))
- redact SavedModel decoded previews ([ba6eaa1](https://github.com/promptfoo/modelaudit/commit/ba6eaa18eea5c6d6b11c6b849a3f93a87acd1b7e))
- redact secret detector contexts ([923f6af](https://github.com/promptfoo/modelaudit/commit/923f6af40ee7e81da1c833d3012fd79ce787d39c))
- reject unsafe JFrog credential targets ([#1490](https://github.com/promptfoo/modelaudit/issues/1490)) ([11d8978](https://github.com/promptfoo/modelaudit/commit/11d8978d6a450740e0bad0e0f1a7ab7b70e478b4))
- repair nightly and docker ci ([#1255](https://github.com/promptfoo/modelaudit/issues/1255)) ([4c8fa7b](https://github.com/promptfoo/modelaudit/commit/4c8fa7b8e21e39b2b7bba120beaf1d9441ade48b))
- report Keras external refs despite metadata ([#1478](https://github.com/promptfoo/modelaudit/issues/1478)) ([0c63514](https://github.com/promptfoo/modelaudit/commit/0c63514d466c54877b3d9d7ee1ec1dc2e5b360f9))
- report Keras H5 external refs despite metadata ([#1483](https://github.com/promptfoo/modelaudit/issues/1483)) ([5997e06](https://github.com/promptfoo/modelaudit/commit/5997e06d9be1a4a2031aa245eaa2ca08332c2a91))
- require ETags for cloud cache hits ([1a8e39d](https://github.com/promptfoo/modelaudit/commit/1a8e39d169f008f2eb6ca494b07188d0e12c92ae))
- resolve follow-up quality findings ([#1222](https://github.com/promptfoo/modelaudit/issues/1222)) ([2968961](https://github.com/promptfoo/modelaudit/commit/2968961a40adf5c9e9333d1a2c601cc9aca7fa4e))
- restrict auth token API hosts ([#1486](https://github.com/promptfoo/modelaudit/issues/1486)) ([9ccddc5](https://github.com/promptfoo/modelaudit/commit/9ccddc58d59c7e702e52743d79a5c50f37195359))
- restrict JFrog credential forwarding ([8287edd](https://github.com/promptfoo/modelaudit/commit/8287edde56b084dc04bafa45bfe27f4e598f418b))
- retain oversized renamed SafeTensors candidates ([#1285](https://github.com/promptfoo/modelaudit/issues/1285)) ([64efefa](https://github.com/promptfoo/modelaudit/commit/64efefa93bbd5df6bdb27bfb33a367a0d0088172))
- route disguised llamafiles and classify preview read failures ([#1267](https://github.com/promptfoo/modelaudit/issues/1267)) ([ad55249](https://github.com/promptfoo/modelaudit/commit/ad55249069125ba83e045f49394cdb22823355ea))
- route disguised torch7 payloads by content ([#1268](https://github.com/promptfoo/modelaudit/issues/1268)) ([9ba9cd1](https://github.com/promptfoo/modelaudit/commit/9ba9cd1043f54c696c1bba47951cc231f0d320db))
- route extensionless XGBoost and classify incomplete analysis ([#1276](https://github.com/promptfoo/modelaudit/issues/1276)) ([46bffb4](https://github.com/promptfoo/modelaudit/commit/46bffb4d179125bb2fce8be5b1919369c9ac5151))
- route large and renamed Flax MessagePack checkpoints ([#1280](https://github.com/promptfoo/modelaudit/issues/1280)) ([40766c4](https://github.com/promptfoo/modelaudit/commit/40766c43df6ca843166ad5a9801a979552aa14c6))
- route padded and renamed JAX JSON checkpoints ([#1281](https://github.com/promptfoo/modelaudit/issues/1281)) ([62270b4](https://github.com/promptfoo/modelaudit/commit/62270b43f78caf40b4519d750ec48a821ea03e35))
- route prefixed renamed ONNX payloads by structure ([#1287](https://github.com/promptfoo/modelaudit/issues/1287)) ([b022bbb](https://github.com/promptfoo/modelaudit/commit/b022bbb900e6555e668ea7696663476ed5d52b2e))
- route renamed binary formats and classify ExecuTorch read failures ([#1271](https://github.com/promptfoo/modelaudit/issues/1271)) ([c86dd85](https://github.com/promptfoo/modelaudit/commit/c86dd85892f86a78952d078ed1c6bbd7e3d782b8))
- route renamed CNTK and LightGBM payloads ([#1269](https://github.com/promptfoo/modelaudit/issues/1269)) ([877aa10](https://github.com/promptfoo/modelaudit/commit/877aa10813ab39e6b5352bc68346f92687c09d80))
- route renamed MXNet symbol graphs by structure ([#1278](https://github.com/promptfoo/modelaudit/issues/1278)) ([1c0b3c5](https://github.com/promptfoo/modelaudit/commit/1c0b3c5c23ebfb99181bba28a8b873e004674f8b))
- route renamed NeMo archives by structure ([#1274](https://github.com/promptfoo/modelaudit/issues/1274)) ([bf96228](https://github.com/promptfoo/modelaudit/commit/bf96228c653c739b1afcc6eedc4d06721945c067))
- route renamed R workspace artifacts ([#1322](https://github.com/promptfoo/modelaudit/issues/1322)) ([e004deb](https://github.com/promptfoo/modelaudit/commit/e004deb1699626465e9c57917b8c089e1aab61bc))
- route renamed TensorFlow protobuf models by structure ([#1284](https://github.com/promptfoo/modelaudit/issues/1284)) ([3327c39](https://github.com/promptfoo/modelaudit/commit/3327c39fe327541f8b2fbf25134e27b4e3d914f5))
- **routing:** avoid false Flax overlap on complete pickles ([#1506](https://github.com/promptfoo/modelaudit/issues/1506)) ([6510430](https://github.com/promptfoo/modelaudit/commit/6510430a1c38e7fe8a6536fb0d844846ec1b0482))
- **routing:** preserve Torch7 findings in Llamafile polyglots ([#1376](https://github.com/promptfoo/modelaudit/issues/1376)) ([2e95c88](https://github.com/promptfoo/modelaudit/commit/2e95c88eb37043a72551a636e30e9df54e72f486))
- run text sidecar security detectors ([#1498](https://github.com/promptfoo/modelaudit/issues/1498)) ([9e3f581](https://github.com/promptfoo/modelaudit/commit/9e3f5811568755bcc13f666d633a02971742e7cd))
- scan duplicate executorch pickle members ([#1408](https://github.com/promptfoo/modelaudit/issues/1408)) ([5b4c616](https://github.com/promptfoo/modelaudit/commit/5b4c6161050018a65c58813eba2be7efa7d6a13e))
- scan hidden compressed payload risks ([#1320](https://github.com/promptfoo/modelaudit/issues/1320)) ([77ec76f](https://github.com/promptfoo/modelaudit/commit/77ec76fb145d4ea67f817b07635f655e53f145d8))
- scan late PyTorch binary executable signatures ([#1451](https://github.com/promptfoo/modelaudit/issues/1451)) ([bd2782c](https://github.com/promptfoo/modelaudit/commit/bd2782c76ab58b188bb35d47ee4a7f969399f98d))
- scan namespaced OpenVINO layers ([#1314](https://github.com/promptfoo/modelaudit/issues/1314)) ([59794d6](https://github.com/promptfoo/modelaudit/commit/59794d6fdb901ecd55878444b78ab7ea01a8c1c8))
- scan nested ONNX external initializers ([d3a9130](https://github.com/promptfoo/modelaudit/commit/d3a9130013c72b04c75bba424e783bea35c7242e))
- scan nested ONNX external tensor references ([#1399](https://github.com/promptfoo/modelaudit/issues/1399)) ([5071995](https://github.com/promptfoo/modelaudit/commit/5071995c630d804409b3e051e609a32d04b8a07e))
- scan padded SavedModel protobuf strings ([#1469](https://github.com/promptfoo/modelaudit/issues/1469)) ([b26c000](https://github.com/promptfoo/modelaudit/commit/b26c00095fc9a23ab45e2d7087644ab4221b95a3))
- scan protocol zero JAX checkpoint pickles ([aa580c6](https://github.com/promptfoo/modelaudit/commit/aa580c677172b611d93b65d5a18c110d37efc873))
- scan raw nested pickles in unicode strings ([#1461](https://github.com/promptfoo/modelaudit/issues/1461)) ([4278da9](https://github.com/promptfoo/modelaudit/commit/4278da93863ae5972de9e79eddc06bd5692974b5))
- scan RKNN safe metadata values ([cd833c2](https://github.com/promptfoo/modelaudit/commit/cd833c2050709acd15eac7d3c84016200f6330f2))
- skip hashing files over scan size limit ([#1441](https://github.com/promptfoo/modelaudit/issues/1441)) ([2b46042](https://github.com/promptfoo/modelaudit/commit/2b46042bf59de2aa628cde73b61e8990a2a20fcc))
- sniff cloud content before selective skip ([#1405](https://github.com/promptfoo/modelaudit/issues/1405)) ([90c5627](https://github.com/promptfoo/modelaudit/commit/90c5627ab40ec0f8fdd92be82ffa42e2c5999faf))
- sniff JFrog folder content before selective skip ([#1417](https://github.com/promptfoo/modelaudit/issues/1417)) ([372a72a](https://github.com/promptfoo/modelaudit/commit/372a72ab51868b4ed72a5462fffe6090b72494e9))
- strip jfrog credentials on redirects ([#1415](https://github.com/promptfoo/modelaudit/issues/1415)) ([6869361](https://github.com/promptfoo/modelaudit/commit/686936159f192b66201b2ec46ddee9019cd1ad72))
- terminate call-graph alias fixpoint on oscillating rebinds ([#1247](https://github.com/promptfoo/modelaudit/issues/1247)) ([#1259](https://github.com/promptfoo/modelaudit/issues/1259)) ([89895a4](https://github.com/promptfoo/modelaudit/commit/89895a4c646feabb98888fece9cf12ef283d351e))
- **torch7:** restore ASCII serialized routing ([#1263](https://github.com/promptfoo/modelaudit/issues/1263)) ([a0cf7f0](https://github.com/promptfoo/modelaudit/commit/a0cf7f09061c0d327a366e66838a516624dd4191))
- treat Keras fixed-version prereleases as vulnerable ([ae76cb9](https://github.com/promptfoo/modelaudit/commit/ae76cb9d453aea8a19625e41f75ecee7d109e691))

### Performance Improvements

- mmap TFLite files for zero-copy FlatBuffer scanning ([#1503](https://github.com/promptfoo/modelaudit/issues/1503)) ([ce3b4f4](https://github.com/promptfoo/modelaudit/commit/ce3b4f4e8f0ac5899e9cdfff93b8c5bb0c9efe42))
- restore realistic benchmark suite ([#1223](https://github.com/promptfoo/modelaudit/issues/1223)) ([9c36efb](https://github.com/promptfoo/modelaudit/commit/9c36efb472f91bcf8d9d0158a622621254cd81b0))
- reuse call graph analysis in directory scans ([#1266](https://github.com/promptfoo/modelaudit/issues/1266)) ([2f01ddf](https://github.com/promptfoo/modelaudit/commit/2f01ddfc88d1b625687867b6745237fe25aa3bb3))

### Documentation

- align picklescan version guidance ([#1279](https://github.com/promptfoo/modelaudit/issues/1279)) ([a53eb11](https://github.com/promptfoo/modelaudit/commit/a53eb112fcbdf4d6baca1ae0124aba8129cb95e1))

### Bug Fixes

- prevent sharded-model scans from accepting changed family membership, stale shard identities, or unsafe aliases
- invalidate cached pickle call-graph results when analyzed Python sources, search paths, or loaded module origins change
- harden CLI scan, SBOM, metadata, and scanner-catalog output writes against links, reparse points, and special files; preserve Windows ownership and ACLs, and reject EFS-encrypted destinations that cannot be replaced without changing recipients
- distinguish valid R call/index argument tags from malformed credential assignments and fail closed on incomplete function bodies
- require every concrete non-local MLflow artifact target to match `MODELAUDIT_MLFLOW_ALLOWED_ARTIFACT_URIS`, including artifact-path-specific entries, while safely composing local overlays and binding downloads to the validated repositories
- validate OCI layer member and link metadata without suppressing regular-file payload scans, while preserving valid container-root symlinks
- prevent cache identity checks from accepting temporary higher-ancestor path swaps
- preflight MLflow artifact sizes and copy supported local repositories under hard byte limits, rejecting unsafe paths, size drift, and backends that cannot enforce the configured download budget
- omit attacker-controlled Keras H5 Lambda names, module/function references, source, bytecode, code-analysis, malformed config, compiler-error, nested-key, and fake wrapped-layer evidence; clean up temporary Python compiler artifacts; fail closed on malformed scalar functions; and avoid substring-only malformed-source warnings
- fail closed on standalone and Keras ZIP HDF5 scans when `h5py` is unavailable, including content-routed and extensionless user-block files, while preserving overlapping format findings and invalidating stale cached results
- fail closed when raw secret, JIT, or network detector analysis errors occur, and when memory-mapped files change during scanning
- mark unresolved DVC outputs as incomplete scan coverage instead of scanning pointer text as clean
- redact secret-bearing TensorFlow MetaGraph executable previews and correlation examples
- redact credential-shaped Torch7 evidence and detect execution primitives across chunk boundaries and alternate Lua syntax
- bind cache reads and writes to complete file and pathname identities captured before scanning
- bind SBOM hashing to stable scan-root descriptors and omit hashes for outside, swapped, or missing local symlink targets
- detect native execution modules and nested serialized callables in Keras configs without promoting unimportable dotted native-module paths
- classify noncanonical Keras versions inside wholly vulnerable numeric ranges and avoid over-attributing wildcard fixed lines
- preserve selected content-routed and exact-name cloud/JFrog artifacts, structurally filter renamed JFrog ZIPs, share cloud probe and download budgets, isolate selective directory caches, and exclude confidently unselected shared-suffix formats
- detect TorchServe MAR handler execution primitives reached through dynamic imports, namespace lookups, literal selection, callbacks, and partial callables without flagging statically unreachable paths
- omit sensitive LightGBM model excerpts and network values from finding evidence
- fail closed when TensorFlow SavedModel graph traversal exceeds bounded node or function budgets
- restrict bearer-token authentication to validated HTTPS base API hosts before requests and preserve prior credential routing when config persistence fails
- redact credential-bearing and unrelated URL context from network and C&C finding snippets while preserving nested query and fragment endpoints
- enforce JFrog file and folder download size budgets before and during remote artifact transfer, and bound Storage API metadata responses
- validate and bound OCI gzip framing and raw TAR metadata before parsing layers, preventing decompression-budget dilution and malformed-trailer bypasses
- fail closed on embedded Keras HDF5 weights when `h5py` is unavailable while preserving full-payload, generic, and concatenated user-block security findings
- omit raw SafeTensors custom metadata values from security-only output while retaining precise redacted risk flags and rejecting malformed metadata maps
- block 7-Zip symlinks, junctions, and ambiguous duplicate member names before extraction
- add aggregate file, byte, and depth budgets to directory metadata extraction and reject non-regular entries and symlink targets
- redact and detect secrets in R serialized executable samples across native assignment syntax
- redact authorization aliases across structured, malformed, subscripted, and R scanner evidence
- scan padded TensorFlow SavedModel protobuf scalar and repeated string attributes past the legacy 10 KB injection-check window
- mark malformed SavedModel `keras_metadata.pb` analysis as inconclusive instead of a clean scan
- fail closed on pickle protocol 5 `NEXT_BUFFER` opcodes instead of reporting clean coverage
- bound `keras_metadata.pb` parsing in SavedModel scans, fail closed when the budget is exceeded, and continue analysis when a system hash policy disables MD5
- fail closed when structurally recognized Keras ZIP scanners are unavailable while retaining generic ZIP security findings
- redact sensitive decoded previews in TensorFlow SavedModel collection, PyFunc, and Keras metadata findings
- report proven oversized pickle `FRAME` length mismatches as structural tampering without misclassifying incomplete frame reads
- fail closed on novel standalone picklescan import/callable metadata truncation without masking operational read errors or repeated benign imports
- skip scan-result caching for sampled large-file fingerprints
- classify high-confidence active code patterns in PyTorch binary artifacts as security findings so scan exits reflect them
- run bounded secret and network-content checks for ML text sidecars and prefer strict LightGBM content over native Flax suffixes
- bound Flax MessagePack decoding/traversal and Orbax metadata JSON parsing so oversized JAX/Flax checkpoints fail closed
- avoid false inconclusive Flax overlap results for complete pickle payloads with no trailing data
- preserve dangerous embedded-Python builtin detection across aliases, builtin namespaces, and control flow
- bound Keras ZIP HDF5 external-reference inspection and evidence, preserve hard-link cycle traversal, and flag malformed Lambda metadata
- fail closed on noncanonical Keras ZIP Lambda and external-reference versions
- scan ONNX external data references in sparse initializers, tensor-valued attributes, and function defaults
- avoid false-positive process-launch findings for parsed framed Python string literals
- detect dangerous Python calls retrieved through module namespace dictionaries in ZIP and TAR members
- fail closed on malformed Keras version suffixes used for CVE boundary checks
- fail closed when executable ZIP subtype scanners are unavailable
- reject local, plaintext, and redirecting JFrog credential targets
- detect embedded Python `os.exec*`, `os.spawn*`, `os.posix_spawn*`, and `os.startfile` process-launch calls in archives and JIT-scanned content
- detect embedded Python `asyncio.create_subprocess_*` calls and resolved JIT `subprocess` launch aliases
- detect embedded Python `runpy.run_module`, `runpy.run_path`, and `runpy._run_module_as_main` dynamic-module execution calls
- preserve embedded Python runpy, webbrowser, and ctypes findings across continued imports, late aliases, and bounded tail-window extraction gaps
- preserve late `runpy` execution findings across bounded state updates, restoration, and builtin shadowing
- mark embedded Python/JIT byte and snippet budget exhaustion as incomplete coverage instead of clean scans
- detect embedded Python `webbrowser` launches and `ctypes` native-library loads in archives and JIT-scanned content
- resolve embedded `ctypes` loads through more CDLL-subclass construction forms (`__new__` returning inside `try`/`for`/`while`/`with`, `super()`/`*args` initializer forwarding) and indirect loader/controller bindings (conditional, boolean, walrus, and loop-bound expressions)
- honor benign loader/controller member overwrites spelled as `setattr(..., **{})` or starred `setattr(*(...))`
- fail closed on deeply nested embedded Python members and bound embedded-snippet alias probing so crafted archives cannot crash or stall the scan
- scan dangerous RKNN safe-key metadata values instead of suppressing the whole key-value string
- scan ONNX external data initializers in nested graphs, functions, and training graphs
- route protocol-0 JAX checkpoint pickles through pickle opcode security checks
- bound Orbax directory metadata parsing and checkpoint entry enumeration before scanning JAX checkpoints
- harden legacy JAX checkpoint pickle routing against bounded-prefix bypasses and benign sidecar false positives
- detect dangerous Python calls retrieved or installed through module namespace dictionaries in ZIP and TAR members, while avoiding comprehension-local false positives
- preflight and stream-enforce cumulative SevenZip extraction budgets before writing oversized archives
- mark oversized structured JSON/YAML Jinja template fields as incomplete coverage instead of clean
- bound Jinja sandbox safety probes so render amplification fails closed instead of exhausting scanner resources
- harden structured JSON/YAML/GGUF Jinja template extraction against oversized values, nested containers, and colliding template paths
- redact capability tokens embedded in network URL path segments
- redact Flax/JAX MessagePack scanner samples, contexts, key paths, structured fields, metadata, and errors
- redact secret previews and URL path credentials from metadata scanner findings
- redact secret-shaped dictionary keys from embedded-secret detector finding contexts
- redact compound credential names and malformed userinfo URLs in scanner evidence
- redact secret-bearing JAX/Orbax, JIT, PyTorch ZIP, and explicit model-network evidence before serializing findings
- restrict JFrog credential forwarding to explicitly trusted HTTPS hosts
- include content-routed renamed JFrog folder artifacts in selective downloads with fail-closed bounded probes
- strip JFrog credentials from untrusted redirect hops during artifact and Storage API requests
- enforce direct Hugging Face file `--max-size` budgets before downloading
- scan duplicate and case-varied ExecuTorch pickle ZIP members without shadowable-name or metadata-routing bypasses
- refresh cloud cache entries that cannot be proven within the configured download size limit
- enforce automatic cloud download size limits when remote size metadata is missing or late-bound
- avoid importing attacker-shadowed TensorFlow protobuf packages during static scanning
- inspect every parsed GGUF chat template when duplicate or trailing malformed metadata could otherwise hide SSTI payloads
- bound GGUF declared metadata and tensor collections, and cap reported tensor summaries, so oversized structures fail closed without exhausting scanner resources
- redact secret-shaped dictionary keys from embedded-secret detector finding contexts
- redact compound credential names and malformed userinfo URLs in scanner evidence
- restrict JFrog credential forwarding to explicitly trusted HTTPS hosts
- redact compound credential names and malformed userinfo URLs in scanner evidence
- restrict JFrog credential forwarding to explicitly trusted HTTPS hosts
- block weight distribution `torch.load` on PyTorch prerelease, dev, and unknown versions before deserialization while preserving final, local, and PEP 440 post-release patched builds
- fail closed on unverified Keras ZIP `StringLookup` vocabulary paths and redact remote URL evidence
- fail closed when cloud directory metadata cannot be read for every listed object
- treat normalized PEP 440 prereleases of the fixed Keras 3.11.3 CVE-2025-49655 boundary as vulnerable without allowing long local-version metadata to downgrade attribution
- treat prereleases of fixed Keras ZIP CVE-2026-1669 versions as vulnerable
- redact reversible secret evidence from CatBoost findings and validate IPv4/IPv6 network indicators
- detect and safely bound NeMo Hydra process-execution, native-loader, network, and file-access callable targets, including trusted-namespace import/cache helpers, repeated YAML aliases, and NumPy file writers
- fail closed on interpolation-bearing NeMo Hydra `_target_` selectors whose resolved callable cannot be verified
- scan and globally bound Keras ZIP wrapper-owned nested layers while preserving custom namespace warnings
- detect external references in weights-only Keras HDF5 layouts without Keras metadata
- bound standalone Keras HDF5 layout and external-reference analysis, and distrust artifact-controlled versions
- inspect mixed dict/list Keras HDF5 Lambda bytecode with bounded, marshal-aware analysis
- fail closed on malformed Keras HDF5 Lambda functions, code-loading callbacks, and non-allowlisted framework references
- restrict JFrog credential forwarding to explicitly trusted HTTPS hosts
- classify unavailable metadata document reads and timed-out metadata scans as operationally incomplete rather than security findings
- route renamed structured JAX/Orbax JSON checkpoints, conservatively report observable bounded-prefix threats, and fail closed for oversized identified metadata
- classify Flax MessagePack recursion-limit analysis gaps as inconclusive coverage
- classify incomplete JAX/Orbax metadata, pickle, and NumPy analysis as inconclusive coverage
- route renamed structured JAX/Orbax JSON checkpoints and fail closed for oversized identified metadata
- route renamed structurally valid Flax/JAX MessagePack checkpoints through bounded, fail-closed security analysis
- preserve Flax/JAX MessagePack routing under skipped text/configuration suffixes and pickle-shaped prefixes with bounded fail-closed ambiguity handling
- avoid emitting sensitive scanner finding or loader error payloads in logs
- fail closed when PyTorch ZIP analysis cannot complete configured blacklist inspection or a required scan phase
- stream Hugging Face files through case-insensitive suffix filtering with bounded extensionless coverage
- fail closed when standalone Jinja2 templates exceed the configured analysis size limit or cannot be decoded as UTF-8 text
- classify bounded, unreadable, or malformed PMML analysis gaps as inconclusive instead of security findings
- classify unavailable Joblib reads as inconclusive rather than security findings
- avoid repeatedly scanning sharded model families during directory scans
- keep shard sibling discovery within the requested scan root
- preserve per-shard metadata when aggregating sharded model families
- prevent picklescan call-graph alias cycles from hanging scans
- preserve HuggingFace snapshot shard paths while grouping cache-backed families
- enforce Hugging Face repository `--max-size` budgets before selected snapshot or streaming downloads begin
- fail closed when Hugging Face repository listings contain no recognized scannable files instead of downloading the full repository
- include bounded content-routed Hugging Face repository files in selective downloads, preserve local filename-based false-positive guards, pin probes and downloads to one immutable revision, redact signed transport errors, enforce acquisition deadlines across transfer process groups, and fail closed when repository coverage cannot be completed safely
- stop flagging a false-positive ONNX Python operator when tensor weight bytes coincidentally spell `PyOp`
- classify unavailable manifest and ML text reads as inconclusive rather than security findings, including routing, preflight, and stale cache transitions
- classify unavailable manifest cloud-reference inspection as inconclusive rather than reporting complete coverage
- detect Python operators declared in nested ONNX graphs, functions, and function-default graphs
- distinguish ASCII-serialized Torch7 artifacts from plain PyTorch source text
- route renamed R workspace artifacts only from complete workspace serialization headers without promoting text near-matches
- report incomplete R serialized coverage without treating extraction ceilings alone as suspicious payloads, and preserve detection across printable-chunk boundaries
- mark compressed-wrapper partial-analysis outcomes explicitly inconclusive
- scan decompressed Python and content-disguised executable payloads through bounded security checks without caching ephemeral inner files
- detect executable PyTorch ZIP sidecars hidden behind ordinary filenames while excluding raw tensor-storage bytes
- fail closed and cap downstream scanning, metadata listings, and version metadata probes for PyTorch ZIP archives, preserve parent structure attribution across nested entry limits, and retain deadline and prefixed-layout metadata handling
- scan 7-Zip Python members and content-disguised executable sidecars through shared archive security checks
- include supported non-PT artifacts linked from PyTorch Hub model pages while rejecting format-changing redirects and non-artifact responses
- enforce `--max-size` while streaming PyTorch Hub model weights
- enforce `--max-size` while downloading PyTorch Hub models in normal acquisition mode
- detect structurally valid executable payloads throughout PyTorch binary files while bounding context analysis and findings
- skip non-numeric weight metadata and report incomplete weight-distribution analysis accurately
- classify unavailable Paddle, NumPy, PyTorch binary, and SavedModel reads as inconclusive rather than security findings
- fail closed when scanner selection disables required NumPy object-dtype embedded pickle analysis
- classify unavailable CoreML, SafeTensors, and TensorRT reads as inconclusive rather than security findings
- classify unavailable TensorFlow MetaGraph reads as operational errors rather than security findings, including stale cache transitions
- classify unavailable CNTK and LightGBM reads as inconclusive rather than security findings
- route renamed and unknown-field-prefixed CoreML models, including valid unknown groups, reordered fields, and bounded routing candidates, through custom-code and metadata analysis
- avoid inconclusive protobuf-candidate noise for fully inspected scalar-only text and Keras-owned JSON members while preserving binary-tailed candidates for analysis
- preserve archive member incomplete-outcome reasons when nested tentative analysis also fails closed
- route renamed TensorFlow SavedModel and MetaGraph protobufs through unsafe-operation analysis
- route renamed ONNX protobuf models with prefixed unknown fields through content analysis and fail closed on unresolved or incomplete structure
- preserve ambiguous budget-exhausted protobuf candidates for tentative analysis without misclassifying non-ONNX payloads
- classify unavailable ZIP traversal, member, manifest-less TorchServe handler, and Keras artifact scan coverage as inconclusive while preserving archive-depth security findings
- classify unavailable TAR traversal and member scan coverage as inconclusive while preserving depth-limit security findings
- classify unavailable Skops member and schema coverage as inconclusive rather than security findings
- preserve Skops nested Python-member detection for high-risk calls reached through `__getattribute__`
- classify bounded, unreadable, or unparseable TorchServe MAR analysis gaps as inconclusive rather than security findings
- detect manifest-declared TorchServe extra files and PyTorch ZIP members disguised with executable content
- classify incomplete SevenZip coverage as inconclusive and avoid caching temporary extracted members
- classify uninspected OCI layers and members as inconclusive analysis instead of security findings, without caching extracted temporary members
- route renamed ONNX protobuf models with prefixed unknown fields through content analysis and fail closed on unresolved or incomplete structure
- mark compressed-wrapper partial-analysis outcomes explicitly inconclusive
- retain oversized renamed SafeTensors candidates for bounded fail-closed analysis
- route renamed TensorFlow SavedModel and MetaGraph protobufs through unsafe-operation analysis
- detect and scan signature-valid CNTK and LightGBM payloads even when renamed with misleading suffixes
- mark CNTK read failures and string-extraction limits as inconclusive analysis while retaining strict CNTK ownership and fail-closed ambiguous Flax overlap coverage
- detect and scan signature-valid RKNN, TFLite, and ExecuTorch payloads under non-conflicting renamed suffixes while preserving owned routes, and classify unavailable ExecuTorch reads as inconclusive
- mark CatBoost text-fragment extraction limits and unavailable reads as inconclusive analysis
- mark RKNN and Torch7 string-extraction limits and unavailable reads as inconclusive analysis
- classify unavailable TFLite parsing coverage as inconclusive rather than a security finding
- classify unavailable MXNet artifact reads as inconclusive rather than security findings
- detect dangerous OpenVINO layers inside namespace-qualified IR models
- classify unavailable pickle reads and stream coverage as inconclusive rather than security findings
- route renamed structurally valid MXNet symbol graphs through existing suspicious-reference analysis
- harden renamed MXNet symbol routing with fail-closed bounded ambiguity and XGBoost overlap handling
- restore content routing for extensionless XGBoost UBJSON models and classify unavailable or undecodable XGBoost reads as inconclusive
- detect NeMo Hydra targets that invoke PyTorch C++ extension loaders
- route renamed TAR-backed NeMo archives with relative archive-root model configs through Hydra `_target_` analysis while retaining generic embedded-member checks
- avoid reporting non-extractable forward-hardlinked NeMo config or checkpoint aliases as executable findings
- honor descriptor-owned header aliases during helper scanner selection for renamed HDF5, GGML, and compressed payloads
- detect signature-valid Torch7 payloads even when renamed with misleading suffixes
- detect acquired executable Llamafile payloads with misleading suffixes, retain archive-polyglot coverage, and classify unavailable runtime previews as inconclusive
- preserve Torch7 Lua findings in executable Llamafile/Torch7 polyglot payloads

### Performance Improvements

- reuse source-validated pickle call-graph analysis across multiple directory dispatches when supported by installed picklescan

## [0.2.45](https://github.com/promptfoo/modelaudit/compare/v0.2.44...v0.2.45) (2026-05-03)

### Bug Fixes

- remove checked-in benchmark files ([#1220](https://github.com/promptfoo/modelaudit/issues/1220)) ([1e258e4](https://github.com/promptfoo/modelaudit/commit/1e258e48f43522853ba167463a5fae8d5533612a))

## [0.2.44](https://github.com/promptfoo/modelaudit/compare/v0.2.43...v0.2.44) (2026-05-03)

### Bug Fixes

- address ai quality findings ([#1218](https://github.com/promptfoo/modelaudit/issues/1218)) ([30f4ef2](https://github.com/promptfoo/modelaudit/commit/30f4ef246f7e26a4c6f85e684bfb35ceaea7c43d))
- clear remaining security-quality findings ([#1219](https://github.com/promptfoo/modelaudit/issues/1219)) ([259f931](https://github.com/promptfoo/modelaudit/commit/259f931fa573e234734b7d72850e0ca09d775f45))

### Performance Improvements

- add opt-in core phase timings ([#1170](https://github.com/promptfoo/modelaudit/issues/1170)) ([75a7f0b](https://github.com/promptfoo/modelaudit/commit/75a7f0b4480f6e4305617a729fa9635b15432fe3))
- bound directory progress pre-counts ([#1174](https://github.com/promptfoo/modelaudit/issues/1174)) ([23dc5d0](https://github.com/promptfoo/modelaudit/commit/23dc5d009a9cf14060ee046fe74ef1af02de2e7d))
- bound ordinary license header reads ([#1197](https://github.com/promptfoo/modelaudit/issues/1197)) ([113ad34](https://github.com/promptfoo/modelaudit/commit/113ad3402d82aa1815239a4e3cbe93a862619cdc))
- cache call graph call nodes ([#1215](https://github.com/promptfoo/modelaudit/issues/1215)) ([aa52759](https://github.com/promptfoo/modelaudit/commit/aa52759aabaac335b87e30e2cbf042d141dc4e9f))
- cache function import aliases ([#1214](https://github.com/promptfoo/modelaudit/issues/1214)) ([d56eef2](https://github.com/promptfoo/modelaudit/commit/d56eef2de18652fee1a759642165e404b8202be9))
- cache manifest trusted-url lookups ([#1186](https://github.com/promptfoo/modelaudit/issues/1186)) ([09e76cf](https://github.com/promptfoo/modelaudit/commit/09e76cf9a793572e961aefbbc827aeaeab351e64))
- cache parameter controlled names ([#1213](https://github.com/promptfoo/modelaudit/issues/1213)) ([41b8f45](https://github.com/promptfoo/modelaudit/commit/41b8f4541c9b62204c74c04199931ef0484ba1a5))
- cache scanner selection policies ([#1177](https://github.com/promptfoo/modelaudit/issues/1177)) ([371f480](https://github.com/promptfoo/modelaudit/commit/371f48024153dcd93f5df327781348b4076ddfd4))
- cache split call graph names ([#1212](https://github.com/promptfoo/modelaudit/issues/1212)) ([77ab177](https://github.com/promptfoo/modelaudit/commit/77ab17782f23de46c57f6e2a7302a539fb0bfb98))
- dedupe repeated metadata urls ([#1166](https://github.com/promptfoo/modelaudit/issues/1166)) ([b3f1009](https://github.com/promptfoo/modelaudit/commit/b3f1009d8e75912117df1279da6230b80e6e61cc))
- reuse cache key content hash on store ([#1171](https://github.com/promptfoo/modelaudit/issues/1171)) ([e3981bd](https://github.com/promptfoo/modelaudit/commit/e3981bd21ddd912d893e306f354d49eb6b4e06e1))
- reuse call graph controlled names ([#1198](https://github.com/promptfoo/modelaudit/issues/1198)) ([84e6a9b](https://github.com/promptfoo/modelaudit/commit/84e6a9bd841095917e2199e9004759bcbe9c0eb3))
- reuse call graph module parses ([#1167](https://github.com/promptfoo/modelaudit/issues/1167)) ([0822b40](https://github.com/promptfoo/modelaudit/commit/0822b4043db270882b8fd14ff04de1cf3d3fb134))
- reuse compiled pmml extension patterns ([#1172](https://github.com/promptfoo/modelaudit/issues/1172)) ([51ddc85](https://github.com/promptfoo/modelaudit/commit/51ddc8510bf1fa696bf38f2f54b29885c267ca2a))
- reuse default secret regexes ([#1185](https://github.com/promptfoo/modelaudit/issues/1185)) ([b5ba149](https://github.com/promptfoo/modelaudit/commit/b5ba149f0667be7f7d86fe11f3647dac5ea3a620))
- reuse flax layer keyword text ([#1187](https://github.com/promptfoo/modelaudit/issues/1187)) ([b50947f](https://github.com/promptfoo/modelaudit/commit/b50947fefde1140693856011b221ff540d83b100))
- reuse flax structure analysis ([#1188](https://github.com/promptfoo/modelaudit/issues/1188)) ([c33c566](https://github.com/promptfoo/modelaudit/commit/c33c566cdb37ca480d593bbd474cb6f3dbd727b2))
- reuse flax suspicious patterns ([#1194](https://github.com/promptfoo/modelaudit/issues/1194)) ([0351de1](https://github.com/promptfoo/modelaudit/commit/0351de1b3419353a60bdc6510772ddb6b8b55d47))
- reuse hashes for hardlinked files ([#1175](https://github.com/promptfoo/modelaudit/issues/1175)) ([aac4367](https://github.com/promptfoo/modelaudit/commit/aac4367ef610e77c33bed9181821d83d4ccf1e4b))
- reuse jax probe file handle ([#1161](https://github.com/promptfoo/modelaudit/issues/1161)) ([3e95649](https://github.com/promptfoo/modelaudit/commit/3e956493a476156b71fd06142190d49eb95b8bac))
- reuse jinja scanner patterns ([#1184](https://github.com/promptfoo/modelaudit/issues/1184)) ([bb5a729](https://github.com/promptfoo/modelaudit/commit/bb5a729364aff328996d2868799b3ce394193df5))
- reuse jit import regexes ([#1190](https://github.com/promptfoo/modelaudit/issues/1190)) ([9f37f5d](https://github.com/promptfoo/modelaudit/commit/9f37f5d35317d9273388e24e72af4a6a2fd4c001))
- reuse lowered blacklist payload ([#1165](https://github.com/promptfoo/modelaudit/issues/1165)) ([624a17b](https://github.com/promptfoo/modelaudit/commit/624a17b2ede0e84062120987ed2b8919bedd822d))
- reuse lowered c2 payload scan ([#1163](https://github.com/promptfoo/modelaudit/issues/1163)) ([a63efaa](https://github.com/promptfoo/modelaudit/commit/a63efaaa44c257c6428ec64ac337657f8d948d9a))
- reuse lowered flax transform values ([#1169](https://github.com/promptfoo/modelaudit/issues/1169)) ([3d73ad7](https://github.com/promptfoo/modelaudit/commit/3d73ad719e540697d64636354f1ff23d4b2a8837))
- reuse lowered get_file values ([#1211](https://github.com/promptfoo/modelaudit/issues/1211)) ([3bc7890](https://github.com/promptfoo/modelaudit/commit/3bc7890339f9373e73e2979e48ef010c190c6028))
- reuse lowered hex token seed checks ([#1202](https://github.com/promptfoo/modelaudit/issues/1202)) ([8a34db9](https://github.com/promptfoo/modelaudit/commit/8a34db967e25d5b0a78479f71e53f85486f4c557))
- reuse lowered jax context text ([#1164](https://github.com/promptfoo/modelaudit/issues/1164)) ([d012c09](https://github.com/promptfoo/modelaudit/commit/d012c09ebb8a73b75360e8132d8a1434b37342ce))
- reuse lowered keras metadata text ([#1168](https://github.com/promptfoo/modelaudit/issues/1168)) ([abfe87b](https://github.com/promptfoo/modelaudit/commit/abfe87b3e4ac15aaf3d0721c9a9751a16fa10e6f))
- reuse lowered layer type names ([#1203](https://github.com/promptfoo/modelaudit/issues/1203)) ([4b94a67](https://github.com/promptfoo/modelaudit/commit/4b94a67f2b5142332b49da29fdb1e8ad2106cf03))
- reuse lowered license header text ([#1162](https://github.com/promptfoo/modelaudit/issues/1162)) ([447ea66](https://github.com/promptfoo/modelaudit/commit/447ea664889624da254d7de4c9c4219fe286e9e7))
- reuse lowered metadata filenames ([#1205](https://github.com/promptfoo/modelaudit/issues/1205)) ([4251df5](https://github.com/promptfoo/modelaudit/commit/4251df584cb5c3491492c643f211e07f3234fd68))
- reuse lowered metadata keys ([#1206](https://github.com/promptfoo/modelaudit/issues/1206)) ([3ea11f0](https://github.com/promptfoo/modelaudit/commit/3ea11f0d671902a95458cd143f3061b63db4f588))
- reuse lowered ml operation names ([#1201](https://github.com/promptfoo/modelaudit/issues/1201)) ([c5de398](https://github.com/promptfoo/modelaudit/commit/c5de398c1c1cb4809edd6bcab25740dc23eda1b8))
- reuse lowered sarif messages ([#1209](https://github.com/promptfoo/modelaudit/issues/1209)) ([fde43a4](https://github.com/promptfoo/modelaudit/commit/fde43a4a267de63530bd7716fcf6b851c6b74e78))
- reuse lowered secret descriptions ([#1208](https://github.com/promptfoo/modelaudit/issues/1208)) ([cb0324b](https://github.com/promptfoo/modelaudit/commit/cb0324b6ffd4444a974895a0dee7d209b0e4b571))
- reuse lowered skops member names ([#1207](https://github.com/promptfoo/modelaudit/issues/1207)) ([879c531](https://github.com/promptfoo/modelaudit/commit/879c5310f3f7f39b96bb280e9cc772647e1ea749))
- reuse lowered xgboost legacy headers ([#1204](https://github.com/promptfoo/modelaudit/issues/1204)) ([8bc1e7d](https://github.com/promptfoo/modelaudit/commit/8bc1e7d45ee89d62d51503c8e549114fa3df197e))
- reuse manifest text within scans ([#1160](https://github.com/promptfoo/modelaudit/issues/1160)) ([848bc1e](https://github.com/promptfoo/modelaudit/commit/848bc1ec65b428d0fe47adf117d848519e05f2be))
- reuse metagraph attr lowercase values ([#1200](https://github.com/promptfoo/modelaudit/issues/1200)) ([349751e](https://github.com/promptfoo/modelaudit/commit/349751e228f601c30bfbe61d386621db14aefb31))
- reuse nearby license discovery ([#1155](https://github.com/promptfoo/modelaudit/issues/1155)) ([301618d](https://github.com/promptfoo/modelaudit/commit/301618da66a41514e6e210d4ba8298cf816da81d))
- reuse network library patterns ([#1191](https://github.com/promptfoo/modelaudit/issues/1191)) ([630bd3d](https://github.com/promptfoo/modelaudit/commit/630bd3d35eff43c980a3bb9d0f75ad6cb548b42c))
- reuse normalized scanner selection policy ([#1153](https://github.com/promptfoo/modelaudit/issues/1153)) ([b8430a0](https://github.com/promptfoo/modelaudit/commit/b8430a04b141972febab6b03e744e1382c14aacb))
- reuse onnx model bytes for parsing ([#1193](https://github.com/promptfoo/modelaudit/issues/1193)) ([a5356a5](https://github.com/promptfoo/modelaudit/commit/a5356a5109a09f04db6efa764cb47088b7a5b1aa))
- reuse prefiltered sarif issues ([#1210](https://github.com/promptfoo/modelaudit/issues/1210)) ([d996043](https://github.com/promptfoo/modelaudit/commit/d9960432a37982595109d2c20ca34cbb7e2807cf))
- reuse savedmodel function patterns ([#1183](https://github.com/promptfoo/modelaudit/issues/1183)) ([c043bcd](https://github.com/promptfoo/modelaudit/commit/c043bcd0c9509f0704406e3cbf67a374f898d73e))
- reuse secrets detector heuristics ([#1189](https://github.com/promptfoo/modelaudit/issues/1189)) ([799e8bf](https://github.com/promptfoo/modelaudit/commit/799e8bf6c62c336cd64083309d2f615426041863))
- reuse sibling license directory listings ([#1157](https://github.com/promptfoo/modelaudit/issues/1157)) ([5ec7f21](https://github.com/promptfoo/modelaudit/commit/5ec7f21ab0b16eaf23c654688eab4219c091fc86))
- reuse suspicious port names ([#1192](https://github.com/promptfoo/modelaudit/issues/1192)) ([8ed7665](https://github.com/promptfoo/modelaudit/commit/8ed76651cc386ef4ad1ffbdd9f1b280ee951f1cc))
- share call graph caches within reports ([#1156](https://github.com/promptfoo/modelaudit/issues/1156)) ([b16d37c](https://github.com/promptfoo/modelaudit/commit/b16d37c3b4439b4e6d966b8b9624642307c2a322))
- share getattr assignment candidates ([#1199](https://github.com/promptfoo/modelaudit/issues/1199)) ([5d12903](https://github.com/promptfoo/modelaudit/commit/5d1290330328ad4fb6e6f88bddc34e7bfba9d310))
- short-circuit hf bookkeeping checks ([#1154](https://github.com/promptfoo/modelaudit/issues/1154)) ([ed0122d](https://github.com/promptfoo/modelaudit/commit/ed0122d57bb875beab88a92dbb670c7d06ec881b))
- skip call graph enrichment in pickle validation ([#1196](https://github.com/promptfoo/modelaudit/issues/1196)) ([2347d80](https://github.com/promptfoo/modelaudit/commit/2347d80a2d110f582c188679b4a0c04489779745))
- skip directory pre-count without progress ([#1173](https://github.com/promptfoo/modelaudit/issues/1173)) ([83c8bb4](https://github.com/promptfoo/modelaudit/commit/83c8bb42a53180d09d707bad6cd90d06d3ab55ee))
- skip redundant jax scans for plain pickles ([#1158](https://github.com/promptfoo/modelaudit/issues/1158)) ([04c6974](https://github.com/promptfoo/modelaudit/commit/04c6974283a02ddb5233a498ccfd0306261ab6ab))
- skip renormalizing scanner selection ([#1181](https://github.com/promptfoo/modelaudit/issues/1181)) ([74ac7a7](https://github.com/promptfoo/modelaudit/commit/74ac7a7fef31028582c201690610076214c2d544))
- summarize CLI progress tree once ([#1182](https://github.com/promptfoo/modelaudit/issues/1182)) ([0bc373f](https://github.com/promptfoo/modelaudit/commit/0bc373fc8a3d1694fa35a18f7789d195f2cacd79))

### Documentation

- add performance audit backlog ([#1159](https://github.com/promptfoo/modelaudit/issues/1159)) ([be6cc4a](https://github.com/promptfoo/modelaudit/commit/be6cc4a43facb6212c6f591779c5faddc111a280))

## [0.2.43](https://github.com/promptfoo/modelaudit/compare/v0.2.42...v0.2.43) (2026-05-01)

### Bug Fixes

- align manifest scanner routing ([#1111](https://github.com/promptfoo/modelaudit/issues/1111)) ([ad7f253](https://github.com/promptfoo/modelaudit/commit/ad7f2534ad3e9f5ec744aadbf2448e02bdaa092f))
- analyze jax-like pickle checkpoints ([#1114](https://github.com/promptfoo/modelaudit/issues/1114)) ([576ac54](https://github.com/promptfoo/modelaudit/commit/576ac540822e620204ea7d654848bcca9376b44f))
- avoid inert skops cve false positives ([7538e58](https://github.com/promptfoo/modelaudit/commit/7538e58fc6ba7c3f9f7721a6c686035f6502c1e6))
- avoid PMML system substring false positives ([#1125](https://github.com/promptfoo/modelaudit/issues/1125)) ([20fdd0c](https://github.com/promptfoo/modelaudit/commit/20fdd0c7ef498099e439306e323093920fd752c7))
- catch suspicious nemo target leaves ([#1116](https://github.com/promptfoo/modelaudit/issues/1116)) ([b8dccfa](https://github.com/promptfoo/modelaudit/commit/b8dccfa1b2aca25c277c35616ee1b01c87953e6f))
- close pytorch zip coverage gaps ([#1095](https://github.com/promptfoo/modelaudit/issues/1095)) ([a1ca298](https://github.com/promptfoo/modelaudit/commit/a1ca298b7d217989286b9bc0e3ef6545871f9b53))
- correct analysis suspiciousness ([#1101](https://github.com/promptfoo/modelaudit/issues/1101)) ([11b1d3e](https://github.com/promptfoo/modelaudit/commit/11b1d3e3ce7ace309f3864c599c7f70b6479c5cb))
- cover eager statistics consumers in picklescan ([#1148](https://github.com/promptfoo/modelaudit/issues/1148)) ([0d5ea8e](https://github.com/promptfoo/modelaudit/commit/0d5ea8e5a0be4f96d3ca97c55640cdb35b55215c))
- detect bare torch7 require loads ([#1117](https://github.com/promptfoo/modelaudit/issues/1117)) ([7c77be0](https://github.com/promptfoo/modelaudit/commit/7c77be01de8783e852815e58811f592455b3b6c4))
- detect extensionless archive executables ([#1110](https://github.com/promptfoo/modelaudit/issues/1110)) ([b64a2da](https://github.com/promptfoo/modelaudit/commit/b64a2da696f9a922e826c39d64c37894ce393582))
- detect nested brace-format mapping lookups ([#1151](https://github.com/promptfoo/modelaudit/issues/1151)) ([fc296ad](https://github.com/promptfoo/modelaudit/commit/fc296adaa97815b4067f0a764e653cdf777a5724))
- detect Paddle patterns across chunk boundaries ([#1120](https://github.com/promptfoo/modelaudit/issues/1120)) ([d4fedf9](https://github.com/promptfoo/modelaudit/commit/d4fedf9e9b1492cec291dedb1ff53fe420d13bb7))
- fail closed on bounded scanner analysis ([#1099](https://github.com/promptfoo/modelaudit/issues/1099)) ([60973e4](https://github.com/promptfoo/modelaudit/commit/60973e4eb48928c120d62ed651b1abb95c210134))
- fail closed on call graph errors ([#1143](https://github.com/promptfoo/modelaudit/issues/1143)) ([1a08449](https://github.com/promptfoo/modelaudit/commit/1a084493b16b5c62b0cd7022b79e60795e88b07b))
- fail closed on directory size limits ([#1093](https://github.com/promptfoo/modelaudit/issues/1093)) ([47054d7](https://github.com/promptfoo/modelaudit/commit/47054d7fe808cfb3ee676d1da533c244170946bf))
- fail closed on header-only streaming scans ([#1103](https://github.com/promptfoo/modelaudit/issues/1103)) ([7b934c0](https://github.com/promptfoo/modelaudit/commit/7b934c02004850b5ca2428fe2871acb3e413062a))
- fail closed on incomplete mar scans ([#1096](https://github.com/promptfoo/modelaudit/issues/1096)) ([af31235](https://github.com/promptfoo/modelaudit/commit/af312351a7b2069214d4938cb9c8e051e25ae8f3))
- fail closed on limited llamafile payload scans ([ceb3f22](https://github.com/promptfoo/modelaudit/commit/ceb3f22870f5555e809dbf19d7ce37e4d2488b5a))
- fail closed on malformed XGBoost JSON ([#1123](https://github.com/promptfoo/modelaudit/issues/1123)) ([4d4ba28](https://github.com/promptfoo/modelaudit/commit/4d4ba285e60a3abfb64f0259c792c52dcb66794d))
- fail closed on nemo archives without config ([#1115](https://github.com/promptfoo/modelaudit/issues/1115)) ([a09f763](https://github.com/promptfoo/modelaudit/commit/a09f76308e1e5e3db7d20298e1ed508806d9cbbd))
- fail closed on ONNX raw detector failures ([#1119](https://github.com/promptfoo/modelaudit/issues/1119)) ([2963764](https://github.com/promptfoo/modelaudit/commit/2963764e28c4fb94cdfdef6a975e630c4ab4dd2f))
- fail closed on truncated tensor metadata ([b267328](https://github.com/promptfoo/modelaudit/commit/b267328ca6952ade157a82de00ddc3ca541619f0))
- fail closed on unanalyzable call graphs ([#1108](https://github.com/promptfoo/modelaudit/issues/1108)) ([dcb8bbe](https://github.com/promptfoo/modelaudit/commit/dcb8bbe4683c284a1ea6c84231dee6808a93fc52))
- fail closed when recognized scanners are unavailable ([#1104](https://github.com/promptfoo/modelaudit/issues/1104)) ([f4866d4](https://github.com/promptfoo/modelaudit/commit/f4866d424c5fe2112c681f7984a2c59d9fe5b794))
- fail closed without yaml parser ([99ef15a](https://github.com/promptfoo/modelaudit/commit/99ef15a35cea50257ca31629da3e51f50d369f75))
- harden detector heuristics ([#1100](https://github.com/promptfoo/modelaudit/issues/1100)) ([bf57b3b](https://github.com/promptfoo/modelaudit/commit/bf57b3b20ab43d1fdf764a503a7bd9fe19c7cd11))
- ignore inert format placeholders ([#1142](https://github.com/promptfoo/modelaudit/issues/1142)) ([8f728e8](https://github.com/promptfoo/modelaudit/commit/8f728e8454578ba34ce5b28389258fa2eba29fe8))
- ignore inert XGBoost feature labels ([f637e1e](https://github.com/promptfoo/modelaudit/commit/f637e1ebc024913af14f4a3eff01ee4600459b5d))
- inspect savedmodel root siblings ([#1118](https://github.com/promptfoo/modelaudit/issues/1118)) ([cf6bf8f](https://github.com/promptfoo/modelaudit/commit/cf6bf8f83499910bf179361d1015c161ee8dafff))
- keep inert dotted global metadata clean ([#1150](https://github.com/promptfoo/modelaudit/issues/1150)) ([9a76915](https://github.com/promptfoo/modelaudit/commit/9a769151c0ffd29a1638f1dacc78d2eb77b0f268))
- **picklescan:** detect hidden-only pytorch zips ([#1098](https://github.com/promptfoo/modelaudit/issues/1098)) ([3e94f70](https://github.com/promptfoo/modelaudit/commit/3e94f7020d5a28fc150afed1520adcac8d58ce73))
- **picklescan:** detect statistics quantiles iterator consumption ([#1152](https://github.com/promptfoo/modelaudit/issues/1152)) ([b357fdb](https://github.com/promptfoo/modelaudit/commit/b357fdb7db320d3485cf0458a4cf0f16b86717c1))
- **picklescan:** fail closed on late encoded payload probes ([#1107](https://github.com/promptfoo/modelaudit/issues/1107)) ([55b43a5](https://github.com/promptfoo/modelaudit/commit/55b43a5229baadf1c3673b4d89838e55c5cf6ae3))
- **picklescan:** model str.format lookups ([#1097](https://github.com/promptfoo/modelaudit/issues/1097)) ([2c87acb](https://github.com/promptfoo/modelaudit/commit/2c87acbb01285289872203063074baf51d0cd28c))
- preserve exact entropy literals ([#1138](https://github.com/promptfoo/modelaudit/issues/1138)) ([95ba57c](https://github.com/promptfoo/modelaudit/commit/95ba57cad1d9bb346c2752942b8e054d8dfa66ff))
- preserve hidden model payloads ([#1091](https://github.com/promptfoo/modelaudit/issues/1091)) ([5b11f91](https://github.com/promptfoo/modelaudit/commit/5b11f91942c1e5943e74affa3fbf86244f63f9cc))
- preserve incomplete office zip scans ([#1094](https://github.com/promptfoo/modelaudit/issues/1094)) ([9ed81db](https://github.com/promptfoo/modelaudit/commit/9ed81db90ce60e4128f8e95a0ae50f5f5a75d214))
- preserve merged scan failures ([#1092](https://github.com/promptfoo/modelaudit/issues/1092)) ([e7fecc5](https://github.com/promptfoo/modelaudit/commit/e7fecc5e674a404164e352f07d5bca381e1862f0))
- preserve path-sensitive directory scans ([#1102](https://github.com/promptfoo/modelaudit/issues/1102)) ([ddebc52](https://github.com/promptfoo/modelaudit/commit/ddebc52095773f651b64944412180e2ee5e76762))
- preserve str.format lookup keys in picklescan ([#1149](https://github.com/promptfoo/modelaudit/issues/1149)) ([feb3e1c](https://github.com/promptfoo/modelaudit/commit/feb3e1ccb629344180e3a27e093e24b707c671e6))
- reject ajax as a JAX checkpoint hint ([#1124](https://github.com/promptfoo/modelaudit/issues/1124)) ([9f51b2c](https://github.com/promptfoo/modelaudit/commit/9f51b2c8e154d94b3361dfb0b07ba6bdd37aedd1))
- reject marker-only XGBoost binaries ([#1122](https://github.com/promptfoo/modelaudit/issues/1122)) ([30ec930](https://github.com/promptfoo/modelaudit/commit/30ec9308a50f445ddd2f55624fe0b294dc2e92cd))
- remove filename-based framework skips ([#1137](https://github.com/promptfoo/modelaudit/issues/1137)) ([7a18b49](https://github.com/promptfoo/modelaudit/commit/7a18b49f434ddc091cb26672323dad6dab42dab7))
- require startup hook invocations ([#1140](https://github.com/promptfoo/modelaudit/issues/1140)) ([7e0777d](https://github.com/promptfoo/modelaudit/commit/7e0777dcc71bfdbd8212358aa548ee45d3808642))
- require strict zip signatures ([93f60af](https://github.com/promptfoo/modelaudit/commit/93f60afe5765047752f2c97fc10f160939a66c62))
- resolve concatenated archive getattr names ([#1105](https://github.com/promptfoo/modelaudit/issues/1105)) ([59a7df6](https://github.com/promptfoo/modelaudit/commit/59a7df6464fda09f79bbd5fa44754402764e89b7))
- resync post-budget pickle replay ([#1141](https://github.com/promptfoo/modelaudit/issues/1141)) ([e275676](https://github.com/promptfoo/modelaudit/commit/e27567661295a96d94cd1ea29abd4f42c6c249e3))
- route extensionless scanners ([18accbd](https://github.com/promptfoo/modelaudit/commit/18accbdaf6808bd6316d742c84a1f92dce63984a))
- route flax suffixes without msgpack ([dca6056](https://github.com/promptfoo/modelaudit/commit/dca605662e2dbf3209b4d69e61fb9f1306599b7d))
- route middle-marker llamafiles ([f11792c](https://github.com/promptfoo/modelaudit/commit/f11792ca6c4e3237d731d54c47ce44b00a3c7d4b))
- route renamed XML models after long prologs ([#1109](https://github.com/promptfoo/modelaudit/issues/1109)) ([e2f9962](https://github.com/promptfoo/modelaudit/commit/e2f9962a887762ad49854ec1ee750c7df20b6a7c))
- scan concatenated compressed members ([#1135](https://github.com/promptfoo/modelaudit/issues/1135)) ([3f9a51a](https://github.com/promptfoo/modelaudit/commit/3f9a51a37b92bc6e48dedb5aa97e3aeb32d64a0d))
- scan embedded manifest chat templates ([#1112](https://github.com/promptfoo/modelaudit/issues/1112)) ([18433a8](https://github.com/promptfoo/modelaudit/commit/18433a83966229642555fa8886e3e55a8b3e15bb))
- scan gguf chat templates with jinja analysis ([#1113](https://github.com/promptfoo/modelaudit/issues/1113)) ([35b420a](https://github.com/promptfoo/modelaudit/commit/35b420ac908bd29cecc6e82b85e1af88056b9551))
- scan unmarked python jit blobs ([#1136](https://github.com/promptfoo/modelaudit/issues/1136)) ([681ce62](https://github.com/promptfoo/modelaudit/commit/681ce62487f0f41a9c2af7e8f7b50be65b16f901))
- scope huggingface bookkeeping skips ([#1090](https://github.com/promptfoo/modelaudit/issues/1090)) ([87f7204](https://github.com/promptfoo/modelaudit/commit/87f7204bedc8a6ff94472b5831abd52a25836dcd))
- stabilize non-pytorch zip status ([7449aae](https://github.com/promptfoo/modelaudit/commit/7449aae0e36a38de7681acfd0f5f77033afea059))
- validate all XGBoost trees ([#1121](https://github.com/promptfoo/modelaudit/issues/1121)) ([a38eab2](https://github.com/promptfoo/modelaudit/commit/a38eab225b3671e8df20621455fca775ff5ee96a))

### Documentation

- narrow scan coverage claims ([#1139](https://github.com/promptfoo/modelaudit/issues/1139)) ([47ec8cf](https://github.com/promptfoo/modelaudit/commit/47ec8cf3bc5a5ac3166757bbaae0c5a3c6adb73d))

### Bug Fixes

- detect nested brace-format lookups that reach tracked `defaultdict` factories
- avoid `str.format` picklescan false positives when a `ChainMap` shadows a `defaultdict`
- block `statistics.quantiles` call-iterator consumption in picklescan call-graph analysis
- block additional eager `statistics` consumers in picklescan call-graph analysis
- avoid picklescan false positives for inert metadata under dangerous dotted globals
- preserve path-sensitive scan results while hashing duplicate directory contents
- correct analysis suspiciousness scoring and alias-aware semantic risk handling
- harden detector heuristics against comment padding, byte-backed credentials, unmarked Python blobs, and spoofed network context
- fail closed when bounded scanner windows leave relevant model content uninspected
- fail closed when TorchServe MAR limits leave manifest-referenced payloads unscanned
- recurse into nested ZIP members inside PyTorch archives and fail closed when compression-ratio guards leave members unscanned
- preserve large Office-like ZIPs when prefilter inspection is incomplete
- fail closed when directory scans stop at the total-size budget
- restrict Hugging Face bookkeeping filename skips to recognized cache layouts
- preserve unsuccessful child results after scan-result merges
- preserve supported payloads hidden behind default directory-skip names
- use bounded raw Jinja fallback windows and fail closed when PyYAML is
  unavailable for YAML template configs
- let extensionless file scanners participate in local file selection so
  supported extensionless Llamafiles do not fall through to clean unknown
  results
- fail closed when PyTorch ZIP tensor-metadata validation can only inspect a
  bounded pickle prefix or cannot complete member analysis
- preserve and scan concatenated compressed-wrapper member boundaries so a
  benign first member cannot hide later malicious payloads

## [0.2.42](https://github.com/promptfoo/modelaudit/compare/v0.2.41...v0.2.42) (2026-04-27)

### Bug Fixes

- require latest picklescan release ([a0237a7](https://github.com/promptfoo/modelaudit/commit/a0237a7658c0885848eea8d51b792ccfad45cc1c))

## [0.2.41](https://github.com/promptfoo/modelaudit/compare/v0.2.40...v0.2.41) (2026-04-27)

### Bug Fixes

- **ci:** skip POSIX proof cases on Windows ([#1072](https://github.com/promptfoo/modelaudit/issues/1072)) ([bfa17a3](https://github.com/promptfoo/modelaudit/commit/bfa17a3e152cd178c5d1fdbfec55dd3f124778ef))
- **docker:** add apt-get clean and pinned pip constraints to Dockerfile.tensorflow ([#1079](https://github.com/promptfoo/modelaudit/issues/1079)) ([8d9f9b7](https://github.com/promptfoo/modelaudit/commit/8d9f9b7c628ae05cdccf5d8eb480eea89f551e8d))
- harden picklescan call graph RCE detection ([#1061](https://github.com/promptfoo/modelaudit/issues/1061)) ([19c4fc4](https://github.com/promptfoo/modelaudit/commit/19c4fc487b4758462ac2107a3f3e59463e5d888b))
- harden picklescan stdlib callable detection ([f0f57b4](https://github.com/promptfoo/modelaudit/commit/f0f57b47f3355bea008a48779dbd856e6f550ec7))
- improve test isolation, reduce duplication, and fix command injection risk in test suite ([#1078](https://github.com/promptfoo/modelaudit/issues/1078)) ([3867c83](https://github.com/promptfoo/modelaudit/commit/3867c83b2dd0d5ab6a83b650c28d64122a675dea))
- **picklescan:** avoid call-graph false positives for PyTorch storage IDs ([#1069](https://github.com/promptfoo/modelaudit/issues/1069)) ([e75ed24](https://github.com/promptfoo/modelaudit/commit/e75ed249948558864d8f56882a02f1327323205d))
- silence stale CodeQL generated import alerts ([#1080](https://github.com/promptfoo/modelaudit/issues/1080)) ([9530740](https://github.com/promptfoo/modelaudit/commit/9530740312725d051a41f7f2a405280ee2be4c62))
- **telemetry:** stabilize modelaudit identity ([#1071](https://github.com/promptfoo/modelaudit/issues/1071)) ([592a656](https://github.com/promptfoo/modelaudit/commit/592a65672ac58e0b89eb50a54614e736b60c6741))

### Documentation

- improve PyPI READMEs ([#1057](https://github.com/promptfoo/modelaudit/issues/1057)) ([1cfb27d](https://github.com/promptfoo/modelaudit/commit/1cfb27de814125470d1e1a38eec03a83d79ff3d9))

## [0.2.40](https://github.com/promptfoo/modelaudit/compare/v0.2.39...v0.2.40) (2026-04-17)

### Bug Fixes

- add manual release recovery path ([aeea2da](https://github.com/promptfoo/modelaudit/commit/aeea2da68099f42a2fae68a50fff9e64e5e2f86f))
- avoid duplicate manylinux compatibility tag ([412677f](https://github.com/promptfoo/modelaudit/commit/412677f00e6a24b3471d9f14a36ef2b9405e5067))
- persist manylinux picklescan artifacts ([346bb3f](https://github.com/promptfoo/modelaudit/commit/346bb3f048b646c69573812a08ffd23342843658))

## [0.2.39](https://github.com/promptfoo/modelaudit/compare/v0.2.38...v0.2.39) (2026-04-17)

### Bug Fixes

- repair picklescan release wheel jobs ([#1051](https://github.com/promptfoo/modelaudit/issues/1051)) ([6c23190](https://github.com/promptfoo/modelaudit/commit/6c23190f9b23686d33d5da0a8b5522a59490084e))

## [0.2.38](https://github.com/promptfoo/modelaudit/compare/v0.2.37...v0.2.38) (2026-04-17)

### Features

- add scanner selection controls ([83334ca](https://github.com/promptfoo/modelaudit/commit/83334cacc53e5ab194bf46ced64cc775a7b9d18c)), closes [#7520](https://github.com/promptfoo/modelaudit/issues/7520)

### Bug Fixes

- address code quality findings ([#1038](https://github.com/promptfoo/modelaudit/issues/1038)) ([7af03cf](https://github.com/promptfoo/modelaudit/commit/7af03cf42f33f1b255eb9f9cbcaac6caccd48bc1))
- avoid per-call rule mapper closures ([fa0dc70](https://github.com/promptfoo/modelaudit/commit/fa0dc70ef2e1ca133a2eca9409c8b5ce86977caa))
- bound pytorch zip jit reads ([#1048](https://github.com/promptfoo/modelaudit/issues/1048)) ([f920d76](https://github.com/promptfoo/modelaudit/commit/f920d76563745d484895872b1724eb4b98856168))
- define analysis lazy exports ([8aeeadd](https://github.com/promptfoo/modelaudit/commit/8aeeadd8ffd4943b8c6007c58d9bef3f44eeba09))
- **deps:** update rust crate pyo3 to 0.28.0 ([#1006](https://github.com/promptfoo/modelaudit/issues/1006)) ([fe93b47](https://github.com/promptfoo/modelaudit/commit/fe93b47c839588b3f33cfd21f4380306ec418f2a))
- detect hidden pytorch zip pickles ([#1043](https://github.com/promptfoo/modelaudit/issues/1043)) ([19b6ebe](https://github.com/promptfoo/modelaudit/commit/19b6ebe505d2ba90f81d6284d07e111f77cbf0b5))
- detect proto0 pickles in 7z probes ([c1fb7d6](https://github.com/promptfoo/modelaudit/commit/c1fb7d6a8ba9e675780e78752e81bbc0f318a7b0))
- enforce ZIP aggregate size budget ([#1022](https://github.com/promptfoo/modelaudit/issues/1022)) ([94d576f](https://github.com/promptfoo/modelaudit/commit/94d576fc9c86ee1102677ccbf280284bdb2276ea))
- fail closed on incomplete ONNX weight analysis ([#1025](https://github.com/promptfoo/modelaudit/issues/1025)) ([03413c5](https://github.com/promptfoo/modelaudit/commit/03413c5f39b53aa9637bf914650812afb8eff9af))
- fail closed on incomplete XGBoost analysis ([#1019](https://github.com/promptfoo/modelaudit/issues/1019)) ([b8f334e](https://github.com/promptfoo/modelaudit/commit/b8f334ebad0b678c2e8ad1e14102323b30ce1096))
- fail closed on oversized Skops entries ([#1018](https://github.com/promptfoo/modelaudit/issues/1018)) ([3d74ab0](https://github.com/promptfoo/modelaudit/commit/3d74ab01d2eebfa5696afbab92cfaff62fc363a4))
- fail closed on pytorch zip timeouts ([bf72f62](https://github.com/promptfoo/modelaudit/commit/bf72f624aa5b1f6a306e9c545e36ec64160b876f))
- fail closed on RAR archives ([#1030](https://github.com/promptfoo/modelaudit/issues/1030)) ([14b6e8f](https://github.com/promptfoo/modelaudit/commit/14b6e8f3ae619081d656a8831dc78e0bbb328ea5))
- fail closed on template truncation ([#1026](https://github.com/promptfoo/modelaudit/issues/1026)) ([3d7967d](https://github.com/promptfoo/modelaudit/commit/3d7967dad5d34c49fe8e14c0690caddb5be33dd7))
- fail closed on unclassified scan failures ([#1014](https://github.com/promptfoo/modelaudit/issues/1014)) ([dfe0455](https://github.com/promptfoo/modelaudit/commit/dfe045561dacbc475395bc8f7b379c0b4a1b84b9))
- harden incomplete Keras scanner paths ([#1020](https://github.com/promptfoo/modelaudit/issues/1020)) ([86e017a](https://github.com/promptfoo/modelaudit/commit/86e017a7f12ba23bd995f69bf7a6a3b8179265cb))
- harden NeMo Hydra deserialization targets ([#1021](https://github.com/promptfoo/modelaudit/issues/1021)) ([0f899a6](https://github.com/promptfoo/modelaudit/commit/0f899a64afd84cc5f1651ff5b22b427f685bc314))
- harden pickle nested bypass detection ([#1027](https://github.com/promptfoo/modelaudit/issues/1027)) ([c3a3b9d](https://github.com/promptfoo/modelaudit/commit/c3a3b9d1e4ffbd854e6003afbf6ebef1e708a619))
- harden PyTorch pickle import classification ([#1015](https://github.com/promptfoo/modelaudit/issues/1015)) ([7b00e55](https://github.com/promptfoo/modelaudit/commit/7b00e55ce8c4377fc8e3d9c589e1a310f4b469e9))
- harden remote cache and scanner bounds ([#1031](https://github.com/promptfoo/modelaudit/issues/1031)) ([74c2b6d](https://github.com/promptfoo/modelaudit/commit/74c2b6d65867babde10a4fc3fc3d6ee3e73fd23a))
- preserve active payload severities ([#1046](https://github.com/promptfoo/modelaudit/issues/1046)) ([13752e9](https://github.com/promptfoo/modelaudit/commit/13752e9fc5764cdb45caa177f34a102be72990af))
- preserve scannable skipped ZIP containers ([#1028](https://github.com/promptfoo/modelaudit/issues/1028)) ([29747d5](https://github.com/promptfoo/modelaudit/commit/29747d508b28947216e1926e52cba1093dd63ced))
- redact telemetry issue fields ([#1023](https://github.com/promptfoo/modelaudit/issues/1023)) ([cd80d22](https://github.com/promptfoo/modelaudit/commit/cd80d22ac4c2fee113179d81d15685885713ac6b))
- restore nested pickle CI coverage ([b7a4846](https://github.com/promptfoo/modelaudit/commit/b7a4846a85d6d46685cd4d002f1ebcd605b6d917))
- route disguised nested archives in sevenzip scans ([#1017](https://github.com/promptfoo/modelaudit/issues/1017)) ([cb2572e](https://github.com/promptfoo/modelaudit/commit/cb2572ed65ffb2e8ba403d4a772b75c1998f6a40))
- route ONNX pb files by content ([#1029](https://github.com/promptfoo/modelaudit/issues/1029)) ([6e9aa45](https://github.com/promptfoo/modelaudit/commit/6e9aa459f36e8ab282dc7dbda6f6c027c6b34a11))
- route PyTorch ZIP archives without metadata ([#1016](https://github.com/promptfoo/modelaudit/issues/1016)) ([1f56bb8](https://github.com/promptfoo/modelaudit/commit/1f56bb82989c61004c2716f966ace3823e6fae5f))
- route UBJSON-format .bst files to UBJ scanner ([#1037](https://github.com/promptfoo/modelaudit/issues/1037)) ([52f869a](https://github.com/promptfoo/modelaudit/commit/52f869a7d7e95fc5168a55d9c21389f0e3860aca))
- **rule-mapper:** preserve unknown opcode fallback ([5153d68](https://github.com/promptfoo/modelaudit/commit/5153d68101e6e5c67d64419c6d391ec405b4daa1))
- run full Docker image as non-root ([#1024](https://github.com/promptfoo/modelaudit/issues/1024)) ([c1d2be6](https://github.com/promptfoo/modelaudit/commit/c1d2be64382718516432325a3ac8f005be64444c))
- scan generic archive python handlers ([#1047](https://github.com/promptfoo/modelaudit/issues/1047)) ([5b90a84](https://github.com/promptfoo/modelaudit/commit/5b90a84161cee233b0f6c8b69c36d21b182261f9))

### Performance Improvements

- optimize model scan hot paths ([#1012](https://github.com/promptfoo/modelaudit/issues/1012)) ([6a0c53a](https://github.com/promptfoo/modelaudit/commit/6a0c53a3172db274ba2ea4e192ce7dc244d92374))

### Documentation

- align markdown with current repo state ([#1035](https://github.com/promptfoo/modelaudit/issues/1035)) ([690bc52](https://github.com/promptfoo/modelaudit/commit/690bc5274198eb3428db9779ada0bdc2d40702ee))
- align README support and dependency guidance ([#1008](https://github.com/promptfoo/modelaudit/issues/1008)) ([5dcd62b](https://github.com/promptfoo/modelaudit/commit/5dcd62bad05ed9e661c2cafacc7ec1b4a4bad515))
- clarify security report closure policy ([#1049](https://github.com/promptfoo/modelaudit/issues/1049)) ([d53e445](https://github.com/promptfoo/modelaudit/commit/d53e445609708909eee6822a5215289ed64d6c48))
- prune stale planning artifacts ([#1010](https://github.com/promptfoo/modelaudit/issues/1010)) ([851cc10](https://github.com/promptfoo/modelaudit/commit/851cc102a8c1d40fce7433a1d221d6ff9acece5f))

### Added

- **security:** inspect non-canonical SavedModel root siblings for suspicious
  executable-like content
- **security:** detect bare-string Lua `require "module"` loads in Torch7
  artifacts
- **security:** keep trusted NeMo namespaces from suppressing suspicious Hydra
  `_target_` leaf names
- **security:** fail closed when NeMo archives contain no analyzable config files
- **security:** analyze GGUF-embedded chat templates through the Jinja scanner
  while preserving GGUF scanner ownership
- **security:** run JAX checkpoint analysis for JAX-like pickle payloads that
  stay on the primary pickle scanner path
- **security:** detect `mailcap.findmatch` pickle call targets that can execute
  attacker-controlled mailcap `test` commands on Python versions that still
  provide `mailcap`
- **security:** detect `setuptools._distutils.spawn.spawn` pickle call targets
  that can execute attacker-controlled subprocess command lists when
  `setuptools` is installed
- **security:** detect `pipes.Template` pickle call targets that can execute
  attacker-controlled shell pipelines on Python versions that still provide
  `pipes`
- **security:** resolve module-level bound-method aliases and same-module
  constructor call paths in pickle call-graph analysis so process-dispatch
  wrappers are blocked
- **security:** resolve dangerous `six.moves` compatibility aliases, including
  vendored `six` copies, in pickle call-graph analysis so subprocess, pickle
  deserializer, and builtin execution wrappers are blocked
- **security:** resolve constructor-default sink aliases assigned to instance
  attributes in pickle call-graph analysis so wrappers like Botocore credential
  process providers are blocked
- **security:** resolve sink defaults forwarded through `super().__init__` in
  pickle call-graph analysis so async credential process wrappers are blocked
- **security:** resolve parameter-fed function-local class instance aliases in
  pickle call-graph analysis so wrapper functions like `click.edit` are blocked
- **security:** resolve function-local import aliases in pickle call-graph
  analysis so wrappers that import RCE sinks inside function bodies are blocked
- **security:** preserve callable invocation aliases when import-reference
  metadata is crowded, while ignoring uninvoked nested function and lambda
  bodies during pickle call-graph analysis
- **security:** detect `typing._eval_type` pickle call targets that can
  evaluate attacker-controlled `ForwardRef` expressions
- **security:** detect `dataclasses._create_fn` pickle call targets that can
  execute attacker-controlled generated Python source
- **security:** detect `typing.get_type_hints` pickle call targets that can
  evaluate attacker-controlled annotation strings
- **security:** detect public `operator.call` pickle call targets that can
  invoke attacker-controlled callables
- **security:** detect `builtins.map` pickle call targets that can lazily
  invoke attacker-controlled callables when iterated
- **security:** detect `itertools.starmap` pickle call targets that can lazily
  invoke attacker-controlled callables when iterated
- **security:** detect `builtins.filter` pickle call targets that can lazily
  invoke attacker-controlled callables when iterated
- **security:** detect `types.MethodType` pickle call targets that can
  synthesize attacker-controlled bound methods for later invocation
- **security:** detect `types.DynamicClassAttribute.__get__` pickle call
  targets that can invoke attacker-controlled descriptor getters
- **security:** detect `functools.cached_property.__get__` pickle call targets
  that can invoke attacker-controlled cached-property getters
- **security:** detect `functools.cmp_to_key` pickle call targets that can
  invoke attacker-controlled comparators during rich comparison
- **security:** detect `logging.Filterer.filter` pickle call targets that can
  invoke attacker-controlled logging filter callbacks
- **security:** detect `inspect.getmembers` pickle call targets that can
  invoke attacker-controlled descriptors during introspection
- **security:** detect `builtins.hasattr` pickle call targets that can invoke
  attacker-controlled descriptors during attribute-existence checks
- **security:** detect `__del__` finalizer string seeds that can execute
  attacker-controlled methods when pickle-built objects are dropped
- **security:** detect `__eq__` rich-comparison string seeds that can execute
  attacker-controlled methods during equality checks
- **security:** detect `__lt__`, `__le__`, `__gt__`, `__ge__`, and `__ne__`
  rich-comparison string seeds that can execute attacker-controlled methods
  during ordering checks
- **security:** detect `__contains__` membership string seeds that can execute
  attacker-controlled methods during containment checks
- **security:** detect `__setitem__` item-assignment string seeds that can
  execute attacker-controlled methods during item mutation
- **security:** detect `__getitem__` and `__delitem__` item-protocol string
  seeds that can execute attacker-controlled methods during item access
- **security:** detect binary arithmetic and bitwise dunder string seeds that
  can execute attacker-controlled methods during operator dispatch
- **security:** detect reflected and in-place binary operator dunder string
  seeds that can execute attacker-controlled methods during operator dispatch
- **security:** detect unary operator dunder string seeds that can execute
  attacker-controlled methods during operator dispatch
- **security:** detect context-manager entry dunder string seeds and
  `contextlib.ExitStack.enter_context` pickle call targets that can invoke
  attacker-controlled `__enter__` methods
- **security:** detect iteration protocol dunder string seeds that can execute
  attacker-controlled methods during builtin iteration dispatch
- **security:** detect numeric rounding protocol dunder string seeds that can
  execute attacker-controlled methods during rounding helper dispatch
- **security:** detect descriptor setup and numeric coercion dunder string
  seeds that can execute attacker-controlled methods during class creation
- **security:** detect presentation and size protocol dunder string seeds that
  can execute attacker-controlled methods during common builtin dispatch
- **security:** detect PathLike `__fspath__` dunder string seeds that can
  route attacker-controlled paths into file APIs during pickle loading
- **security:** detect direct pickle calls to stdlib file-write sinks such as
  `pathlib.Path.write_text`, `io.open`, and `_io.FileIO`
- **security:** detect pickle calls to logging file handlers and emit/handle
  dispatch methods that can write attacker-controlled startup hooks
- **security:** detect pickle calls to `argparse.FileType` and high-level
  logging stream dispatch methods that can write attacker-controlled startup
  hooks
- **security:** detect pickle calls to NumPy text writers that can write
  attacker-controlled startup hooks
- **security:** detect pickle calls to `python-dotenv` key writers that can
  write attacker-controlled startup hooks
- **security:** detect pickle globals whose Python call graph reaches known
  RCE-capable source primitives such as `os.execvpe`
- **security:** detect pickle globals whose Python call graph pairs file-open
  and file-write wrappers that can create executable startup hooks
- **security:** resolve pickle-imported Python class globals through bounded
  constructor and object-method call graph entrypoints
- **security:** detect public `io.FileIO` and `io.TextIOWrapper.write` aliases
  for blocked `_io` file-writing primitives
- **security:** detect builtin namespace dictionary access that can recover
  blocked primitives through mapping lookups
- **security:** detect dotted pickle global aliases that resolve to blocked
  source primitives such as `os.system`
- **security:** detect concrete `pathlib` path writer aliases and module
  namespace dictionary recovery for modules with blocked globals
- **security:** detect module namespace and `__builtins__` access used for
  dynamic builtin recovery
- **security:** detect `string.Formatter.get_field` pickle call targets that
  can traverse attacker-controlled field expressions into callable objects
- **security:** detect `unittest.mock._get_target` pickle call targets that
  can manufacture delayed `pkgutil.resolve_name` resolver partials
- **security:** detect descriptor getter pickle call targets that can bind
  recovered function descriptors and expose builtin namespaces
- **security:** detect wrapper and method descriptor getter pickle call targets
  that can bind recovered slot wrappers for dynamic attribute access
- **security:** detect global references to attribute-access and function
  namespace source methods used for dynamic builtin recovery
- **security:** detect object subclass enumeration globals that can recover
  loaded process capabilities without direct imports
- **security:** detect garbage collector object-graph globals that can recover
  hidden namespaces and loaded process capabilities
- **security:** detect frame-introspection globals and frame namespace
  descriptor getters used for dynamic builtin recovery
- **security:** detect callable `__call__` aliases of blocked pickle globals
  used to invoke hidden RCE source primitives
- **security:** detect wrapper `__get__` and `__self__` aliases of blocked
  pickle globals used to recover hidden RCE source primitives
- **security:** detect attribute aliases under blocked pickle global prefixes
  used to recover hidden RCE source primitives
- **security:** detect pickle calls to PyYAML unsafe loaders that can execute
  attacker-controlled Python constructors
- **security:** detect pickle calls to `codecs.open` and codec stream writes
  that can write attacker-controlled startup hooks
- **security:** detect pickle calls to durable tempfile creation and CSV
  `DictWriter` row dispatch that can write attacker-controlled startup hooks
- **security:** detect pickle calls to mailbox single-file `add` dispatch
  methods that can write attacker-controlled startup hooks
- **security:** detect pickle calls to `_tkinter` Tcl interpreter dispatch
  methods that can execute local commands
- **security:** detect high-level `tkinter.Misc` pickle call targets that can
  forward attacker-controlled commands into Tcl interpreter dispatch
- **security:** detect pickle calls to `_xxsubinterpreters.run_string` that
  can execute attacker-controlled Python source
- **security:** detect `builtins.staticmethod` pickle call targets that can
  synthesize callable descriptors for later invocation
- **security:** detect `builtins.property.__get__` pickle call targets that
  can invoke attacker-controlled property getters during descriptor access
- **security:** detect `builtins.classmethod.__get__` pickle call targets that
  can synthesize attacker-controlled bound methods during descriptor access
- **security:** detect `_functools.partial` pickle call targets that can
  synthesize private-alias partial callables for later invocation
- **security:** detect `_functools.reduce` pickle call targets that can invoke
  attacker-controlled reducer callables through the private CPython alias
- **security:** detect `functools.cache`, `functools.lru_cache`, and
  `functools.singledispatch` pickle call targets that can synthesize callable
  wrappers around attacker-controlled functions for later invocation
- **cli:** add scanner selection with `--scanners`, `--exclude-scanner`, and `--list-scanners` wired into core routing, nested dispatch, remote prefilters, and scan metadata; selection-suppressed preferred scanners emit a stderr warning and populate `scanner_selection.suppressed_preferred_scanner_ids`, and unknown scanner names suggest the closest match
- **pickle:** replace the standalone pickle scanner's package-engine selector with the Rust-only runtime and explicit native-extension errors
- **pickle:** scan PyTorch ZIP checkpoint pickle members directly in the standalone pickle scanner
- **pickle:** bundle the standalone `modelaudit_picklescan` API in the root `modelaudit` wheel and add source-tree coverage for the package boundary
- **tests:** enable existing PaddlePaddle scanner tests in CI by adding `test_paddle_scanner.py` to the allowed test files list (Python 3.10/3.12/3.13)
- **security:** detect CVE-2026-1669 Keras HDF5 external weight references in standalone `.h5` and embedded `.keras` weights
- **security:** detect CVE-2026-24747 PyTorch weights_only=True bypass via SETITEM/SETITEMS abuse and tensor metadata mismatch detection
- **security:** detect CVE-2022-45907 PyTorch torch.jit.annotations.parse_type_line unsafe eval() injection (CVSS 9.8)
- **keras:** detect CVE-2025-12058 StringLookup external vocabulary path loading in `.keras` configs (local file read / SSRF)

### Changed

- **telemetry:** persist ModelAudit distinct IDs in Promptfoo's global config
  format (creating `~/.promptfoo/promptfoo.yaml` if absent and migrating any
  legacy `~/.modelaudit/user_config.json` ID) and include `isRunningInCi` on
  analytics payloads, with presence-based detection for marker-style providers
  (TeamCity, CodeBuild, Bitbucket, Jenkins)
- **docs:** align public README and compatibility guidance with supported Python 3.10-3.13, TensorFlow extra requirements, supported formats, and telemetry sanitization behavior
- **security:** credit @mosebit for privately reporting a TensorRT native-code detection gap that helped harden native-code scanner coverage
- **security-policy:** clarify when low-impact scanner coverage gaps may be closed without publishing a public advisory while still crediting reporters
- **pickle:** increase Rust stream read chunks to reduce scan overhead on large file and archive-member inputs
- **pickle:** store Rust byte stack operands as source spans instead of copied previews to reduce large-pickle scan overhead
- **pickle:** skip no-seed raw-text and CVE fallback passes on clean Rust-complete pickle scans, tightening benign state-dict CLI performance while preserving targeted raw-detector positives
- **pickle:** document and pin parse-incomplete tail suppression to trusted pickle boundaries without dangerous import references; parse failures with security findings or dangerous imports still fail closed
- **security:** bump the optional ONNX dependency to `1.21.0rc3`, which removes the vulnerable `onnx.hub` module flagged by CVE-2026-28500.

### Rule Codes

- **pickle:** preserve and document Rust pickle scanner mappings for SETITEM abuse (`S209`), copyreg extensions (`S211`), persistent IDs (`S212`), nested or encoded pickle payloads (`S213`), base64/hex/obfuscated encoded payloads (`S601`/`S602`/`S604`), structural tamper and incomplete analysis (`S902`), and the new pickle expansion denial-of-service rule (`S214`).
- **pickle:** keep internal Rust finding codes such as `STRUCTURAL_TAMPER` and `PICKLE_EXPANSION` in `pickle_rule_code` details while exposing stable ModelAudit rule codes for dashboards, SARIF, suppression, and severity configuration.

### Fixed

- **llamafile:** stream marker detection across executable bodies so `.exe`
  wrappers with middle-only `llamafile` markers still route to the scanner
- **flax:** keep explicit Flax/JAX checkpoint suffixes routed to the scanner when
  `msgpack` is unavailable so missing parser coverage fails closed
- **llamafile:** fail closed when bounded embedded-payload scanning stops before
  covering the full executable
- **skops:** require exploit-shaped structured loader nodes for CVE-2025-54412
  and CVE-2025-54413 checks so inert prose, filenames, and valid loader nodes do
  not become critical findings
- **routing:** require recognized ZIP signatures before classifying files or
  streaming previews as archives, so benign `PK*` near-matches stay unclassified
- **xgboost:** avoid flagging inert `feature_names` metadata as executable JSON
  content.
- **pmml:** avoid flagging benign `ecosystem()` prose as a `system(...)` call.
- **jax:** avoid routing `ajax` near-matches as JAX checkpoint indicators.
- **security:** fail closed on malformed nested XGBoost JSON structures that
  would otherwise skip booster or tree validation.
- **security:** require the legacy XGBoost binary signature instead of
  accepting marker-shaped text payloads as valid `.bst` models.
- **security:** validate late XGBoost trees instead of sampling only the first
  ten tree structures.
- **security:** detect PaddlePaddle suspicious tokens that span the scanner's
  1 MiB read boundaries.
- **routing:** align manifest scanner routing with the manifest filenames and
  dedicated manifest-style suffixes declared by the registry.
- **security:** detect strong executable headers in generic archive members even
  when the payload has no executable-looking suffix.
- **routing:** preserve renamed OpenVINO and PMML XML models with long benign
  prologs during content-based directory filtering.
- **security:** resolve compile-time string concatenation in archive-member `getattr` calls so high-risk targets like `os.system` cannot hide behind split literals
- **security:** fail closed when routing recognizes a model format but no scanner is available to analyze it
- **security:** fail closed when streaming scans only fall back to heuristic header checks, even if the remote file bytes were fully read
- **docs:** narrow public scan-coverage wording so unsupported or merely discovered formats are not over-promised
- **analysis:** keep exact dangerous literals visible even when surrounding bytes look like ML weights
- **analysis:** stop attacker-controlled file and directory names from suppressing dangerous framework-pattern findings
- **security:** detect dangerous marker-free Python source blobs through the public JIT path so disguised archive members are still analyzed
- **security:** mark ONNX scans inconclusive when raw JIT/script or network
  detector analysis cannot complete instead of treating detector failures as
  clean passes.
- **security:** run Jinja template analysis for manifest-owned configs that carry
  embedded chat-template fields.
- **pickle:** detect stdlib filesystem probe and process-state callables such as `pathlib` metadata methods, `decimal.setcontext`, and `gc.disable` during pickle scans, while keeping local container mutations clean and covering public `operator.setitem` registry poisoning plus target-aware `operator.imul` warning-filter mutation.
- **pickle:** detect public `operator.setitem` pickle calls, keep callable
  invocation aliases ahead of import-reference budget exhaustion, dedupe repeated
  invocation metadata before the reporting cap, preserve literal mapping-key
  shadowing through `ChainMap`, block deeply wrapped `defaultdict` factories,
  and avoid outer-function call-graph false positives from nested function and
  lambda bodies.
- **security:** prevent HuggingFace whitelist provenance from downgrading active payload, CVE, traversal, executable, operational-error, or incomplete-coverage findings. Exemptions now cover S1xx code-execution primitives (`S101`–`S115`) and HIGH-severity S3xx network primitives (`S301`/`S304`/`S305`/`S310`), and the keyword fallback uses word-boundary matching so substrings like "executable" inside "ExecuTorch" no longer over-suppress legitimate downgrades.
- **security:** scan generic ZIP/TAR/NPZ Python members and ZIP/TAR/NPZ executable members, including wildcard imports and callable rebindings while failing closed on malformed Python source. Findings carry accurate rule codes per risk category (`S101` for `os.system`/`os.popen`, `S103` for `subprocess.*`, `S104` for `eval`/`exec`, `S106` for `__import__`, `S107` for `importlib.import_module`, `S213` for `pickle.load`/`pickle.loads`) instead of a single catch-all, the ZIP path now honors `max_mar_python_analysis_bytes` for non-MAR Python members, and source bytes are parsed directly so PEP 263 encoding declarations are respected.
- **security:** bound PyTorch ZIP JIT/network member reads (default 32 MiB per-member cap, configurable via `max_jit_scan_member_bytes`) and mark oversized or unreadable member coverage inconclusive. Oversize and read-failure events are aggregated into a single summary INFO check per kind (with per-member detail in `details["entries"]`) so adversarial archives cannot flood the checks list, duplicate-name entries are de-duplicated by `ZipInfo` identity rather than filename so the second of two same-name members is still analyzed, directory entries are skipped explicitly, and pickle members continue through the bounded JIT/network pass so padded payloads remain covered beyond the pickle scanner raw window.
- **security:** detect hidden PyTorch ZIP pickle members even when a benign `data.pkl` is already present. The bounded-prefix sniff now always runs across unselected members (including extensionless payloads and files under `data/<n>`), fails closed with one aggregated INFO check if probe reads raise (was one check per failed member), and is mirrored in the standalone `modelaudit-picklescan` package so both code paths discover the same hidden payloads.
- **security:** mark PyTorch ZIP scan timeouts inconclusive and unsuccessful instead of reporting complete coverage.
- **security:** detect extensionless protocol-0/1 pickle members during 7-Zip nested archive probes.
- **pickle:** restore ModelAudit nested-pickle findings from Rust standalone notices and keep network raw-detector coverage after native pickle findings
- **xgboost:** route UBJSON-backed `.bst` models when `version` or booster markers appear after a large `learner` object, and route extensionless XGBoost UBJSON models via content sniffing (requires both the `learner` marker and a booster/model-param strong marker within the probe window).
- **telemetry:** strip query strings, fragments, and URL userinfo from cloud model names and file-extension metadata
- preserve `S999` unknown-opcode mapping in generic rule fallback
- **docker:** run the full parser image as a non-root `appuser`
- **onnx:** mark weight-distribution analysis inconclusive when dependencies are missing or eligible tensors are external, oversized, or fail extraction
- **zip:** enforce an aggregate uncompressed-size budget before extracting ZIP entries so split archive bombs cannot bypass per-entry limits
- **security:** flag NeMo Hydra `_target_` values that invoke ML deserialization loaders such as `torch.load`, `joblib.load`, Keras load-model APIs, and related pickle-backed helpers.
- **telemetry:** replace free-form issue messages in telemetry issue fields with stable rule/CVE/type identifiers
- **security:** route renamed TFLite FlatBuffers by magic bytes, enforce scanner file-size limits before model reads, and fail closed instead of propagating malformed structure traversal exceptions
- **onnx:** fail closed on CRITICAL findings, detect `PyFunc` operators and Windows absolute external-data paths, validate external tensor slices with the current ONNX dtype API, and avoid Python-op substring false positives
- **tensorrt:** route `.trt` engines, detect case-variant and UTF-16 suspicious strings, and avoid substring false positives in benign engine metadata
- **coreml:** detect Python 3 command metadata, Windows and bundle-macro linked-model escapes, malformed custom-code protobuf blocks, and custom layers nested under pipeline wrappers while preserving safe-key metadata URL inspection
- **pmml:** enforce max-file-size limits, inspect namespaced Extension/script tags, ignore DOCTYPE/ENTITY text inside XML comments/CDATA, avoid recursive text-walk crashes on deeply nested Extension trees, and fail closed when CRITICAL PMML findings are present
- **gguf:** fall back to the GGUF spec default tensor-data alignment after rejecting invalid `general.alignment` metadata values
- **security:** detect protocol 0/1 pickle streams hidden behind long separator gaps after an initial safe pickle stream
- **security:** preserve failed status for malicious Skops CVE detections and avoid CVE-2025-54886 false positives on benign README/model-card text such as "download"
- **security:** validate HuggingFace repo path components before cache path construction, revalidate HuggingFace cache freshness through the provider SDK, bound XGBoost JSON routing sniffing, redact signed cloud URLs from cache metadata, and default full-file scanner reads to bounded fail-closed limits
- **security:** enforce Flax msgpack scanner file-size limits before full reads, scan trailing msgpack stream objects with a bounded object-count cap, downgrade benign container-like trailing-object findings to INFO, and preserve failed status when CRITICAL findings are reported
- **security:** route `.joblib` files through the Joblib scanner, scan raw protocol-0/1 payloads directly, support gzip/bzip2/lzma/zlib wrappers with bounded output and trailing-data checks, preserve embedded Pickle finding locations, and fail closed on undecodable/trailing-wrapper errors
- **security:** route ONNX protobuf payloads saved with a `.pb` suffix by content before TensorFlow protobuf extension fallback
- **security:** detect direct `getattr(module, "dangerous")` handler calls in TorchServe MAR archives, parse conflicting duplicate manifests without silently downgrading hidden handlers, and suppress collision warnings for byte-identical duplicate manifests
- **security:** recognize RAR archives and fail closed as unsupported coverage instead of skipping `.rar` files during directory scans
- **skops:** fail closed when Skops archive limits, malformed archives, or bounded metadata reads leave CVE coverage incomplete, while preserving benign numeric-array payload scans
- **xgboost:** fail closed on incomplete JSON, UBJ, binary-structure, pickle-spoof, and enabled-loader analyses while preserving core exit-code and cache semantics
- **security:** route disguised ZIP and TAR members inside 7-Zip archives by bounded header probes while stopping probe reads at the per-member budget
- **security:** reduce NeMo Hydra `_target_` false positives by matching suspicious identifiers on token boundaries, preserve CVE-2025-23304 details on suspicious-target findings, and reject oversized YAML members before parsing
- **security:** preserve skipped-suffix ZIP containers when Keras config-only structure or embedded model-like `.bin` members indicate scannable content
- **security:** fail closed when oversized NeMo YAML prevents Hydra target analysis and scan malformed Jinja2 config fallbacks beyond the initial prefix window
- **security:** detect protocol 0/1 pickle streams with trivial opcode prefixes even when `STOP` is followed by trailing junk, while preserving plain-text near-match rejection
- **security:** detect protocol 0/1 pickle streams whose dangerous opcode appears after large trivial padding or after a non-trivial probe-boundary prelude, reject all-trivial no-`STOP` probe prefixes, and preserve rule codes across cached scan-result round trips
- **pickle:** propagate standalone fallback parse and stream-read failures into merged scan success, preserve truncated `.bin` fail-closed behavior, reuse non-seekable stream spools for the legacy parity pass, clamp negative stream sizes, and reset post-budget scan state between reused scanner runs
- **pickle:** align Rust pickle suspicious-string matching, protocol-0 text decoding, EOF-before-`STOP` handling, malformed argument diagnostics, parse-incomplete reports, warning dangerous-call adaptation, negative stream sizes, and compatibility finding promotion with Python parity
- **pickle:** harden Rust opcode parity for protocol 5 buffers, copyreg extensions, follow-on streams, protocol-0 encoded nested payloads, and `__main__` call escalation while bounding Python raw-detector hot paths
- **pickle:** preserve root raw-detector coverage for Slack tokens, `mongodb+srv://` secrets, bare IPs, domains, and network-library/function indicators behind large-file compatibility prefilters
- **pickle:** detect modern `STACK_GLOBAL`, `INST`, and copyreg extension references in post-budget pickle tails, avoid a second Rust-boundary copy of Python byte payloads, and skip expensive raw detectors for realistic benign PyTorch state-dict key streams
- **pickle:** route crafted protocol-1 binary pickle headers and nested protocol-1 payload prefixes through the same scanner paths as newer binary protocols
- **pickle:** enforce PyTorch ZIP entry limits with a bounded EOCD preflight before opening over-cap archives
- **pickle:** resolve memoized `GET`/`BINGET`/`LONG_BINGET` operands in post-budget `STACK_GLOBAL` tails so pre-memoized dangerous globals cannot bypass the Rust scanner
- **pickle:** detect no-`PROTO` binary-opcode nested payloads in raw/base64/hex fields, fail closed when nested probe candidates exceed the bounded budget, and flag process-termination/resource primitives such as `builtins.exit`, `faulthandler._sigsegv`, and `resource.setrlimit`
- **numpy:** propagate incomplete embedded-pickle scan status from object-dtype `.npy` payloads so partial recursive pickle coverage fails closed
- **license:** bound binary header scans and reuse compiled patterns to avoid full-file regex passes on large model archives
- **security:** stop iterating malformed TFLite models after excessive subgraph counts are detected
- **openvino:** route forbidden-DOCTYPE IR XML into the OpenVINO scanner, fail closed on XML parse errors, and suppress warning-level format-validation noise for benign `.xml` models with no distinctive magic bytes
- **security:** fail closed on conflicting duplicate or alias Keras root members so benign trailing `config.json` entries cannot hide malicious earlier configs, while accepting byte-identical duplicates without warning noise
- **security:** detect PyTorch binary code and blacklist patterns that straddle chunk boundaries, avoid duplicate overlap reports, and return `success=False` when CRITICAL findings are present
- fail closed on bare scanner `success=False` results across object, dict, streaming, and cached scan paths instead of allowing clean aggregate success
- **security:** harden PyTorch ZIP pickle import classification without downgrading dangerous builtins or known benign rebuild aliases
- **security:** scan every duplicate PyTorch ZIP member by physical archive entry and report conflicting duplicate names at INFO severity so benign trailing `data.pkl` entries cannot shadow malicious earlier payloads without making benign-but-conflicting duplicates warning-fail by themselves
- **security:** route metadata-stripped PyTorch ZIP archives by numeric tensor storage members only, preserving generic ZIP routing for data-directory near-matches
- **security:** route misnamed Skops ZIPs by bounded schema sniffing, treat encrypted Skops-like schema members as non-matches instead of crashing routing, recurse into embedded members while preserving Skops-specific CVE checks, avoid tiny nested `.bin` false positives on clean archive members, preserve nested-member byte accounting, and preserve CLI `scanner_names` in aggregated JSON output
- **pickle:** bound post-budget global fallback state, retained findings, and deadline checks to prevent crafted pickle tails from exhausting scanner memory or flooding logs
- **pickle:** mark timeout-, budget-, recursion-, and resource-limited pickle scans as inconclusive so clean-looking partial analysis returns exit code 2 unless real security findings were reported
- route misnamed ZIP, HDF5, and 7z files through content-aware scanner selection
- **security:** recursively scan all members of content-routed `.keras` ZIP archives with bounded per-member extraction, prefer canonical root members over normalized aliases, and fail closed on ambiguous duplicate aliases so embedded payloads and `./config.json` entries are not skipped
- **keras:** fail closed when embedded `.keras` weights exceed inspection limits, constrain fully-qualified H5/ZIP Lambda CVE attribution to Keras/TensorFlow namespaces, and avoid CVE noise for documentation URLs that mention `get_file`.
- **security:** scan duplicate ZIP entries by physical archive member instead of resolving repeated names to the final entry, preventing shadowed payloads from being skipped during recursive archive analysis
- bound Keras `config.json` and `metadata.json` member reads before JSON parsing
- **openvino:** parse XML roots for long-prolog routing, enforce size limits before parsing, scan nested layer attributes for external library references, and avoid importlib substring false positives
- **zip:** propagate nested critical findings and incomplete archive traversal to `success=False`, and bound symlink-target reads before path validation
- **tar:** propagate nested critical findings and partial archive traversal to `success=False`, continue after per-entry extraction errors, and normalize malformed archive-limit configs to safe defaults
- route oversized config-only Keras ZIP archives by bounded config-prefix sniffing instead of falling back to the generic ZIP scanner
- preserve disguised model files during directory prefiltering without promoting document ZIPs
- fail closed on duplicate 7z entries, nested critical findings, probe-limit truncation, and malformed 7z safety-limit configs
- **oci:** fail closed on nested findings and partial layer traversal, content-sniff misnamed layer members, normalize cosmetic layer-ref suffix changes, and reject oversized members before temp extraction
- **oci:** ignore non-layer metadata strings ending in `.tar.gz` when collecting manifest layer refs so benign URLs do not become false missing-layer failures
- recurse into nested 7z members even when their filenames use misleading extensions
- fail closed on extreme-size files when a scanner lacks bounded large-file analysis
- harden scan-cache invalidation and skip caching operational scan failures
- propagate CLI cache settings into MLflow and JFrog downloads
- avoid materializing streaming directory iterators in memory
- fail closed when JFrog folder downloads return only partial results
- **keras:** anchor safe Lambda normalization regexes in H5 scanning so appended statements (for example `; __import__(...)`) cannot bypass dangerous-code analysis
- **keras:** harden Keras H5 scanning by propagating CRITICAL findings to `success=False`, scanning wrapper-owned nested layers, parsing prerelease fix-boundary versions correctly, and matching suspicious module/config tokens without benign substring false positives
- complete primary header-format routing in `core.py` so all registered model formats map to scanner IDs (including OpenVINO/PMML/CNTK/LightGBM/Torch7/CatBoost/RKNN/MXNet/NeMo/Llamafile/TFLite/CoreML/Paddle/TensorRT/Flax/R/ExecuTorch/7z/compressed/skops/joblib/xgboost/jax_checkpoint), add `.skops` extension detection coverage without spurious ZIP mismatch noise, and route ZIP-backed PyTorch `.ckpt`/`.pkl` containers through the PyTorch ZIP path
- **security:** track pickle `BUILD`-driven `__setstate__` mutation on non-safe globals and block tree-model opcode-threshold escalation when dangerous globals are present in-stream
- **safetensors:** include BOOL, BF16, F8_E4M3, and F8_E5M2 dtypes in tensor-size validation so malformed offsets are no longer skipped
- harden pickle symbolic stack simulation by ignoring stack-neutral opcodes and using unknown sentinels for unhandled stack pushes
- **security:** scan TensorFlow SavedModel `assets/` and `assets.extra/` directories for executable-like content (shebang scripts, ELF/Mach-O binaries, pickle magic, and embedded Python source patterns)
- **security:** make TensorFlow SavedModel scans fail closed on CRITICAL findings, avoid substring false positives in PyFunc function references, and treat `blacklist_patterns=None` as disabled instead of emitting DEBUG read errors
- **security:** enforce SafeTensors `MAX_HEADER_BYTES` during `scan()` and skip regex-heavy metadata-content analysis when headers exceed the configured limit to reduce header-based DoS risk
- emit a one-time warning when the HuggingFace whitelist snapshot is older than 90 days while preserving existing whitelist severity downgrades
- treat pickle scan timeouts as unsuccessful while preserving post-budget tail scans after opcode truncation
- harden pickle CVE-2026-24747 SETITEM detection against stack-neutral padding
- **keras:** harden CVE-2025-9906 detection against documentation-padding bypasses in `.keras` `config.json`
- count successful `stream://` scans in `files_scanned` so clean streaming scans return exit code 0 instead of 2
- harden 7z nested archive scanning and pre-extraction size checks
- scan follow-on pickle streams after large padding blocks
- **security:** add a budget-independent post-truncation GLOBAL/INST/STACK_GLOBAL byte scan (100 MB capped) so dangerous imports hidden past opcode limits are still detected
- **security:** detect nested pickle payloads in BINBYTES8 and BYTEARRAY8 opcodes
- **security:** scan bounded sliding windows for padded nested pickles hidden beyond the first 1 KB in raw, legacy `BINSTRING`, and base64/hex-encoded payloads
- **onnx:** treat official `ai.onnx.ml` and `ai.onnx.preview.training` domains as standard so only truly custom domains are flagged
- reject local streaming symlink traversal outside the scan root
- require explicit remote Hugging Face provenance for whitelist downgrades
- preserve scannable archives, hidden model files, hidden DVC pointers, and local `.metadata` files in directory scans
- tighten Hugging Face cache-root matching so only real `.cache/huggingface/hub` layouts get cache-specific filtering and provenance handling
- preserve validated PE detections in pickle binary ML-context filtering
- **security:** fail closed on pickle opcode parse errors for `.pkl` / `.pickle` / `.joblib` / `.dill` files instead of returning a successful INFO-only scan
- **security:** surface an explicit INFO limitation when large pickle raw byte-pattern heuristics cover only the first 10 MB of the file
- **security:** preserve full scanner execution for large files when scanners do not implement chunk analyzers
- harden manifest URL trust checks and enforce metadata/manifest scan limits
- harden metadata scanner URL handling so shorteners/tunnels hidden in userinfo are flagged without treating ordinary authenticated URLs as suspicious
- trust legitimate AWS S3 virtual-hosted regional and legacy manifest URLs without broadening other `amazonaws.com` hosts
- treat all-uppercase pickle module segments as plausible imports
- recurse into extensionless nested ZIP members by content
- preserve mixed ZIP/TAR/MAR archive depth limits
- **security:** keep Hugging Face model downloads fail-closed when repo listing errors/timeouts prevent exact file allowlists, and run disk-space preflight against the default HF cache even without an explicit `cache_dir`
- **security:** bound embedded `.keras` weight extraction before temporary-file inspection to reduce zip-bomb denial-of-service risk
- **security:** prevent ExecuTorch binary ZIP polyglots from bypassing archive scanning
- **security:** keep spoofed built-in Keras `registered_name` values from hiding non-allowlisted custom modules in `.keras` ZIP scans
- **keras:** suppress duplicate custom-object warnings for allowlisted registered objects when module metadata is absent
- **security:** analyze TorchServe MAR `requirements.txt` files for supply-chain attack indicators such as non-PyPI indexes, editable/git installs, direct remote URL installs, external requirement includes, insecure HTTP URLs, remote find-links, and typosquatting package names while ignoring inline comments
- **security:** stop auto-applying local `.modelaudit.toml` and `pyproject.toml` rule config during scans unless a human explicitly trusts that config in an interactive scan; remembered trust is stored securely under the local ModelAudit cache and invalidated when the config changes
- **telemetry:** preserve secret-scrubbed model references in telemetry payloads while omitting raw credentials, query strings, and local directory paths
- **cli:** preserve original local files during `--stream` directory scans instead of unlinking them after analysis
- **security:** reduce benign pickle scanner noise by suppressing placeholder `__reduce__` findings, narrowing generic base64-like string heuristics, and applying default suppression for the JWT.io example token
- **security:** recurse into object-dtype `.npy` payloads and `.npz` object members with the pickle scanner while preserving CVE-2019-6446 attribution and archive-member context
- eliminate false positives for valid ExecuTorch FlatBuffers binaries and file-type validation on public `.pte` models
- eliminate Keras ZIP false positives for safe built-in and allowlisted serialized objects such as `Add` and `NotEqual`
- **security:** remove `dill.load` / `dill.loads` from the pickle safe-global allowlist so recursive dill deserializers stay flagged as dangerous loader entry points
- **security:** add exact dangerous helper coverage for validated torch and NumPy refs such as `numpy.f2py.crackfortran.getlincoef`, `torch._dynamo.guards.GuardBuilder.get`, and `torch.utils.collect_env.run`
- **security:** add exact dangerous-global coverage for `numpy.load`, `site.main`, `_io.FileIO`, `test.support.script_helper.assert_python_ok`, `_osx_support._read_output`, `_aix_support._read_cmd_output`, `_pyrepl.pager.pipe_pager`, `torch.serialization.load`, and `torch._inductor.codecache.compile_file` (9 PickleScan-only loader and execution primitives)
- **security:** treat legacy `httplib` pickle globals the same as `http.client`, including import-only and `REDUCE` findings in standalone and archived payloads
- **security:** detect import-only pickle `GLOBAL`/`STACK_GLOBAL` references while preserving safe constructors, legacy Python 2 aliases, keyword-only `NEWOBJ_EX` analysis, and large native extension scans
- **security:** fail closed on malformed `STACK_GLOBAL` operands when memo lookups are missing or operand types are non-string, while keeping simple truncation-only context informational
- **security:** remove `builtins.hasattr` / `__builtin__.hasattr` from the pickle safe-global allowlist so attribute-access primitives stay flagged as dangerous builtins
- **security:** harden pickle blocklist enforcement by removing `_pickle.Unpickler`/`_pickle.Pickler` from safe globals, adding `copyreg.add_extension`/`copyreg.remove_extension` to suspicious globals, and limiting functools warning downgrades to `partial`/`partialmethod` so `functools.reduce` findings stay CRITICAL
- **security:** harden TensorFlow weight extraction limits to bound actual tensor payload materialization, including malformed `tensor_content` and string-backed tensors, and continue scanning past oversized `Const` nodes
- **security:** stream TAR members to temp files under size limits instead of buffering whole entries in memory during scan
- **security:** inspect TensorFlow SavedModel function definitions when scanning for dangerous ops and protobuf string abuse, with function-aware finding locations
- **security:** route oversized TensorFlow MetaGraph files to fail-closed parse-budget scans, inspect `AttrValue.func.name` references in executable ops, and restore oversized-attribute anomaly detection after bounded string decoding
- **cli:** include streamed artifacts as SBOM components when `scan --stream --sbom` is used
- **cli:** exclude HuggingFace download cache bookkeeping files from remote SBOMs and asset lists
- **cli:** add `--no-whitelist` and `--strict` whitelist/caching hardening so CI scans can disable HF severity downgrades and force uncached analysis
- **security:** require official or explicitly allowlisted JFrog hosts before treating `/artifactory/` URLs as authenticated JFrog endpoints
- **security:** detect CVE-2024-5480 PyTorch torch.distributed.rpc arbitrary function execution via PythonUDF (CVSS 10.0)
- **security:** detect CVE-2024-48063 PyTorch torch.distributed.rpc.RemoteModule deserialization RCE via pickle (CVSS 9.8)
- **security:** detect CVE-2019-6446 in NumPy scanner when object-dtype arrays are found, with informational attribution (CVSS 9.8) due to potential pickle deserialization via `allow_pickle=True`
- **security:** new NeMo scanner detecting CVE-2025-23304 Hydra `_target_` injection in `.nemo` model files (CVSS 7.6), with recursive config inspection and dangerous callable blocklist
- **security:** detect CVE-2025-51480 ONNX `save_external_data` arbitrary file overwrite via external_data path traversal (CVSS 8.8)
- **security:** detect CVE-2025-49655 TorchModuleWrapper deserialization RCE (CVSS 9.8).
- **security:** add CatBoost `.cbm` scanner with strict `CBM1` format validation, bounded parsing, and suspicious command/network/script indicator checks
- **security:** add dedicated scanner support for R serialized artifacts (`.rds`, `.rda`, `.rdata`) with bounded decompression and static detection of executable symbol/payload indicators
- **security:** add CNTK `.dnn`/`.cmf` scanner with strict signature validation, bounded reads, and multi-signal suspicious content correlation
- **feat:** add standalone compressed-wrapper scanner support for `.gz`, `.bz2`, `.xz`, `.lz4`, and `.zlib` with strict signature validation, decompression size/ratio safeguards, and inner-payload scanner routing
- **security:** add RKNN `.rknn` scanner with strict `RKNN` signature detection, bounded metadata parsing, and contextual command/network/obfuscation checks
- **security:** add Torch7 (`.t7`, `.th`, `.net`) scanner with strict signature heuristics plus Lua execution primitive and dynamic module-loading detection
- **security:** add native LightGBM scanner for `.lgb`/`.lightgbm` and signature-validated `.model` artifacts with strict XGBoost collision disambiguation and static command/network/path indicator checks
- **feat:** add Llamafile executable scanner with bounded runtime-string analysis and embedded GGUF payload carving/forwarding
- **feat:** add CoreML `.mlmodel` scanner with strict protobuf structure validation, custom layer/custom model detection, metadata abuse checks, and linked-model path safety checks
- **feat:** add MXNet scanner support for paired `*-symbol.json` and `*-NNNN.params` artifacts with strict contract validation, companion-file checks, and suspicious reference/payload detection
- **security:** add TensorFlow MetaGraph (`.meta`) scanner support with strict protobuf `can_handle()`, bounded MetaGraph parsing, unsafe op detection (`PyFunc`/`PyCall`/`LoadLibrary`), executable-context string checks, and payload-stuffing anomaly controls
- **security:** add dedicated TorchServe `.mar` scanner with strict archive validation, bounded manifest/member reads, manifest policy checks, and recursive embedded payload scanning
- **security:** detect CVE-2025-1716 pickle bypass via `pip.main()` as dangerous callable (CVSS 9.8)
- **keras:** detect CVE-2025-9906 `enable_unsafe_deserialization` config bypass in `.keras` archives (CVSS 8.6, safe_mode bypass)
- **security:** detect CVE-2025-8747 Keras get_file gadget safe_mode bypass
- **keras:** detect CVE-2025-9905 H5 safe_mode bypass for Lambda layers (CVSS 7.3)
- **keras:** add CVE-2024-3660 attribution to Lambda layer detection in .keras and .h5 scanners (CVSS 9.8)
- **keras:** recursively inspect H5 `training_config` and `.keras` `compile_config` for custom losses and metrics, while allowlisting standard aliases and built-in preprocessing layers to reduce false positives
- **security:** detect CVE-2025-10155 pickle protocol 0/1 payloads disguised as `.bin` files by extending `detect_file_format()` to recognize GLOBAL opcode patterns and adding `posix`/`nt` internal module names to binary code pattern blocklist
- **security:** detect CVE-2022-25882 ONNX external_data path traversal with CVE attribution, CVSS score, and CWE classification in scan results
- **security:** detect CVE-2024-27318 ONNX nested external_data path traversal bypass via path segment sanitization evasion
- **security:** restore ZIP scanner fallback for invalid `.mar` archives so malicious ZIP payloads renamed to `.mar` cannot bypass archive checks
- **security:** flag risky import-only pickle references for `torch.jit`, `torch._dynamo`, `torch._inductor`, `torch.compile`, `torch.storage._load_from_bytes`, `numpy.f2py`, and `numpy.distutils` while preserving safe state-dict reconstruction paths
- **security:** add low-severity pickle structural tamper findings for duplicate or misplaced `PROTO` opcodes while avoiding benign binary-tail false positives
- **security:** stop treating mixed-case valid pickle module names as implausible, so import and reduce checks no longer bypass on names like `PIL` or attacker-chosen `EvilPkg`
- **security:** scan OCI layer members based on registered file extensions so embedded ONNX, Keras H5, and other real-path scanners are no longer skipped inside tar layers
- **security:** resolve bare-module TorchServe handler references like `custom_handler` to concrete archive members so malicious handler source is no longer skipped by static analysis
- **security:** compare archive entry paths against the intended extraction root without following base-directory symlinks
- **security:** stop loading `.env` files implicitly during JFrog helper import so untrusted working directories cannot rewrite proxy or auth-related environment variables
- **rules:** preserve `rule_code` metadata through direct result aggregation and ensure dangerous advanced pickle globals emit explicit rule codes (with regression coverage)
- **rules:** ignore unknown rule IDs in config files with warning logs, normalize rule-code casing in config parsing, and prevent invalid severity entries from being applied
- **security:** harden shared auth config storage and archive path sanitization to avoid insecure temp fallbacks, symlink overwrite abuse, and temp-root symlink traversal bypasses
- **security:** stop archive path sanitization from resolving attacker-controlled extraction-root symlinks, preventing symlinked temp directories from weakening traversal checks
- **telemetry:** refresh the cached telemetry client when runtime context changes and lazily initialize PostHog when telemetry is re-enabled in-process
- **tests:** add scanner literal `rule_code` registry-consistency coverage to catch unknown rule identifiers early
- **cloud:** harden cache path handling to prevent sibling-prefix bypasses from escaping cache boundaries, avoid deleting out-of-cache metadata paths during cleanup, and clean temporary cloud download directories on failure
- **tests:** unskip and restore cloud disk-space failure coverage; add regressions for cache boundary enforcement and temp-directory cleanup on download errors
- **security**: harden pickle scanner stack resolution to correctly track `STACK_GLOBAL` and memoized `REDUCE` call targets, preventing decoy-string and `BINGET` bypasses
- **security**: flag pickle `EXT1`/`EXT2`/`EXT4` extension-registry call targets in `REDUCE` analysis to close EXT opcode bypasses
- **security**: detect protocol 0/1 ASCII pickle signatures in generic file-format detection to prevent ZIP entry extension bypasses (e.g., malicious `payload.txt`)
- **security**: harden protocol 0/1 pickle format detection with bounded opcode parsing to catch prefixed payloads (e.g., `MARK/LIST` before `GLOBAL`) while reducing plain-text false positives in ZIP entry scanning
- **security**: keep opcode-level pickle analysis active when malformed streams trigger unicode/text parse errors after partial opcode extraction
- **security**: tighten safetensors magic-byte detection to require valid framed headers, preventing JSON and protocol 0 pickle misrouting
- **security:** analyze all Python files in TorchServe `.mar` archives (including non-handler modules and `__init__.py`) for risky calls, import-time execution, and handler-to-utility import relationships

### Security

- **keras:** detect CVE-2025-1550 arbitrary module references in `.keras` config.json (CVSS 9.8, safe_mode bypass)
- **security**: treat `joblib.load` as always dangerous and remove it from pickle ML allowlist to block loader trampoline bypasses
- **security**: tighten manifest trusted-domain matching to validate URL hostnames instead of substring matches
- **security**: make `.keras` suspicious file extension checks case-insensitive to catch uppercase executable/script payloads
- **security**: block unsafe in-process `torch.load` in `WeightDistributionScanner` by default unless explicitly opted in
- **fix**: tighten metadata scanner suspicious URL matching to use exact hostname/subdomain checks and add focused regression coverage
- **fix**: treat `.nemo` files as tar-compatible during file-type validation to avoid false extension/magic mismatch alerts
- **fix**: pass XGBoost load-test file paths via subprocess argv instead of interpolating shell-quoted paths into `python -c`, preventing backslash escape corruption on Windows-style paths
- **security**: reject absolute OCI layer references so `.manifest` files cannot scan host tarballs outside the OCI layout

### Documentation

- update README and user docs for the `modelaudit metadata` command, metadata safety guidance (`--trust-loaders`), and new NeMo format coverage
- align maintainer/agent docs with current architecture and release workflow (metadata extractor component, dependency extras, and release-please + changelog guidance)
- align repository documentation around current scanner coverage, rule codes, package boundaries, and supported CI workflows

## [0.2.37](https://github.com/promptfoo/modelaudit/compare/v0.2.36...v0.2.37) (2026-04-12)

### Bug Fixes

- add CVE scanner coverage ([01dec02](https://github.com/promptfoo/modelaudit/commit/01dec0270516738295651ce07e7804de82eaabdb))
- add size floor for zip compression ratio ([#949](https://github.com/promptfoo/modelaudit/issues/949)) ([5e66eeb](https://github.com/promptfoo/modelaudit/commit/5e66eeb483048644da7c07bba6496a5c6c73a187))
- align SARIF scan metadata with CLI results ([#934](https://github.com/promptfoo/modelaudit/issues/934)) ([1a90415](https://github.com/promptfoo/modelaudit/commit/1a90415d53d9ddc4dba01ff7ad804125a1d76c20))
- allow generated TorchScript source files ([#948](https://github.com/promptfoo/modelaudit/issues/948)) ([53d0cdc](https://github.com/promptfoo/modelaudit/commit/53d0cdc48025628de0f56397d832dbac839721fd))
- **archives:** honor nested header routing ([fccdb91](https://github.com/promptfoo/modelaudit/commit/fccdb914ccd87d0f178729f6becdfdddcfe72024))
- avoid archive bin pickle routing ([#962](https://github.com/promptfoo/modelaudit/issues/962)) ([446df6b](https://github.com/promptfoo/modelaudit/commit/446df6b06a59cf6cc8e11485d6df8f5dc0d35ec8))
- avoid safetensors unicode metadata false positive ([#945](https://github.com/promptfoo/modelaudit/issues/945)) ([d595fde](https://github.com/promptfoo/modelaudit/commit/d595fdee57150ea22d9bb38b92ec61cdc865da60))
- bound standalone pickle stream reads ([4d0cb84](https://github.com/promptfoo/modelaudit/commit/4d0cb84af010b4ed332ebbf17fc8bd0769fa8b6e))
- **catboost:** redact finding urls ([c65334c](https://github.com/promptfoo/modelaudit/commit/c65334ceb456556835d80bf17010d952c7437985))
- **cli:** honor streaming file skips ([49291ac](https://github.com/promptfoo/modelaudit/commit/49291acbc9fb8c35f7944ee894fd81ac23fe3045))
- **cli:** redact cloud urls in output ([#964](https://github.com/promptfoo/modelaudit/issues/964)) ([0ee82ca](https://github.com/promptfoo/modelaudit/commit/0ee82ca1e84f2dc06daa8d05a4ad9c3abdc85987))
- default unknown severities to info ([#963](https://github.com/promptfoo/modelaudit/issues/963)) ([9b27b9a](https://github.com/promptfoo/modelaudit/commit/9b27b9ac672009a77a413aeea1fea350f6df145c))
- **deps:** update dependency tensorflow to &gt;=2.21,&lt;2.22 ([#985](https://github.com/promptfoo/modelaudit/issues/985)) ([2e3ac65](https://github.com/promptfoo/modelaudit/commit/2e3ac651e2bb0b83d87d070c00894eeddcf0091d))
- **detectors:** redact network urls in findings ([7e28a46](https://github.com/promptfoo/modelaudit/commit/7e28a46c6de3f5646d42b14fd76061fdfeaf114e))
- **dvc:** restrict target paths ([3bd9b68](https://github.com/promptfoo/modelaudit/commit/3bd9b685a3e3bb5de87d3775a9704deb7f4a253b))
- flag pickle persistent ids ([#938](https://github.com/promptfoo/modelaudit/issues/938)) ([2cfba40](https://github.com/promptfoo/modelaudit/commit/2cfba403e21d53f46ba7089b655cebc564dcddaf))
- **gguf:** detect tensor bounds overflow ([a4358ff](https://github.com/promptfoo/modelaudit/commit/a4358ffe0e3b8a8d8729b8bcf23a8f00f205a5e1))
- honor header-routed scanners ([#941](https://github.com/promptfoo/modelaudit/issues/941)) ([6740260](https://github.com/promptfoo/modelaudit/commit/6740260c36331156eb6f7fc491d58f5b570dbee4))
- **huggingface:** redact source urls ([73b538e](https://github.com/promptfoo/modelaudit/commit/73b538e21ccf23c5ef452b16153c1e6e2b8e6663))
- ignore pmml documentation urls ([506aa75](https://github.com/promptfoo/modelaudit/commit/506aa7510a820e4c01018231cb52be4f5964334f))
- **jfrog:** redact url secrets ([4546eee](https://github.com/promptfoo/modelaudit/commit/4546eeeadad7a8fadd31e21cf550a44688f0d076))
- **keras:** redact archive urls ([e532b0d](https://github.com/promptfoo/modelaudit/commit/e532b0dd67d2f7033c29644356efe8a220060441))
- **lightgbm:** redact finding urls ([d4f1fe2](https://github.com/promptfoo/modelaudit/commit/d4f1fe2a61e51166bf48c74861ff7cb31f55a69c))
- **manifest:** redact url secrets ([c831733](https://github.com/promptfoo/modelaudit/commit/c83173316cf98d9f19b0a8481a40b848077d0096))
- mark missing numpy format as operational ([#958](https://github.com/promptfoo/modelaudit/issues/958)) ([6d271d6](https://github.com/promptfoo/modelaudit/commit/6d271d6eb4e3faf38bf03ae3db76ce9d369ce4af))
- mark pickle parse failures inconclusive ([8a0e3fd](https://github.com/promptfoo/modelaudit/commit/8a0e3fd125ec6e4d49f72ab68d43d1c6544d3ae0))
- **metadata:** redact suspicious urls ([7af0d4d](https://github.com/promptfoo/modelaudit/commit/7af0d4d1dbe8a6c6d87870f3a0b5989c91bb35d1))
- **metadata:** reject symlink escapes ([3869cf0](https://github.com/promptfoo/modelaudit/commit/3869cf0492fa1db7418269c8263b42f65a130a07))
- narrow flax suspicious key criticals ([#957](https://github.com/promptfoo/modelaudit/issues/957)) ([9276d24](https://github.com/promptfoo/modelaudit/commit/9276d2472c18cda02a559c1f451fa65c91bdbcf1))
- narrow network c2 metadata patterns ([fd9cc41](https://github.com/promptfoo/modelaudit/commit/fd9cc410440568cbb1ef0c17fea03499c16441e9))
- narrow openvino external library checks ([#959](https://github.com/promptfoo/modelaudit/issues/959)) ([e895872](https://github.com/promptfoo/modelaudit/commit/e895872612c15bfd016f9a9e1fb58262ff4ee1eb))
- narrow safetensors path metadata checks ([#955](https://github.com/promptfoo/modelaudit/issues/955)) ([4241780](https://github.com/promptfoo/modelaudit/commit/42417800670c4fb49d8bf2ea9b46aec702550485))
- narrow suspicious dunder string detection ([#947](https://github.com/promptfoo/modelaudit/issues/947)) ([e866760](https://github.com/promptfoo/modelaudit/commit/e8667609d293d4391205ce4e8884fa3559030604))
- **nemo:** scan referenced non-checkpoint suffixes ([3ba4ff7](https://github.com/promptfoo/modelaudit/commit/3ba4ff76399987dbcaf7b56c1a23f0d0a3c0a205))
- **openvino:** flag sidecar symlink escapes ([772e796](https://github.com/promptfoo/modelaudit/commit/772e796c73b1b05172225af27a6dabf6c5254aae))
- **openvino:** redact library urls ([241a667](https://github.com/promptfoo/modelaudit/commit/241a667dd658f1e0a827a05d3ddef5d13717f357))
- preserve informational network findings ([b39d312](https://github.com/promptfoo/modelaudit/commit/b39d3124bf0b8578ae79919c726a28d7731261a4))
- reduce benign Keras Lambda bytecode noise ([8cb5c29](https://github.com/promptfoo/modelaudit/commit/8cb5c29308673f52e9a9f2b7186cdd37c9657214))
- require nested pickle execution evidence ([d2ad631](https://github.com/promptfoo/modelaudit/commit/d2ad6314f4df70ae03064f78ef37ddd6c8de8f53))
- route nested compressed archive members ([e217b29](https://github.com/promptfoo/modelaudit/commit/e217b2982609a1888450c3d4ae9bd29726e187d4))
- route nested compressed members ([#944](https://github.com/promptfoo/modelaudit/issues/944)) ([d839fe7](https://github.com/promptfoo/modelaudit/commit/d839fe734ccdabb62401970f4b652048156707ec))
- **r:** redact serialized urls ([013bcf0](https://github.com/promptfoo/modelaudit/commit/013bcf0056b63f850ff569062ca3f6c64cfdbd9a))
- **scanners:** redact evidence secrets ([3ae1383](https://github.com/promptfoo/modelaudit/commit/3ae13834844cd1cffc3975379e3ab8550309dc83))
- skip prose-only network references ([773eb88](https://github.com/promptfoo/modelaudit/commit/773eb881187ef3b6601c9650e5bd4c8c17ec939c))
- skip protocol-only streaming pickle warning ([#961](https://github.com/promptfoo/modelaudit/issues/961)) ([dba3ebe](https://github.com/promptfoo/modelaudit/commit/dba3ebec5c19ea86b1e40012ff0ffce8d81af451))
- tighten pytorch zip pickle discovery ([#953](https://github.com/promptfoo/modelaudit/issues/953)) ([bfd9663](https://github.com/promptfoo/modelaudit/commit/bfd9663f68e30213fa8bb76016815dfbfdbdd968))
- **torchserve:** redact manifest urls ([4626a02](https://github.com/promptfoo/modelaudit/commit/4626a02450b5436cc994329662b5e1623d2d6b00))

### Documentation

- add scanner CVE coverage notes ([73d6e8e](https://github.com/promptfoo/modelaudit/commit/73d6e8e512f0d86c7307df69a5663e3223724196))
- allow promptfoo telemetry approval ([1fbe64c](https://github.com/promptfoo/modelaudit/commit/1fbe64cbe071579ebbb8064980cd05cf27133f2c))

## [0.2.36](https://github.com/promptfoo/modelaudit/compare/v0.2.35...v0.2.36) (2026-04-11)

### Documentation

- disable telemetry during agent validation ([#928](https://github.com/promptfoo/modelaudit/issues/928)) ([69a1986](https://github.com/promptfoo/modelaudit/commit/69a1986aa2a63ab07e63871507e96bf857c1c882))

## [0.2.35](https://github.com/promptfoo/modelaudit/compare/v0.2.34...v0.2.35) (2026-04-11)

### Bug Fixes

- clean up oversized zip entry temps ([#911](https://github.com/promptfoo/modelaudit/issues/911)) ([66b4871](https://github.com/promptfoo/modelaudit/commit/66b4871f49e367dea545f36af85c9cc75303d615))
- flag Paddle code patterns as warnings ([#925](https://github.com/promptfoo/modelaudit/issues/925)) ([32fa0b7](https://github.com/promptfoo/modelaudit/commit/32fa0b7551c13059515c464b0118851fa1fbe671))
- harden manifest parse boundaries ([#922](https://github.com/promptfoo/modelaudit/issues/922)) ([6f5b516](https://github.com/promptfoo/modelaudit/commit/6f5b516bec8492b2f062ba5ea10498c705d972ca))
- harden standalone pickle scanner ([#901](https://github.com/promptfoo/modelaudit/issues/901)) ([31f7dd3](https://github.com/promptfoo/modelaudit/commit/31f7dd38c6bd77631ccdca90438312c4db2ac857))
- mark corrupt NumPy object payloads inconclusive ([#912](https://github.com/promptfoo/modelaudit/issues/912)) ([ecba19d](https://github.com/promptfoo/modelaudit/commit/ecba19dc585d5bfbfbfbd687e81cd734a7b0103b))
- mark incomplete MXNet scans inconclusive ([#923](https://github.com/promptfoo/modelaudit/issues/923)) ([a928ed7](https://github.com/promptfoo/modelaudit/commit/a928ed723a220185c3c0ea4b046b8885c74e8f62))
- mark incomplete sharded scans inconclusive ([#909](https://github.com/promptfoo/modelaudit/issues/909)) ([510d0fb](https://github.com/promptfoo/modelaudit/commit/510d0fbe45ae9f1b7e213227ebb1210b15a35991))
- mark malformed GGUF scans inconclusive ([#914](https://github.com/promptfoo/modelaudit/issues/914)) ([9b3e216](https://github.com/promptfoo/modelaudit/commit/9b3e21607309b846b15f809af6fd1bef31268b6a))
- mark malformed Keras H5 configs inconclusive ([#917](https://github.com/promptfoo/modelaudit/issues/917)) ([23671c3](https://github.com/promptfoo/modelaudit/commit/23671c38796293978b0538eb4c7ce30c8cfa5160))
- mark malformed Keras ZIP configs inconclusive ([#918](https://github.com/promptfoo/modelaudit/issues/918)) ([d4ad8d8](https://github.com/promptfoo/modelaudit/commit/d4ad8d8717c4f1ca647b292035f68bbf570d9904))
- mark malformed SafeTensors scans inconclusive ([#913](https://github.com/promptfoo/modelaudit/issues/913)) ([43913d6](https://github.com/promptfoo/modelaudit/commit/43913d65c5eb89014d1bb137768f89e93b8d0d41))
- mark malformed tflite scans inconclusive ([#916](https://github.com/promptfoo/modelaudit/issues/916)) ([07c871a](https://github.com/promptfoo/modelaudit/commit/07c871a8d19e9181bdcd568fffa9a165883585de))
- mark partial archive scans inconclusive ([#907](https://github.com/promptfoo/modelaudit/issues/907)) ([c8eb918](https://github.com/promptfoo/modelaudit/commit/c8eb918b8d0a717460be93097cfc1cf0a47e6689))
- mark partial streaming scans inconclusive ([#908](https://github.com/promptfoo/modelaudit/issues/908)) ([3d47a10](https://github.com/promptfoo/modelaudit/commit/3d47a1055d09c20995c21ebe75a50a2c3d1105f0))
- mark unknown ONNX tensor dtypes inconclusive ([#915](https://github.com/promptfoo/modelaudit/issues/915)) ([35661b6](https://github.com/promptfoo/modelaudit/commit/35661b6ac166f38f7642ac9a3ea89b6cea538928))
- preserve picklescan stack state ([#910](https://github.com/promptfoo/modelaudit/issues/910)) ([fabac5c](https://github.com/promptfoo/modelaudit/commit/fabac5c9ead49c2ed5f8357dfa53ccdcce946527))
- recover malformed Jinja template configs ([#920](https://github.com/promptfoo/modelaudit/issues/920)) ([d619c8f](https://github.com/promptfoo/modelaudit/commit/d619c8f185040c7b3c772a4b94631edddde9d8a8))
- route corrupt catboost scans fail closed ([#924](https://github.com/promptfoo/modelaudit/issues/924)) ([052bb5f](https://github.com/promptfoo/modelaudit/commit/052bb5f4e6dbc5e48a3fe5d134e0ec8d9605e292))
- traverse nemo yaml list configs ([#919](https://github.com/promptfoo/modelaudit/issues/919)) ([0d8d4fd](https://github.com/promptfoo/modelaudit/commit/0d8d4fd4dc2ef774db093fb9e7daf27c32b5a0a8))
- **zip:** fail closed on MAR handler parse errors ([#896](https://github.com/promptfoo/modelaudit/issues/896)) ([a06a620](https://github.com/promptfoo/modelaudit/commit/a06a620f011d120072b1e8619e543a7306d5a4fc))

### Documentation

- improve scanner correctness documentation ([#921](https://github.com/promptfoo/modelaudit/issues/921)) ([06be0b6](https://github.com/promptfoo/modelaudit/commit/06be0b6eaeb53f5f238612a386665c45f3c27dc2))

## [0.2.34](https://github.com/promptfoo/modelaudit/compare/v0.2.33...v0.2.34) (2026-04-10)

### Bug Fixes

- flag Paddle code patterns as warnings instead of failing benign scans
- route corrupt CatBoost scans to fail closed outcomes
- mark incomplete MXNet scans inconclusive instead of clean
- harden manifest parse boundaries around malformed metadata
- recover malformed Jinja template configs as inconclusive scan outcomes
- traverse NeMo YAML list configs when checking suspicious targets
- mark malformed Keras ZIP configs inconclusive instead of clean
- mark malformed Keras H5 scans inconclusive instead of clean
- mark malformed TFLite scans inconclusive instead of clean
- mark malformed GGUF scans inconclusive instead of clean
- mark malformed SafeTensors scans inconclusive instead of clean
- preserve picklescan stack state across reused scanner runs
- mark partial streaming scans inconclusive when large-file streaming coverage is incomplete
- harden native code detection in model scanners ([#897](https://github.com/promptfoo/modelaudit/issues/897)) ([f4f661a](https://github.com/promptfoo/modelaudit/commit/f4f661a09be0032e15aa8895864413e3878233f8))

## [0.2.33](https://github.com/promptfoo/modelaudit/compare/v0.2.32...v0.2.33) (2026-04-09)

### Features

- extract standalone pickle scanner package with parity harness ([#832](https://github.com/promptfoo/modelaudit/issues/832)) ([e2986cd](https://github.com/promptfoo/modelaudit/commit/e2986cddaa592306cc10541865f011b3dc99a0ba))

### Bug Fixes

- harden helper routing for zip-backed pickle checkpoints ([#870](https://github.com/promptfoo/modelaudit/issues/870)) ([3ebe0c0](https://github.com/promptfoo/modelaudit/commit/3ebe0c04f02f51274b9c9588200212ad2cffe70b))
- make return paths explicit ([#884](https://github.com/promptfoo/modelaudit/issues/884)) ([e31c254](https://github.com/promptfoo/modelaudit/commit/e31c254b820c78278289cf06acdf17f3f81d49b2))
- skip extraction for suspicious ZIP entries ([358aa44](https://github.com/promptfoo/modelaudit/commit/358aa4498ce9d6a091340c6f23289523f98f3a55))

### Documentation

- clarify detection bypass severity policy ([d8117a1](https://github.com/promptfoo/modelaudit/commit/d8117a14b4f8ef3e1a93cb1d48eeba8d8af92677))

## [0.2.32](https://github.com/promptfoo/modelaudit/compare/v0.2.31...v0.2.32) (2026-04-05)

### Bug Fixes

- detect punctuated TensorRT tmp paths ([#867](https://github.com/promptfoo/modelaudit/issues/867)) ([9607530](https://github.com/promptfoo/modelaudit/commit/96075302de2d71b228be97e49698d6a1ad6b35bf))
- fail closed on OpenVINO DOCTYPE parse errors ([#864](https://github.com/promptfoo/modelaudit/issues/864)) ([f5b19c4](https://github.com/promptfoo/modelaudit/commit/f5b19c48c7eab876e29f1f474c555b902fa9b6ce))
- ignore OCI metadata URLs during layer discovery ([#866](https://github.com/promptfoo/modelaudit/issues/866)) ([0b24e3f](https://github.com/promptfoo/modelaudit/commit/0b24e3f7a0e013541bce100b64f1d69558bd807d))
- reduce PMML subprocess extension false positives ([#869](https://github.com/promptfoo/modelaudit/issues/869)) ([5e6f79d](https://github.com/promptfoo/modelaudit/commit/5e6f79dc134267202b5a4b841a8946af865ebd15))
- tolerate bounded CoreML custom block truncation ([#868](https://github.com/promptfoo/modelaudit/issues/868)) ([34df06d](https://github.com/promptfoo/modelaudit/commit/34df06dd2c12b69815a2a15f1273085856bebf64))

## [0.2.31](https://github.com/promptfoo/modelaudit/compare/v0.2.30...v0.2.31) (2026-04-04)

### Bug Fixes

- clean up CodeQL quality findings ([#862](https://github.com/promptfoo/modelaudit/issues/862)) ([5fbcb10](https://github.com/promptfoo/modelaudit/commit/5fbcb101322791831fbf6159bab454231a7f01f0))
- detect long-gap protocol-0 pickle tails ([#844](https://github.com/promptfoo/modelaudit/issues/844)) ([cbc24b2](https://github.com/promptfoo/modelaudit/commit/cbc24b2af187055622b3776b3e49cca0c43ce9b7))
- detect protocol 0/1 pickles with trailing junk ([#827](https://github.com/promptfoo/modelaudit/issues/827)) ([d07869d](https://github.com/promptfoo/modelaudit/commit/d07869dadc80de567db894dd8ceda9de53038a71))
- fail closed on conflicting Keras ZIP config aliases ([#847](https://github.com/promptfoo/modelaudit/issues/847)) ([ab426b8](https://github.com/promptfoo/modelaudit/commit/ab426b8230b1766b4a7678803c90c45256bcdf54))
- harden content-routed .keras ZIP recursive scans ([#828](https://github.com/promptfoo/modelaudit/issues/828)) ([a607df7](https://github.com/promptfoo/modelaudit/commit/a607df7e8f94623c7802ef3af90896e1b4c564cc))
- harden CoreML scanner ([#859](https://github.com/promptfoo/modelaudit/issues/859)) ([50da953](https://github.com/promptfoo/modelaudit/commit/50da95393c6b0be318cb33535e12d16a361663ac))
- harden Flax msgpack stream scanning ([#842](https://github.com/promptfoo/modelaudit/issues/842)) ([34e4595](https://github.com/promptfoo/modelaudit/commit/34e4595b2017f272c951a45c6f89a0fa8997f8d5))
- harden JAX checkpoint scanner heuristics ([#837](https://github.com/promptfoo/modelaudit/issues/837)) ([1042c20](https://github.com/promptfoo/modelaudit/commit/1042c20c48ce09613125967623c715babc7b9da8))
- harden Joblib raw/compressed pickle analysis ([#841](https://github.com/promptfoo/modelaudit/issues/841)) ([9d16470](https://github.com/promptfoo/modelaudit/commit/9d164701345aebef8ad03421ac66cbcca6c61aed))
- harden Keras H5 scanner ([#848](https://github.com/promptfoo/modelaudit/issues/848)) ([aa0ef28](https://github.com/promptfoo/modelaudit/commit/aa0ef2878593e639a5b868a4be2d5de7a6c9c23b))
- harden MAR duplicate-member analysis ([#830](https://github.com/promptfoo/modelaudit/issues/830)) ([8d4e056](https://github.com/promptfoo/modelaudit/commit/8d4e0567f1df15405f429cefe3cd894aada3b712))
- harden NeMo target checks and YAML bounds ([#839](https://github.com/promptfoo/modelaudit/issues/839)) ([63ff67d](https://github.com/promptfoo/modelaudit/commit/63ff67d45aa7d454e63781c71039839c35e74892))
- harden OCI layer scanner ([#856](https://github.com/promptfoo/modelaudit/issues/856)) ([637a4da](https://github.com/promptfoo/modelaudit/commit/637a4daa72047c15598660320f2f12de6a43e627))
- harden ONNX scanner ([#857](https://github.com/promptfoo/modelaudit/issues/857)) ([de304a7](https://github.com/promptfoo/modelaudit/commit/de304a77513abf551e96a1828f57fdfdd11150c2))
- harden OpenVINO scanner ([#852](https://github.com/promptfoo/modelaudit/issues/852)) ([a97b76e](https://github.com/promptfoo/modelaudit/commit/a97b76efc44940d70b6cc0f485485d5c5ff7b550))
- harden PMML scanner ([#860](https://github.com/promptfoo/modelaudit/issues/860)) ([cbcd88a](https://github.com/promptfoo/modelaudit/commit/cbcd88a91cc8b3f9986554b255be366fcae672a8))
- harden post-budget pickle tail scan bounds ([16d6db3](https://github.com/promptfoo/modelaudit/commit/16d6db39a6263bc923415d34f7501765550e3564))
- harden PyTorch binary chunk scanning ([#846](https://github.com/promptfoo/modelaudit/issues/846)) ([930c0bf](https://github.com/promptfoo/modelaudit/commit/930c0bf32b53fbc32252c1b2d98aa1f30716eece))
- harden SevenZip scanner ([#855](https://github.com/promptfoo/modelaudit/issues/855)) ([8d0c362](https://github.com/promptfoo/modelaudit/commit/8d0c362770f4261eefd7461309e7de09b923587d))
- harden skops archive routing, recursion, and scanner reporting ([#829](https://github.com/promptfoo/modelaudit/issues/829)) ([fb13f68](https://github.com/promptfoo/modelaudit/commit/fb13f6880fdf80e2e78f5f3f30d9b31c2cff17a3))
- harden Skops CVE status and card fallback detection ([#843](https://github.com/promptfoo/modelaudit/issues/843)) ([9dd964f](https://github.com/promptfoo/modelaudit/commit/9dd964f0aff86092178578f5b952418a6ec52200))
- harden TAR scanner ([#854](https://github.com/promptfoo/modelaudit/issues/854)) ([219ce54](https://github.com/promptfoo/modelaudit/commit/219ce54446385e87739beacb2b9a8629cde31abb))
- harden TensorFlow MetaGraph scanner ([#850](https://github.com/promptfoo/modelaudit/issues/850)) ([2dacc9d](https://github.com/promptfoo/modelaudit/commit/2dacc9dcf844ff8ecd335ad1604519b07fc95432))
- harden TensorFlow SavedModel scanner ([#849](https://github.com/promptfoo/modelaudit/issues/849)) ([f42b7f2](https://github.com/promptfoo/modelaudit/commit/f42b7f2aa560ff72f495a330870478f9028d4fc3))
- harden TensorRT scanner ([#858](https://github.com/promptfoo/modelaudit/issues/858)) ([c923b55](https://github.com/promptfoo/modelaudit/commit/c923b55df6e8101f40728cbad254d708eea515c5))
- harden TFLite scanner ([#851](https://github.com/promptfoo/modelaudit/issues/851)) ([b1b1060](https://github.com/promptfoo/modelaudit/commit/b1b1060ae746047becec36356c6a3d3c8227c723))
- harden TorchServe MAR handler and manifest analysis ([#840](https://github.com/promptfoo/modelaudit/issues/840)) ([6fc0437](https://github.com/promptfoo/modelaudit/commit/6fc04375fd4709869766418e1873231623458e59))
- harden ZIP scanner ([#853](https://github.com/promptfoo/modelaudit/issues/853)) ([4ccec1a](https://github.com/promptfoo/modelaudit/commit/4ccec1afcd66b2bac3c75f6bd635f34b446090ea))
- reject raw trailers in zlib wrappers ([#838](https://github.com/promptfoo/modelaudit/issues/838)) ([3b15e2e](https://github.com/promptfoo/modelaudit/commit/3b15e2e1d148d1c700c6d5300655b5e4bb388d70))
- scan duplicate PyTorch ZIP members ([#845](https://github.com/promptfoo/modelaudit/issues/845)) ([4f63b22](https://github.com/promptfoo/modelaudit/commit/4f63b2277b8d843411d833d00bcf33615b8fb17b))

### Documentation

- remove Claude-specific commit trailer ([#834](https://github.com/promptfoo/modelaudit/issues/834)) ([d891025](https://github.com/promptfoo/modelaudit/commit/d891025791128245f293057f4849b481806292c7))
- simplify CLAUDE shim ([#835](https://github.com/promptfoo/modelaudit/issues/835)) ([616ee31](https://github.com/promptfoo/modelaudit/commit/616ee318019e188f90ee1d41b2a2aaaee9c9444e))

## [0.2.30](https://github.com/promptfoo/modelaudit/compare/v0.2.29...v0.2.30) (2026-03-30)

### Bug Fixes

- always run binary fallback for parse-failed .bin files ([#814](https://github.com/promptfoo/modelaudit/issues/814)) ([f5f3c90](https://github.com/promptfoo/modelaudit/commit/f5f3c904855bbd0c305690196826453d54502983))
- harden nested pickle detection against padded payloads ([#812](https://github.com/promptfoo/modelaudit/issues/812)) ([c15f53e](https://github.com/promptfoo/modelaudit/commit/c15f53eb8960e2328440b5c300c435d5a53d42d1))
- mark incomplete pickle scans as inconclusive ([#810](https://github.com/promptfoo/modelaudit/issues/810)) ([ade9296](https://github.com/promptfoo/modelaudit/commit/ade9296b6f1c41e8bae1ac6bdbd2fd83d6234c9a))
- normalize archive locations and route .skops ZIPs ([#805](https://github.com/promptfoo/modelaudit/issues/805)) ([f7c8277](https://github.com/promptfoo/modelaudit/commit/f7c8277adaf505655b5414aa1cda4d79a906c955))
- preserve fail-closed pickle fallback semantics ([#817](https://github.com/promptfoo/modelaudit/issues/817)) ([e8a6db7](https://github.com/promptfoo/modelaudit/commit/e8a6db7275aba944666bd668f6ae8e782618bb0f))
- restore post-budget pickle opcode parity ([#811](https://github.com/promptfoo/modelaudit/issues/811)) ([d321309](https://github.com/promptfoo/modelaudit/commit/d32130943ba931eef7b8f85804bde4762410bf39))
- use symbolic STACK_GLOBAL refs for pickle ML context ([#813](https://github.com/promptfoo/modelaudit/issues/813)) ([eb48c52](https://github.com/promptfoo/modelaudit/commit/eb48c52ee7522bccaf1da0d1f274ce3f33f1cb23))
- **utils:** recurse into cloud directories with size metadata ([#819](https://github.com/promptfoo/modelaudit/issues/819)) ([2d9852d](https://github.com/promptfoo/modelaudit/commit/2d9852deaaab4f6002404c197fd22231a9c9e69d))

## [0.2.29](https://github.com/promptfoo/modelaudit/compare/v0.2.28...v0.2.29) (2026-03-29)

### Features

- **cli:** add --no-whitelist and --strict flags for CI pipelines ([636b813](https://github.com/promptfoo/modelaudit/commit/636b813b607cec13af5bdb8fecc1ba2461828938))
- detect pickle expansion attack heuristics ([8e074fd](https://github.com/promptfoo/modelaudit/commit/8e074fda38280716bd6c09aba718b63486d357e2))
- **whitelist:** warn when HuggingFace whitelist snapshot is stale ([5a60871](https://github.com/promptfoo/modelaudit/commit/5a60871c21c9df18d26674c2c46222fbb98d318f))

### Bug Fixes

- add guarded CRC fallback for PyTorch ZIP scanning ([5db1e71](https://github.com/promptfoo/modelaudit/commit/5db1e71927d97c8c6c3b3ed41ec5d404fc41e2a3))
- **cache:** harden invalidation and skip operational failures ([6492598](https://github.com/promptfoo/modelaudit/commit/649259821adcbd30c9c1cf40722d0ac591223a2d))
- **cli:** propagate cache settings to registry downloads ([d6cf508](https://github.com/promptfoo/modelaudit/commit/d6cf508d7f5046757beb590273996dee70ea1365))
- **core:** count stream scans in files_scanned ([#749](https://github.com/promptfoo/modelaudit/issues/749)) ([50326bb](https://github.com/promptfoo/modelaudit/commit/50326bbada68a6dacbc82e0f0e8929156fcebfa1))
- **core:** route misnamed archives by trusted file structure ([cad90c3](https://github.com/promptfoo/modelaudit/commit/cad90c3fb2ebbfacee5c1113eefb71c89f8c04a6))
- **deps:** include py7zr in all extras ([#759](https://github.com/promptfoo/modelaudit/issues/759)) ([16cfae1](https://github.com/promptfoo/modelaudit/commit/16cfae1d805e7eaae082f743f5f69bfb2d32775b))
- **detection:** tighten safetensors magic detection to prevent misrouting ([109bca2](https://github.com/promptfoo/modelaudit/commit/109bca24440898bb954ae66eac5c054eca705afc))
- fail closed on pickle unknown opcode parse errors ([#747](https://github.com/promptfoo/modelaudit/issues/747)) ([a63979a](https://github.com/promptfoo/modelaudit/commit/a63979a70c63b22d8cd6993fd4e6f155d139a03c))
- **filtering:** preserve disguised model files during directory scans ([27058f5](https://github.com/promptfoo/modelaudit/commit/27058f5fd35ca2d1ec665385236ed27b06cc6b54))
- generate release sbom from uv lock ([#733](https://github.com/promptfoo/modelaudit/issues/733)) ([a1019a8](https://github.com/promptfoo/modelaudit/commit/a1019a8ac79652f9395e29c15e06d39cd9b18e07))
- harden pickle setitem target detection ([#756](https://github.com/promptfoo/modelaudit/issues/756)) ([877669c](https://github.com/promptfoo/modelaudit/commit/877669cf5a3c036abfc5f730200324ec3d0d9fdd))
- **huggingface:** fail closed on listing errors and timeouts ([f22ebbe](https://github.com/promptfoo/modelaudit/commit/f22ebbe894b80fb6f6d680d86a908b6509f48fad))
- **jfrog:** fail closed on partial folder downloads ([14e2ddd](https://github.com/promptfoo/modelaudit/commit/14e2ddd02fe19f74efc0ca5c3269da26c514e7d1))
- keep json stdout clean for skipped files ([#768](https://github.com/promptfoo/modelaudit/issues/768)) ([0857b98](https://github.com/promptfoo/modelaudit/commit/0857b98da7c331d45579777e2e0d1f45a7a9bec2))
- **keras-zip:** harden documentation padding bypass for CVE-2025-9906 ([6e73043](https://github.com/promptfoo/modelaudit/commit/6e73043cb5b0c5b346c14be92049010ca345f4dc))
- **keras:** anchor safe Lambda pattern regexes to prevent code injection bypass ([73fa571](https://github.com/promptfoo/modelaudit/commit/73fa571a172129602bf8637ef1ba601eb3de22d8))
- **keras:** prevent spoofed built-in registered_name from hiding non-allowlisted modules ([#736](https://github.com/promptfoo/modelaudit/issues/736)) ([6d8350e](https://github.com/promptfoo/modelaudit/commit/6d8350e1a9583c0d53931a6a465e6f8b9dea1d44))
- **large-files:** fail closed without bounded scanner coverage ([a2317eb](https://github.com/promptfoo/modelaudit/commit/a2317eb1ab98c16a29eb689282c32c61fbcafed0))
- make pickle operational errors explicit ([2d75778](https://github.com/promptfoo/modelaudit/commit/2d75778ba0f39601bae8adf18d7a8e3f5f79b345))
- **manifest:** trust regional S3 manifest URLs ([#763](https://github.com/promptfoo/modelaudit/issues/763)) ([f43af54](https://github.com/promptfoo/modelaudit/commit/f43af548a88c953a4c753b74bdad08d199a7fc5f))
- **mar:** analyze all Python files in TorchServe MAR archives ([dd2cf32](https://github.com/promptfoo/modelaudit/commit/dd2cf3220c42ecc1ea487c3e38c627d43633006a))
- **mar:** analyze requirements.txt for supply chain attacks ([5365583](https://github.com/promptfoo/modelaudit/commit/536558314b090fc9d7d58db027e6ef9361743ab7))
- **metadata:** harden metadata scanner userinfo URLs ([#767](https://github.com/promptfoo/modelaudit/issues/767)) ([07bf5a5](https://github.com/promptfoo/modelaudit/commit/07bf5a5d9906edd9d7bef9901e38a9812e2385e3))
- normalize streamed source path reporting ([#765](https://github.com/promptfoo/modelaudit/issues/765)) ([09431e0](https://github.com/promptfoo/modelaudit/commit/09431e0fb6aace491587b0fd221ee7e456b2f095))
- **onnx:** add ai.onnx.ml to standard domain allowlist ([c94f804](https://github.com/promptfoo/modelaudit/commit/c94f804c3d889fde1f20224d1e178dd580228f96))
- **pickle:** add budget-independent global/import byte scanner for large files ([512dd18](https://github.com/promptfoo/modelaudit/commit/512dd18ae43d0306c0f59b115af477ced262a74a))
- **pickle:** add catch-all for unhandled opcodes in stack simulator ([445b204](https://github.com/promptfoo/modelaudit/commit/445b204e98564267312ced85ea5f620d7f78dfd4))
- **pickle:** allow uppercase module segments in import checks ([#757](https://github.com/promptfoo/modelaudit/issues/757)) ([c1aeb55](https://github.com/promptfoo/modelaudit/commit/c1aeb55eec9adc67e29ac66973f78ab9b6eddc38))
- **pickle:** detect nested pickle BINBYTES8 and BYTEARRAY8 payloads ([#754](https://github.com/promptfoo/modelaudit/issues/754)) ([814c7f2](https://github.com/promptfoo/modelaudit/commit/814c7f2216556e687f256dbbddcd7ac77c11d011))
- **pickle:** harden blocklist — copyreg, \_pickle.Unpickler, functools.reduce ([fe04d9a](https://github.com/promptfoo/modelaudit/commit/fe04d9a077beb3b2659944e30e464103cb831701))
- **pickle:** surface large-file raw pattern coverage limits ([#769](https://github.com/promptfoo/modelaudit/issues/769)) ([d9904f2](https://github.com/promptfoo/modelaudit/commit/d9904f2551158b88ec80251d98553e64d82b627c))
- **pickle:** track BUILD opcode **setstate** exploitation ([7e8c370](https://github.com/promptfoo/modelaudit/commit/7e8c370df527c4b204f7357c375b2b1704fafa4a))
- **pickle:** treat scan timeouts as unsuccessful without regressing tail scans ([075adcd](https://github.com/promptfoo/modelaudit/commit/075adcd0d13058b66d784b3f6a55ebc8424bb014))
- preserve exit code 1 for zero-file findings ([#764](https://github.com/promptfoo/modelaudit/issues/764)) ([34d25e7](https://github.com/promptfoo/modelaudit/commit/34d25e7952c893b5aa688583511bcb8dd87a9f5a))
- preserve scanner execution for chunked large files ([#745](https://github.com/promptfoo/modelaudit/issues/745)) ([8d93f1d](https://github.com/promptfoo/modelaudit/commit/8d93f1d85c2c13fffc93a71629a5fc718468c1cc))
- preserve validated PE detections in pickle scans ([#746](https://github.com/promptfoo/modelaudit/issues/746)) ([017202c](https://github.com/promptfoo/modelaudit/commit/017202cc74839fc9007e7a11576a71fc63a06d98))
- prevent ExecuTorch polyglot ZIP bypass ([#743](https://github.com/promptfoo/modelaudit/issues/743)) ([e06d0e8](https://github.com/promptfoo/modelaudit/commit/e06d0e84ecd2ae878b2e78043f492ce3b2f40a67))
- route zip-backed pytorch containers in pickle scanner ([0390a00](https://github.com/promptfoo/modelaudit/commit/0390a00534867849d4b842a0c457c756a23e1289))
- **routing:** complete format_to_scanner primary routing map ([de69f71](https://github.com/promptfoo/modelaudit/commit/de69f71d891f9bddcc322e4c02e9b663559879cf))
- **safetensors:** add missing BF16/BOOL/FP8 dtypes for size validation ([f2f2574](https://github.com/promptfoo/modelaudit/commit/f2f257489cce06ad87277e3344200e1dd3f41150))
- **safetensors:** apply MAX_HEADER_BYTES limit in scan() to prevent DoS ([7a847a7](https://github.com/promptfoo/modelaudit/commit/7a847a7a309f41f1bf49feb7b6ce6fdb8ac2468c))
- **savedmodel:** scan assets/ directory for executable content ([04d2a0c](https://github.com/promptfoo/modelaudit/commit/04d2a0c358d297316664ce290fa612be0535d9ab))
- scan padded follow-on pickle streams ([#755](https://github.com/promptfoo/modelaudit/issues/755)) ([8727d03](https://github.com/promptfoo/modelaudit/commit/8727d03204bf903158164d2fa430c8c36e36015c))
- **security:** block streamed symlink traversal outside scan roots ([#751](https://github.com/promptfoo/modelaudit/issues/751)) ([aee6656](https://github.com/promptfoo/modelaudit/commit/aee66568021ca205372de27ef2ecfcae4929d070))
- **security:** bound embedded .keras weight extraction to prevent zip-bomb DoS ([#737](https://github.com/promptfoo/modelaudit/issues/737)) ([1cc0e46](https://github.com/promptfoo/modelaudit/commit/1cc0e4624b80766ec127c55f960405ab58a59cb6))
- **security:** bound MAR fallback python handler reads ([#735](https://github.com/promptfoo/modelaudit/issues/735)) ([88e42b9](https://github.com/promptfoo/modelaudit/commit/88e42b97b4ab30b07c87f3ac04978b5445aead9a))
- **security:** harden manifest URL trust checks and timeout handling ([#760](https://github.com/promptfoo/modelaudit/issues/760)) ([9ccc5f3](https://github.com/promptfoo/modelaudit/commit/9ccc5f36793b756b4a314c69adb33d939123232e))
- **security:** preserve scannable artifacts in directory filtering ([#758](https://github.com/promptfoo/modelaudit/issues/758)) ([7666930](https://github.com/promptfoo/modelaudit/commit/7666930fcdf357fcd9d8c905becd7985a1b4655f))
- **security:** preserve shared depth across nested archive types ([#753](https://github.com/promptfoo/modelaudit/issues/753)) ([607b506](https://github.com/promptfoo/modelaudit/commit/607b5060422a9848ebdea11c6e239a932c532a23))
- **security:** recurse into extensionless nested ZIP members ([#752](https://github.com/promptfoo/modelaudit/issues/752)) ([a2dfea9](https://github.com/promptfoo/modelaudit/commit/a2dfea9b5dd24994c8624c9db865db219f1587f4))
- **security:** recurse into nested sevenzip archives by content ([#761](https://github.com/promptfoo/modelaudit/issues/761)) ([3b0e3dc](https://github.com/promptfoo/modelaudit/commit/3b0e3dc0b6915ef2cd7ffaa4d41a6eb54ef475b3))
- **security:** require explicit HuggingFace provenance for whitelist downgrades ([#750](https://github.com/promptfoo/modelaudit/issues/750)) ([582e361](https://github.com/promptfoo/modelaudit/commit/582e36198bd30699bce2ebd1bbab73ad6e3504d9))
- **security:** route nested sevenzip members through core scanning ([#762](https://github.com/promptfoo/modelaudit/issues/762)) ([92ffdf7](https://github.com/promptfoo/modelaudit/commit/92ffdf7ca6bc30972e3b136470e92c2e8c8fbc63))
- **sevenzip:** recurse into misnamed nested archives ([2cc5423](https://github.com/promptfoo/modelaudit/commit/2cc5423764749344e6ce6108d6ac2943bc002dcd))
- **streaming:** avoid materializing file iterators ([7a9ae37](https://github.com/promptfoo/modelaudit/commit/7a9ae3741f3c8ab90fdd47c9101e8bf17179a086))
- **tflite:** stop after excessive subgraph counts ([64b08fa](https://github.com/promptfoo/modelaudit/commit/64b08fa3501ed7321c08887a6bee5c4914246e69))
- **whitelist:** preserve explicit HF download provenance ([#766](https://github.com/promptfoo/modelaudit/issues/766)) ([7e187cb](https://github.com/promptfoo/modelaudit/commit/7e187cb0bd96350c34b2e430a20be6a48ca7fd27))

### Documentation

- **agents:** tighten validation and routing guidance ([335b656](https://github.com/promptfoo/modelaudit/commit/335b65679de6c98d4040d3ea9e6a4fd025ac3f45))
- normalize unreleased changelog section ([#741](https://github.com/promptfoo/modelaudit/issues/741)) ([5e66490](https://github.com/promptfoo/modelaudit/commit/5e664901d4448871715685833a91cfb339d632d7))

## [0.2.28](https://github.com/promptfoo/modelaudit/compare/v0.2.27...v0.2.28) (2026-03-20)

### Features

- add rule codes to all security checks ([#255](https://github.com/promptfoo/modelaudit/issues/255)) ([330e7df](https://github.com/promptfoo/modelaudit/commit/330e7df66407de9c8717d2c1d2ae33075c195d8b))
- **keras:** detect StringLookup external vocabulary paths ([#727](https://github.com/promptfoo/modelaudit/issues/727)) ([20e9852](https://github.com/promptfoo/modelaudit/commit/20e9852f581ff3822d01ba0cf14465e3b9ec96c5))
- **security:** detect Keras HDF5 external weight references ([#729](https://github.com/promptfoo/modelaudit/issues/729)) ([6db8e27](https://github.com/promptfoo/modelaudit/commit/6db8e27fc314c0d6873d6991dbb1015a36b921ea))

### Bug Fixes

- accept valid ExecuTorch FlatBuffers binaries ([93caa97](https://github.com/promptfoo/modelaudit/commit/93caa97d5fa8eaea0afcfdc6823cb37a799f8a6f))
- add torch and numpy helper primitive coverage ([#706](https://github.com/promptfoo/modelaudit/issues/706)) ([b0a6a11](https://github.com/promptfoo/modelaudit/commit/b0a6a11b4d392e17214673362d218f1a44ac1396))
- block dill recursive loader globals ([#695](https://github.com/promptfoo/modelaudit/issues/695)) ([0d88a4b](https://github.com/promptfoo/modelaudit/commit/0d88a4b8b2a7727297a5d742b27816b5599b7a28))
- block legacy httplib pickle aliases ([#703](https://github.com/promptfoo/modelaudit/issues/703)) ([24b789a](https://github.com/promptfoo/modelaudit/commit/24b789a5a4c6ead716933171730f26a6abd118eb))
- bound advanced pickle global extraction ([#700](https://github.com/promptfoo/modelaudit/issues/700)) ([d9fe283](https://github.com/promptfoo/modelaudit/commit/d9fe2834d3518ab412d05a52e5d191dcf6028df7))
- bound skops zip entry reads and enforce uncompressed size limit ([#702](https://github.com/promptfoo/modelaudit/issues/702)) ([a91577d](https://github.com/promptfoo/modelaudit/commit/a91577d49fbe943c2e2e108deec06e63938bb499))
- bound XZ decompression memory in r_serialized scanner ([26d5b44](https://github.com/promptfoo/modelaudit/commit/26d5b446e5de9a8726e21edb2d9e8f37898e0cf1))
- bound zlib wrapper decompression output ([#681](https://github.com/promptfoo/modelaudit/issues/681)) ([8bb9cc2](https://github.com/promptfoo/modelaudit/commit/8bb9cc2cc88faa34108d9d273237d40b53bf9e5f))
- **ci:** reorder provenance job steps to prevent SBOM generation failure ([#646](https://github.com/promptfoo/modelaudit/issues/646)) ([d4ab381](https://github.com/promptfoo/modelaudit/commit/d4ab38162ed82f1aa13b1c8cef6892c764b386a8))
- **deps:** move optional onnx extra to 1.21.0rc3 for CVE-2026-28500 mitigation ([#726](https://github.com/promptfoo/modelaudit/issues/726)) ([01b5f4f](https://github.com/promptfoo/modelaudit/commit/01b5f4fee5945755bc512185755cc159e5a2af42))
- **deps:** update dependency numpy to &gt;=2.4.3,&lt;2.5 ([#669](https://github.com/promptfoo/modelaudit/issues/669)) ([9d81218](https://github.com/promptfoo/modelaudit/commit/9d81218716d1f5414d11518bffe016aa6763b4ca))
- detect pickle proto structural tampering ([#697](https://github.com/promptfoo/modelaudit/issues/697)) ([0a8a737](https://github.com/promptfoo/modelaudit/commit/0a8a737af280d4e085e2945c190e5f4012ad17bc))
- detect risky import-only pickle ML surfaces ([#696](https://github.com/promptfoo/modelaudit/issues/696)) ([a272307](https://github.com/promptfoo/modelaudit/commit/a272307ad73b8a2e508d73dcab5eaaaed21a38af))
- enforce decompression limits for compressed tar wrappers ([841cc5e](https://github.com/promptfoo/modelaudit/commit/841cc5efaa95d762e02f8ec761e2d47bb813236c))
- expand dangerous pickle primitive coverage ([#705](https://github.com/promptfoo/modelaudit/issues/705)) ([40e45ac](https://github.com/promptfoo/modelaudit/commit/40e45acbdfabe4fb68ecb4a70b858635dd20aa73))
- fail closed on malformed STACK_GLOBAL operands ([#704](https://github.com/promptfoo/modelaudit/issues/704)) ([9a1b9a1](https://github.com/promptfoo/modelaudit/commit/9a1b9a1b2dd899d8d510e9ec6bcd45cc3144a7d3))
- handle Windows backslashes in XGBoost subprocess loader ([#656](https://github.com/promptfoo/modelaudit/issues/656)) ([ba30b81](https://github.com/promptfoo/modelaudit/commit/ba30b8111f0f31e4b235eb250120d9875cf522f5))
- harden archive path sanitization ([#666](https://github.com/promptfoo/modelaudit/issues/666)) ([9d77d50](https://github.com/promptfoo/modelaudit/commit/9d77d50f4bc3b1ddc3d9f686edfbe04994481a82))
- harden cloud download async/cache safety and cleanup ([#655](https://github.com/promptfoo/modelaudit/issues/655)) ([e14ea61](https://github.com/promptfoo/modelaudit/commit/e14ea61ce9a97dabe8992faa3b6f1b9a268ed757))
- harden import-only pickle global detection ([#691](https://github.com/promptfoo/modelaudit/issues/691)) ([d27d90d](https://github.com/promptfoo/modelaudit/commit/d27d90da844fe79ab8b2fa107440bf6f188fcd44))
- harden keras custom object detection ([#694](https://github.com/promptfoo/modelaudit/issues/694)) ([7651298](https://github.com/promptfoo/modelaudit/commit/765129807f51b8338e2d5cf8a23c94ae90a04dca))
- harden rule config parsing and debug path privacy ([#648](https://github.com/promptfoo/modelaudit/issues/648)) ([a073187](https://github.com/promptfoo/modelaudit/commit/a073187c9d84b57b6422f8ec0b00fc9ecf5e4080))
- harden shared config writes and archive path sanitization ([#660](https://github.com/promptfoo/modelaudit/issues/660)) ([60de400](https://github.com/promptfoo/modelaudit/commit/60de400f6eaefa7dfc5cced95def8a731a5a643e))
- harden xgboost subprocess import isolation ([#701](https://github.com/promptfoo/modelaudit/issues/701)) ([2df2d78](https://github.com/promptfoo/modelaudit/commit/2df2d78a6c61d79d39ce8a7148a63a0b9aa2b624))
- include streamed artifacts in SBOM output for --stream scans ([#672](https://github.com/promptfoo/modelaudit/issues/672)) ([48d8d54](https://github.com/promptfoo/modelaudit/commit/48d8d540bfacd4e67409cdc24083320c937be790))
- keras attack-vector fixes for coverage gaps in h5 and keras zip scanning ([#689](https://github.com/promptfoo/modelaudit/issues/689)) ([863c884](https://github.com/promptfoo/modelaudit/commit/863c8849f5c4baa654035a0f1df518d984d41624))
- **keras:** derive safe layer inventory from exports ([#718](https://github.com/promptfoo/modelaudit/issues/718)) ([9b8d143](https://github.com/promptfoo/modelaudit/commit/9b8d143aca68b92be800de01899c8f22351717d2))
- mark flaky timing test as performance to skip in CI ([#670](https://github.com/promptfoo/modelaudit/issues/670)) ([9c47f7e](https://github.com/promptfoo/modelaudit/commit/9c47f7eb3a84bb4bbe7d3bce94c0ba1c1330bace))
- **numpy:** downgrade benign object-dtype CVE attribution to info ([#723](https://github.com/promptfoo/modelaudit/issues/723)) ([b7cc190](https://github.com/promptfoo/modelaudit/commit/b7cc190f43097eacd0521241229dc8e2aaeb8cd3))
- preserve duplicate paths with spaces ([#690](https://github.com/promptfoo/modelaudit/issues/690)) ([ea7c6d9](https://github.com/promptfoo/modelaudit/commit/ea7c6d98c4edea8c2bb14216951c8a61d8f46619))
- preserve Hugging Face artifacts in SBOM output ([#673](https://github.com/promptfoo/modelaudit/issues/673)) ([49c7eca](https://github.com/promptfoo/modelaudit/commit/49c7ecadc83f125d04ac2c80151c6d04d4ed77db))
- preserve rule codes through scan aggregation ([#650](https://github.com/promptfoo/modelaudit/issues/650)) ([d71a219](https://github.com/promptfoo/modelaudit/commit/d71a219d02ec1e82302efa5bd5990707e7d10231))
- prevent jfrog folder download path traversal ([#679](https://github.com/promptfoo/modelaudit/issues/679)) ([6f226a4](https://github.com/promptfoo/modelaudit/commit/6f226a419e41a41a7d091d7c39cd07b0c8d21010))
- prevent unbounded tensor proto allocations in TF weight extraction ([#685](https://github.com/promptfoo/modelaudit/issues/685)) ([ae2b01c](https://github.com/promptfoo/modelaudit/commit/ae2b01cd6f761c907116099b8d3e2d75b9306c8e))
- recurse into NumPy object pickle payloads ([9893c0c](https://github.com/promptfoo/modelaudit/commit/9893c0c592e4305970544e38b3f7f02af3ab3edd))
- reduce Keras ZIP custom-object false positives ([#716](https://github.com/promptfoo/modelaudit/issues/716)) ([165b238](https://github.com/promptfoo/modelaudit/commit/165b238625c54432ba54f86fafc32743ea903a85))
- refresh telemetry client state ([#658](https://github.com/promptfoo/modelaudit/issues/658)) ([7b6ea2f](https://github.com/promptfoo/modelaudit/commit/7b6ea2f3a90749ec8e21b2d47b1d0b2e644502d4))
- reject absolute OCI layer references ([#659](https://github.com/promptfoo/modelaudit/issues/659)) ([722131a](https://github.com/promptfoo/modelaudit/commit/722131a554e1e149c1a996a43acdafbb0fce66f1))
- remove pickle hasattr allowlist entries ([#692](https://github.com/promptfoo/modelaudit/issues/692)) ([4d64cc8](https://github.com/promptfoo/modelaudit/commit/4d64cc80da940ccb9deb6f1d9f716010eba981e9))
- resolve bare torchserve handler modules ([#664](https://github.com/promptfoo/modelaudit/issues/664)) ([3ae3535](https://github.com/promptfoo/modelaudit/commit/3ae3535b0b69408b939b7e9e2586823949fba56b))
- restore raw telemetry fields and harden model_name extraction ([#649](https://github.com/promptfoo/modelaudit/issues/649)) ([275f087](https://github.com/promptfoo/modelaudit/commit/275f087eb28860b88b8494fa11fcea9472121d9e))
- restrict trusted jfrog hosts for auth ([#661](https://github.com/promptfoo/modelaudit/issues/661)) ([d959a0d](https://github.com/promptfoo/modelaudit/commit/d959a0d49f0a463ec4ea8165a8e434c89c4222b8))
- route compound tar wrappers to tar scanner ([#707](https://github.com/promptfoo/modelaudit/issues/707)) ([79c0772](https://github.com/promptfoo/modelaudit/commit/79c0772cd87ec92c867a0208db66c4d82650baf7))
- route oci layer members via extracted paths ([#663](https://github.com/promptfoo/modelaudit/issues/663)) ([1395af0](https://github.com/promptfoo/modelaudit/commit/1395af091d04b206f7253d540f176df5f5f210c0))
- scan TensorFlow SavedModel function definitions for dangerous ops ([#677](https://github.com/promptfoo/modelaudit/issues/677)) ([31f4715](https://github.com/promptfoo/modelaudit/commit/31f471514426196c4ca47cf4b2b82d73680b6b07))
- **security:** avoid torch import-hijack in PyTorch ZIP CVE checks ([#728](https://github.com/promptfoo/modelaudit/issues/728)) ([badd611](https://github.com/promptfoo/modelaudit/commit/badd61167833cd19fbc85a7688c958ec7d5d3e2f))
- **security:** bound pickle metadata reads in metadata extraction ([f1d0698](https://github.com/promptfoo/modelaudit/commit/f1d0698f582158f6bb8026e3e1fefb6699fb7f9a))
- **security:** detect nested kwargs URLs in CVE-2025-8747 check ([#682](https://github.com/promptfoo/modelaudit/issues/682)) ([9431fae](https://github.com/promptfoo/modelaudit/commit/9431fae04fa6341f7dade9a454f8dce8bbf640d2))
- **security:** reduce benign pickle scanner noise ([#724](https://github.com/promptfoo/modelaudit/issues/724)) ([237db31](https://github.com/promptfoo/modelaudit/commit/237db316787d672b30674be198160443ec3d8d9b))
- **security:** require explicit trust for local scan config ([#714](https://github.com/promptfoo/modelaudit/issues/714)) ([25c6936](https://github.com/promptfoo/modelaudit/commit/25c693617d906fbead1b7513618aa47c3b461f7e))
- **security:** restore ZIP fallback scanning for invalid .mar archives ([#711](https://github.com/promptfoo/modelaudit/issues/711)) ([55de730](https://github.com/promptfoo/modelaudit/commit/55de730c16c0acd09cf1faa788685f792c94d00a))
- **security:** use conservative PyTorch version selection for CVE checks ([#684](https://github.com/promptfoo/modelaudit/issues/684)) ([ef5c5e6](https://github.com/promptfoo/modelaudit/commit/ef5c5e639218c4d67de3898b710a4e041f3032ea))
- stop double-scanning PyTorch ZIP archives ([e4d36d4](https://github.com/promptfoo/modelaudit/commit/e4d36d49f5190e5a5096f9074fc362d1c363b8e3))
- stop importing dotenv in jfrog helper ([#662](https://github.com/promptfoo/modelaudit/issues/662)) ([d20fda3](https://github.com/promptfoo/modelaudit/commit/d20fda315a8e05106d25d212d026b2b602b4a586))
- stop suppressing mixed-case pickle modules ([18cdd31](https://github.com/promptfoo/modelaudit/commit/18cdd31d824383ea70121fa01e40fd8aa2fd2563))
- stream tar member extraction during scan ([#665](https://github.com/promptfoo/modelaudit/issues/665)) ([3de3048](https://github.com/promptfoo/modelaudit/commit/3de30487328738b2d8c62f203576d52b3c20409a))
- **telemetry:** preserve model refs while stripping secrets ([#717](https://github.com/promptfoo/modelaudit/issues/717)) ([d19d6fd](https://github.com/promptfoo/modelaudit/commit/d19d6fd0e95c8b62dbe53b75961987ad129a5b11))
- tighten dill MemoryError downgrade gating ([5eefa15](https://github.com/promptfoo/modelaudit/commit/5eefa15dad4e0b407c235da2eed3278c1f056bf1))
- tighten llamafile runtime allowlist matching ([#683](https://github.com/promptfoo/modelaudit/issues/683)) ([8592a80](https://github.com/promptfoo/modelaudit/commit/8592a8075d9633bbbf6e32da5f5f9a250fe0479a))
- use major GitHub Action refs ([#680](https://github.com/promptfoo/modelaudit/issues/680)) ([7965314](https://github.com/promptfoo/modelaudit/commit/7965314d2d0533795bd403fd32b591a2cb00a77a))

## [0.2.27](https://github.com/promptfoo/modelaudit/compare/v0.2.26...v0.2.27) (2026-03-05)

### Features

- add CatBoost .cbm scanner support ([#627](https://github.com/promptfoo/modelaudit/issues/627)) ([9138066](https://github.com/promptfoo/modelaudit/commit/9138066a94000d9d0ac4c23a733686c9794c3d42))
- add CNTK scanner support ([#629](https://github.com/promptfoo/modelaudit/issues/629)) ([74a60b9](https://github.com/promptfoo/modelaudit/commit/74a60b9a91cf536042f4564a2f22673bee45d410))
- add CoreML .mlmodel scanner support ([#635](https://github.com/promptfoo/modelaudit/issues/635)) ([4e24291](https://github.com/promptfoo/modelaudit/commit/4e24291bbe5b981b9af80de339de3e09a18b32d4))
- add llamafile executable scanner support ([#634](https://github.com/promptfoo/modelaudit/issues/634)) ([8d2c37d](https://github.com/promptfoo/modelaudit/commit/8d2c37d5c18673f21589cdbbe326594a6df0e02c))
- add Model Metadata Extractor feature ([#383](https://github.com/promptfoo/modelaudit/issues/383)) ([ff66f33](https://github.com/promptfoo/modelaudit/commit/ff66f339639aa72b1731879f9c2de94f74e4d6a7))
- add native LightGBM scanner support ([#633](https://github.com/promptfoo/modelaudit/issues/633)) ([d3aca64](https://github.com/promptfoo/modelaudit/commit/d3aca64f2203e5933a490f3be806c208e0e8c284))
- add R serialized scanner support ([#628](https://github.com/promptfoo/modelaudit/issues/628)) ([e27667c](https://github.com/promptfoo/modelaudit/commit/e27667c1a93c8d7fb91e8c02e8d4e0ead8ee2984))
- add RKNN scanner support ([#631](https://github.com/promptfoo/modelaudit/issues/631)) ([f1bbfb7](https://github.com/promptfoo/modelaudit/commit/f1bbfb76741b438834b93332315bf2b2d87e36a1))
- add standalone compressed wrapper scanner ([#630](https://github.com/promptfoo/modelaudit/issues/630)) ([c5f0dba](https://github.com/promptfoo/modelaudit/commit/c5f0dba48fe443974d708109969db17c7400d8e0))
- add TensorFlow MetaGraph scanner support ([#637](https://github.com/promptfoo/modelaudit/issues/637)) ([7c3c25d](https://github.com/promptfoo/modelaudit/commit/7c3c25d671d60147d05e58d1864db0deeab85461))
- add Torch7 scanner support ([#632](https://github.com/promptfoo/modelaudit/issues/632)) ([2e6f2c4](https://github.com/promptfoo/modelaudit/commit/2e6f2c4d5d25e83ce7887ff99a850d4152b2aacd))
- **security:** add CVE-2019-6446 attribution for NumPy object dtype RCE ([#610](https://github.com/promptfoo/modelaudit/issues/610)) ([5d707b5](https://github.com/promptfoo/modelaudit/commit/5d707b5968995eec50fb6ca9896cab6acae0500d))
- **security:** add CVE-2022-25882 attribution to ONNX external_data path traversal ([#606](https://github.com/promptfoo/modelaudit/issues/606)) ([4d69e83](https://github.com/promptfoo/modelaudit/commit/4d69e83623a1b057c9bf3b3ad2eb2cec49e55a87))
- **security:** add CVE-2024-3660 Lambda code injection attribution ([#604](https://github.com/promptfoo/modelaudit/issues/604)) ([60ca40f](https://github.com/promptfoo/modelaudit/commit/60ca40fd84cb92f9269d7835f80f4f5467f0c557))
- **security:** add NeMo scanner for CVE-2025-23304 Hydra _target_ injection ([#609](https://github.com/promptfoo/modelaudit/issues/609)) ([6d2dee3](https://github.com/promptfoo/modelaudit/commit/6d2dee3918dd64c7650052e9ff157e410969b519))
- **security:** detect 3 PyTorch CVEs (JIT eval, RPC injection, RemoteModule RCE) ([#611](https://github.com/promptfoo/modelaudit/issues/611)) ([98f2af6](https://github.com/promptfoo/modelaudit/commit/98f2af6d68ea50ca9b0c11591974e1fb43215bf6))
- **security:** detect 4 PyTorch CVEs via static scanning ([#595](https://github.com/promptfoo/modelaudit/issues/595)) ([024f583](https://github.com/promptfoo/modelaudit/commit/024f583dad37cdf054a3fa6c5846bc892346fea2))
- **security:** detect CVE-2024-27318 ONNX nested path traversal bypass ([#607](https://github.com/promptfoo/modelaudit/issues/607)) ([fe8837c](https://github.com/promptfoo/modelaudit/commit/fe8837c1e49a0fd8fb8d5c33b181b14900c2168e))
- **security:** detect CVE-2025-10155 pickle protocol 0/1 bypass via .bin extension ([#605](https://github.com/promptfoo/modelaudit/issues/605)) ([88a5901](https://github.com/promptfoo/modelaudit/commit/88a59017dc64c104c783bf897f8dffcc332ad1a8))
- **security:** detect CVE-2025-1550 Keras safe_mode bypass ([#599](https://github.com/promptfoo/modelaudit/issues/599)) ([432c383](https://github.com/promptfoo/modelaudit/commit/432c38314e40e6212d6f5d69413553fb827a11ee))
- **security:** detect CVE-2025-1716 pickle bypass via pip.main() ([#598](https://github.com/promptfoo/modelaudit/issues/598)) ([2f2ae20](https://github.com/promptfoo/modelaudit/commit/2f2ae2041657f6755af9e1ceea81892d68d87255))
- **security:** detect CVE-2025-49655 TorchModuleWrapper RCE ([#600](https://github.com/promptfoo/modelaudit/issues/600)) ([0c12d2d](https://github.com/promptfoo/modelaudit/commit/0c12d2dd47470104b4dcf43839ea2006d8b28d0a))
- **security:** detect CVE-2025-51480 ONNX save_external_data file overwrite ([#608](https://github.com/promptfoo/modelaudit/issues/608)) ([fe04271](https://github.com/promptfoo/modelaudit/commit/fe0427100aab3fb1377a660c7146e5a03a9dea35))
- **security:** detect CVE-2025-8747 get_file gadget bypass ([#602](https://github.com/promptfoo/modelaudit/issues/602)) ([16308d0](https://github.com/promptfoo/modelaudit/commit/16308d02745913ce15bd6d2347a56b996be3d0cf))
- **security:** detect CVE-2025-9905 H5 safe_mode bypass ([#603](https://github.com/promptfoo/modelaudit/issues/603)) ([1676693](https://github.com/promptfoo/modelaudit/commit/16766932ac7ef6dd4f1aa9bba31c14052650a5a4))
- **security:** detect CVE-2025-9906 Keras enable_unsafe_deserialization config bypass ([#601](https://github.com/promptfoo/modelaudit/issues/601)) ([b493806](https://github.com/promptfoo/modelaudit/commit/b493806550e39d5e90def4f59613ac2cf9030c3c))

### Bug Fixes

- block joblib.load pickle trampoline ([#626](https://github.com/promptfoo/modelaudit/issues/626)) ([966c223](https://github.com/promptfoo/modelaudit/commit/966c2233afb9c5b677640e2e301ff9902d48ad0b))
- **ci:** resolve 4 release pipeline failures ([#572](https://github.com/promptfoo/modelaudit/issues/572)) ([7e2e7ed](https://github.com/promptfoo/modelaudit/commit/7e2e7edf30ba8ad1959a98293241c8a79568bf18))
- **ci:** resolve Ruff failures on main ([#621](https://github.com/promptfoo/modelaudit/issues/621)) ([bd186f0](https://github.com/promptfoo/modelaudit/commit/bd186f0fbca43c12a3ecd38a9824908f3ff6da0c))
- **cli:** surface operational scan error status in text output ([#578](https://github.com/promptfoo/modelaudit/issues/578)) ([ddbbec6](https://github.com/promptfoo/modelaudit/commit/ddbbec600f832be348fd4b3d52afa3c8457e6b46))
- close pickle EXT opcode bypass ([#623](https://github.com/promptfoo/modelaudit/issues/623)) ([ffb5ec1](https://github.com/promptfoo/modelaudit/commit/ffb5ec1cbfe4eb70306e6bb3327f102ed1bc8bdc))
- **deps:** promote msgpack to core dependency for Flax scanner ([#583](https://github.com/promptfoo/modelaudit/issues/583)) ([ebba6b2](https://github.com/promptfoo/modelaudit/commit/ebba6b20eb9d59f4c7d2f9f8edd8874ee30d999f))
- detect proto0/1 pickles inside zip entries ([#624](https://github.com/promptfoo/modelaudit/issues/624)) ([2bce49d](https://github.com/promptfoo/modelaudit/commit/2bce49d4f1d506b34b41ef3f57933cc891c7868a))
- downgrade non-traversal ONNX external data refs to WARNING ([#642](https://github.com/promptfoo/modelaudit/issues/642)) ([44eb3ab](https://github.com/promptfoo/modelaudit/commit/44eb3ab25d839f42dc0ea65d585b22de9fd87777))
- eliminate false positive in skops Unsafe Joblib Fallback Detection ([#584](https://github.com/promptfoo/modelaudit/issues/584)) ([c1dd2a6](https://github.com/promptfoo/modelaudit/commit/c1dd2a69acf32d9d170c0bf805b5a08477e5cfac))
- handle MemoryError gracefully for joblib/sklearn pickle files ([#645](https://github.com/promptfoo/modelaudit/issues/645)) ([f8599fe](https://github.com/promptfoo/modelaudit/commit/f8599fea063f7977813eb413e8caba2c62fe0c09))
- **pickle-scanner:** three targeted false-positive reductions ([#591](https://github.com/promptfoo/modelaudit/issues/591)) ([7a5567e](https://github.com/promptfoo/modelaudit/commit/7a5567ebd7ece2e6b6969acda67e9b589b7c8659))
- preserve opcode analysis on malformed pickle tails ([#625](https://github.com/promptfoo/modelaudit/issues/625)) ([4fe4dee](https://github.com/promptfoo/modelaudit/commit/4fe4deec464dd93b622aea7f4552b90376ebdbcc))
- prevent false positives in TF SavedModel scanner ([#588](https://github.com/promptfoo/modelaudit/issues/588)) ([89282e2](https://github.com/promptfoo/modelaudit/commit/89282e22c4ac678c738670da9c32f3f9c865cf18))
- report actual file size in scan summary when scanner exits early ([#587](https://github.com/promptfoo/modelaudit/issues/587)) ([7d066fb](https://github.com/promptfoo/modelaudit/commit/7d066fb1c8439c4ff1a27a9cf137bcedd47b93c4))
- resolve false positive for .keras ZIP files (Keras 3.x) ([#582](https://github.com/promptfoo/modelaudit/issues/582)) ([f575769](https://github.com/promptfoo/modelaudit/commit/f575769e8e435971938d9d0d935692133d6fd950))
- resolve ONNX weight extraction failure ([#589](https://github.com/promptfoo/modelaudit/issues/589)) ([3f54602](https://github.com/promptfoo/modelaudit/commit/3f546025a69295f176a167730032e762336629a9))
- **security:** close scanner RCE bypasses and add regressions ([#518](https://github.com/promptfoo/modelaudit/issues/518)) ([e736ebb](https://github.com/promptfoo/modelaudit/commit/e736ebbeca111f30a34e07ae9100a10909711f01))
- **security:** harden pickle scanner blocklist and multi-stream analysis ([#581](https://github.com/promptfoo/modelaudit/issues/581)) ([f0c7246](https://github.com/promptfoo/modelaudit/commit/f0c7246c5c9402884d2a5fa522cef7dd52b69581))
- stabilize nightly performance CI and optimize pickle opcode analysis ([#619](https://github.com/promptfoo/modelaudit/issues/619)) ([e5dcec5](https://github.com/promptfoo/modelaudit/commit/e5dcec5a7d30a5e05e47f31007395b1ad4f87a75))
- suppress false positives in PaddlePaddle scanner ([#586](https://github.com/promptfoo/modelaudit/issues/586)) ([ec7fc48](https://github.com/promptfoo/modelaudit/commit/ec7fc48b22baa44bd5e7275a391ce98970a8b255))
- **tests:** prevent multiple_stream_attack fixture rewrites ([#580](https://github.com/promptfoo/modelaudit/issues/580)) ([0eb47c9](https://github.com/promptfoo/modelaudit/commit/0eb47c973408c055a44e61cec23682cdc26390c2))
- **tests:** resolve 3 nightly CI failures across Linux and Windows ([#576](https://github.com/promptfoo/modelaudit/issues/576)) ([dd115d1](https://github.com/promptfoo/modelaudit/commit/dd115d16e716041044f399c1d07b0d6bf64731eb))
- **tests:** resolve nightly CI failures on Linux and Windows ([#597](https://github.com/promptfoo/modelaudit/issues/597)) ([7f88c52](https://github.com/promptfoo/modelaudit/commit/7f88c524a5a2f794a4b269910f03326cea82dfce))
- **tflite:** recognize .tflite format without tflite package installed ([#585](https://github.com/promptfoo/modelaudit/issues/585)) ([8276184](https://github.com/promptfoo/modelaudit/commit/8276184b018f864acb8d9a1a2adc89108b7e07fd))
- tighten metadata URL hostname matching ([#617](https://github.com/promptfoo/modelaudit/issues/617)) ([c2af8c1](https://github.com/promptfoo/modelaudit/commit/c2af8c1d18641475457b443c3a28f975d34ed08b))

### Documentation

- add CVE detection checklist from 13 CVE implementation learnings ([#612](https://github.com/promptfoo/modelaudit/issues/612)) ([7ea1869](https://github.com/promptfoo/modelaudit/commit/7ea18695cd637cad76ff22fc973935ac4c35a3a7))
- audit and refresh README, user docs, and maintainer guides ([#643](https://github.com/promptfoo/modelaudit/issues/643)) ([015acdc](https://github.com/promptfoo/modelaudit/commit/015acdcbecd86db9e5baeef8db34df4bda5bb81b))
- rewrite SECURITY.md with comprehensive vulnerability policy ([#594](https://github.com/promptfoo/modelaudit/issues/594)) ([968a2c2](https://github.com/promptfoo/modelaudit/commit/968a2c2362a0e25862bece1ad5bb3fad4ad715fa))
- update scanner architecture example ([#579](https://github.com/promptfoo/modelaudit/issues/579)) ([20de35d](https://github.com/promptfoo/modelaudit/commit/20de35db738c828f5a29b8904834ecf5ea50e5ae))

## [0.2.26](https://github.com/promptfoo/modelaudit/compare/v0.2.25...v0.2.26) (2026-02-24)

### Bug Fixes

- **ci:** pin protoc version for vendored proto reproducibility ([#548](https://github.com/promptfoo/modelaudit/issues/548)) ([03e9d35](https://github.com/promptfoo/modelaudit/commit/03e9d356dd87edbeff37658a81595abe07345b54))
- **cli:** add --cache-dir and simplify defaults wording ([#550](https://github.com/promptfoo/modelaudit/issues/550)) ([b8701dd](https://github.com/promptfoo/modelaudit/commit/b8701dda1fb9cd71385ff6bdbb1accae531b5ea3))
- **cli:** fail fast when glob patterns match nothing ([#519](https://github.com/promptfoo/modelaudit/issues/519)) ([404104b](https://github.com/promptfoo/modelaudit/commit/404104b8120e4e4cbcfdb8b456532221da6b3698))
- **deps:** update dependency xgboost to &gt;=3.2,&lt;3.3 ([#507](https://github.com/promptfoo/modelaudit/issues/507)) ([4489e97](https://github.com/promptfoo/modelaudit/commit/4489e97aa1eb1d4d9b2a56d925648d2f2f9403a4))
- enforce consistent scanner patterns across all scanners ([#564](https://github.com/promptfoo/modelaudit/issues/564)) ([dd6b8d2](https://github.com/promptfoo/modelaudit/commit/dd6b8d22b35ae85c5e6f3862ed026a47a4444d4b))
- improve test suite reliability and safety ([#565](https://github.com/promptfoo/modelaudit/issues/565)) ([4bd04a7](https://github.com/promptfoo/modelaudit/commit/4bd04a792a6fd6104b9aec3172bbf934699872e0))
- remove security anti-patterns from scanning infrastructure ([#562](https://github.com/promptfoo/modelaudit/issues/562)) ([d02cd0b](https://github.com/promptfoo/modelaudit/commit/d02cd0b345e68fb003a4d812058489a7657dc50f))
- **security:** close critical scanner and CI gating gaps ([#553](https://github.com/promptfoo/modelaudit/issues/553)) ([807a8aa](https://github.com/promptfoo/modelaudit/commit/807a8aa05a69761fc2fcce9267f68ded5e3f6efc))
- **security:** resolve CodeQL alerts for workflow permissions and sensitive logging ([#570](https://github.com/promptfoo/modelaudit/issues/570)) ([d2dfc79](https://github.com/promptfoo/modelaudit/commit/d2dfc799fe6267d65fb7646eca68d175449d8802))
- **security:** resolve remaining audit findings ([#4](https://github.com/promptfoo/modelaudit/issues/4)-[#8](https://github.com/promptfoo/modelaudit/issues/8)) ([#556](https://github.com/promptfoo/modelaudit/issues/556)) ([7430436](https://github.com/promptfoo/modelaudit/commit/74304368946e6bc9ea170a23630388e92f8014b0))
- **security:** use URL hostname parsing instead of substring matching ([#571](https://github.com/promptfoo/modelaudit/issues/571)) ([b4d3696](https://github.com/promptfoo/modelaudit/commit/b4d3696894c0bc3affe56ee77130056ee31c7926))
- **test:** relax benchmark timing assertions for Windows CI ([#569](https://github.com/promptfoo/modelaudit/issues/569)) ([b06faac](https://github.com/promptfoo/modelaudit/commit/b06faac20c75a8df5d208eb9cb0ed834cb8e22f3))

### Documentation

- clarify README exit codes ([#568](https://github.com/promptfoo/modelaudit/issues/568)) ([e57a0de](https://github.com/promptfoo/modelaudit/commit/e57a0dec6778fa8aab747bf8ef51c5043d9f6c2e))
- fix accuracy issues across AGENTS.md, README, and CONTRIBUTING ([#566](https://github.com/promptfoo/modelaudit/issues/566)) ([880e7a4](https://github.com/promptfoo/modelaudit/commit/880e7a4455ba7c40e581cc144b25d2bd0a8522dd))
- **open-source:** add user trust docs batch ([#534](https://github.com/promptfoo/modelaudit/issues/534)) ([dd5e676](https://github.com/promptfoo/modelaudit/commit/dd5e676eac59533212bcea8b5ab9d484eacfd4b8))
- **readme:** add cache management flag ([#521](https://github.com/promptfoo/modelaudit/issues/521)) ([33d74bd](https://github.com/promptfoo/modelaudit/commit/33d74bd9135f667ef3dd002889bae14031e4dd79))
- ship next-phase open-source readiness docs ([#532](https://github.com/promptfoo/modelaudit/issues/532)) ([c88035d](https://github.com/promptfoo/modelaudit/commit/c88035d705dda3b9d2cba8f9f03a1b70b4ed41f7))
- trim README to essentials, fix inaccuracies ([#517](https://github.com/promptfoo/modelaudit/issues/517)) ([59c056c](https://github.com/promptfoo/modelaudit/commit/59c056c5a0414b7700d0c3afc3bcc79f3679edcd))

## [0.2.25] - 2026-02-12

### Features

- add binary patterns for native code loading ([#499](https://github.com/promptfoo/modelaudit/issues/499)) ([ef638f1](https://github.com/promptfoo/modelaudit/commit/ef638f1470b78f1f34ce7866c4a217f8093092f3))
- add comprehensive Windows compatibility support ([#474](https://github.com/promptfoo/modelaudit/issues/474)) ([d62574e](https://github.com/promptfoo/modelaudit/commit/d62574e264eb3511a2a48d8b6614ea9152aa2efa))
- add detection for dangerous TensorFlow operations ([#494](https://github.com/promptfoo/modelaudit/issues/494)) ([6c4c0c9](https://github.com/promptfoo/modelaudit/commit/6c4c0c90441706061e6c0e66f00da3c481962bb2))
- add detection for memo-based and extension registry pickle opcodes ([#493](https://github.com/promptfoo/modelaudit/issues/493)) ([72509f7](https://github.com/promptfoo/modelaudit/commit/72509f727e3105f0706ad80611a7e110096e1d62))
- add getattr-based evasion detection patterns ([#500](https://github.com/promptfoo/modelaudit/issues/500)) ([87ba295](https://github.com/promptfoo/modelaudit/commit/87ba2955c96e67b3110578f5e567ef76e7644690))
- add Git LFS pointer detection ([#488](https://github.com/promptfoo/modelaudit/issues/488)) ([6413ae3](https://github.com/promptfoo/modelaudit/commit/6413ae3a07ec2b2849db954d794038cffdf67e10))
- add Keras subclassed model detection ([#503](https://github.com/promptfoo/modelaudit/issues/503)) ([d9e5663](https://github.com/promptfoo/modelaudit/commit/d9e566346c46355f5b6bda413a0cb98af051dafb))
- add lambda variadic argument validation ([#501](https://github.com/promptfoo/modelaudit/issues/501)) ([52a6622](https://github.com/promptfoo/modelaudit/commit/52a6622961c7d63221bc44a74e569ba5a511a2af))
- add PyTorch ZIP archive security controls ([#502](https://github.com/promptfoo/modelaudit/issues/502)) ([09ab087](https://github.com/promptfoo/modelaudit/commit/09ab0871b7625899447a8b05b991ce9a77b9cc09))
- eliminate TensorFlow dependency with vendored protobuf stubs ([#485](https://github.com/promptfoo/modelaudit/issues/485)) ([56cec5e](https://github.com/promptfoo/modelaudit/commit/56cec5e1727aae973164ad6f8f0ef85004a0ba25))
- expand SUSPICIOUS_GLOBALS with process and memory modules ([#495](https://github.com/promptfoo/modelaudit/issues/495)) ([8637d2b](https://github.com/promptfoo/modelaudit/commit/8637d2beb00020a19b285a9c7d043fa88e9213b6))

### Bug Fixes

- add content-based CVE detection to SkopsScanner ([#498](https://github.com/promptfoo/modelaudit/issues/498)) ([89895cb](https://github.com/promptfoo/modelaudit/commit/89895cb611f95c6c3119cdd8adf513e1b0c5a818))
- add logging to critical exception handlers in pickle scanner ([#492](https://github.com/promptfoo/modelaudit/issues/492)) ([b6b06cb](https://github.com/promptfoo/modelaudit/commit/b6b06cb2b0f6adccfa15e43948e78efad005abb6))
- add logging to silent exception handlers in secrets detector ([#491](https://github.com/promptfoo/modelaudit/issues/491)) ([b59f8a4](https://github.com/promptfoo/modelaudit/commit/b59f8a4924e2285c72b3f40e2ff6bec5f5815727))
- add security keywords to QueueEnqueueV2 TF op explanation ([#511](https://github.com/promptfoo/modelaudit/issues/511)) ([1d93483](https://github.com/promptfoo/modelaudit/commit/1d93483b79c76a9fbbbd8bc7aa2239c8aca28ec2))
- **ci:** ensure numpy compatibility job runs ([#478](https://github.com/promptfoo/modelaudit/issues/478)) ([7266160](https://github.com/promptfoo/modelaudit/commit/72661605482c2883a9f7ae28c32416677d0fcd17))
- **deps:** bump pillow 12.1.0→12.1.1 and cryptography 46.0.4→46.0.5 ([#513](https://github.com/promptfoo/modelaudit/issues/513)) ([5b18d49](https://github.com/promptfoo/modelaudit/commit/5b18d49cd16bd611bb89b41b341475175bca6922))
- **deps:** update dependency fickling to v0.1.7 [security] ([#479](https://github.com/promptfoo/modelaudit/issues/479)) ([292eb23](https://github.com/promptfoo/modelaudit/commit/292eb234c5c3379706e51372973078b59b2516f9))
- improve Python version requirement UX ([#508](https://github.com/promptfoo/modelaudit/issues/508)) ([a44d8bb](https://github.com/promptfoo/modelaudit/commit/a44d8bb67f27f4e8b04d55c04fd28f9d257bfec8))
- reduce false positive scan warnings for HuggingFace models ([#514](https://github.com/promptfoo/modelaudit/issues/514)) ([b545c11](https://github.com/promptfoo/modelaudit/commit/b545c1102c538b7b907af6e4c949afd9b301c0a5))
- reduce pickle scanner false positives for BERT and standalone REDUCE opcodes ([#510](https://github.com/promptfoo/modelaudit/issues/510)) ([94c22d6](https://github.com/promptfoo/modelaudit/commit/94c22d6d5237e18aaa47f53cde93b4a1ff9e4b08))
- remove duplicate whitelist downgrading in add_check() ([#490](https://github.com/promptfoo/modelaudit/issues/490)) ([a8c52bc](https://github.com/promptfoo/modelaudit/commit/a8c52bcb85e160e1d80414aa4767ccebe1794707))
- remove variable shadowing for skip_file_types parameter ([#489](https://github.com/promptfoo/modelaudit/issues/489)) ([bcf99ea](https://github.com/promptfoo/modelaudit/commit/bcf99ea7d0e62b358c130754c38e7f5be3282e18))
- use deterministic data patterns in anomaly detector tests ([#477](https://github.com/promptfoo/modelaudit/issues/477)) ([df11759](https://github.com/promptfoo/modelaudit/commit/df11759ee22628aed6ed541f819fd5f26920a38b))

## [0.2.24] - 2025-12-23

### Bug Fixes

- **deps:** update dependency contourpy to &lt;1.3.4 ([#463](https://github.com/promptfoo/modelaudit/issues/463)) ([16fb916](https://github.com/promptfoo/modelaudit/commit/16fb916a88020a7d96455edcbd8bddc0a4c4a58b))
- **deps:** update dependency fickling to v0.1.6 [security] ([#462](https://github.com/promptfoo/modelaudit/issues/462)) ([9413ddc](https://github.com/promptfoo/modelaudit/commit/9413ddc95cb00fd068fd6ee39a3386a4f4db8016))
- **deps:** update dependency xgboost to v3 ([#469](https://github.com/promptfoo/modelaudit/issues/469)) ([97adbbc](https://github.com/promptfoo/modelaudit/commit/97adbbc0cfe3699264ade222b9949a98f5e6878d))
- resolve release-please CHANGELOG formatting race condition ([#457](https://github.com/promptfoo/modelaudit/issues/457)) ([4347b83](https://github.com/promptfoo/modelaudit/commit/4347b83e652fde580437964f22feffdbed7b8731))

## [0.2.23] - 2025-12-12

### Documentation

- consolidate agent guidance ([#453](https://github.com/promptfoo/modelaudit/issues/453)) ([a01ceff](https://github.com/promptfoo/modelaudit/commit/a01ceff5daa66750994008e1a9414ce3227115d6))
- restructure AGENTS.md and CLAUDE.md following 2025 best practices ([#451](https://github.com/promptfoo/modelaudit/issues/451)) ([e87de51](https://github.com/promptfoo/modelaudit/commit/e87de5153c574b9053b507d44f59d5fe85b7204d))

## [0.2.22] - 2025-12-10

### Added

- **feat**: add `modelaudit debug` command for troubleshooting - outputs comprehensive diagnostic information including version, platform, environment variables, authentication status, scanner availability, NumPy compatibility, cache status, and configuration in JSON or pretty-printed format; useful for bug reports and support interactions

## [0.2.21] - 2025-12-09

### Fixed

- **fix**: resolve UnicodeDecodeError when scanning PyTorch .pkl files saved with default ZIP serialization - torch.save() uses ZIP format by default since PyTorch 1.6 (`_use_new_zipfile_serialization=True`), but ModelAudit was incorrectly routing these files to PickleScanner which failed to parse the ZIP header. Now correctly routes ZIP-format .pkl files to PyTorchZipScanner.

## [0.2.20] - 2025-12-01

### Added

- **feat**: detect cloud storage URLs in model configs (AWS S3, GCS, Azure Blob, HuggingFace Hub) - identifies external resource references that could indicate supply chain risks or data exfiltration vectors
- **feat**: add URL allowlist security scanning to manifest scanner - uses 164 trusted domains to flag untrusted URLs in model configs as potential supply chain risks
- **feat**: detect weak hash algorithms (MD5, SHA1) in model config files - scans manifest files for hash/checksum fields using cryptographically broken algorithms and reports WARNING with CWE-328 reference; SHA256/SHA512 usage is confirmed as strong
- **feat**: add comprehensive analytics system with Promptfoo integration - opt-out telemetry for usage insights, respects `PROMPTFOO_DISABLE_TELEMETRY` and `NO_ANALYTICS` environment variables
- **feat**: auto-enable progress display when output goes to file - shows spinner/progress when stdout is redirected to a file

### Fixed

- **fix**: resolve false positives in pickle and TFLite scanners - improved detection accuracy
- **fix**: clean up tests for CI reliability - removed flaky tests and improved test isolation

## [0.2.19] - 2025-11-24

### Fixed

- **fix**: resolve Jinja2 SSTI false positives from bracket notation - refined obfuscation pattern to only match dunder attributes (`["__class__"]`) instead of legitimate dict access (`["role"]`), and fixed regex bug where `|format\(` matched any pipe character
- **fix**: remove overly broad secret detection pattern - replaced generic `[A-Za-z0-9]{20,}` pattern with specific well-known token formats (GitHub, OpenAI, AWS, Slack) to eliminate false positives on URLs and model IDs
- **fix**: resolve msgpack file type validation false positive - unified format name inconsistency where functions returned different values (`"msgpack"` vs `"flax_msgpack"`), causing validation failures on legitimate MessagePack files
- **fix**: add HuggingFace training utilities to pickle safe globals - added safe Transformers, Accelerate, and TRL classes (HubStrategy, SchedulerType, DistributedType, DeepSpeedPlugin, DPOConfig, etc.) to reduce false positives on training checkpoints

## [0.2.18] - 2025-11-20

### Fixed

- **fix**: exclude INFO/DEBUG checks from success rate calculation - success rate now only includes security-relevant checks (WARNING/CRITICAL), with informational checks (INFO/DEBUG) shown separately in "Failed Checks (non-critical)" section
- **fix**: missing whitelist logic in validation checks - whitelist downgrading now correctly applies to validation result instantiations
- **fix**: resolve PyTorch ZIP scanner hang on large models - improved memory-mapped file handling and timeout configuration
- **fix**: additional severity downgrades - further reduced false positives across multiple scanners

### Changed

- **chore**: standardize on `add_check()` API - internal code now uses the modern `add_check()` method for structured check reporting with explicit pass/fail status

## [0.2.17] - 2025-11-19

### Fixed

- **fix**: eliminate false positive WARNINGs on sklearn/joblib models (removed overly broad pattern matching)
  - Removed `b"sklearn"`, `b"NumpyArrayWrapper"`, and `b"numpy_pickle"` from binary pattern detection
  - These patterns flagged ALL legitimate sklearn/joblib models (100% false positive rate)
  - Regex CVE patterns still detect actual exploits requiring dangerous combinations
  - Reduces false positive WARNING rate by 77% (10 out of 13 WARNINGs eliminated)
- **fix**: NEWOBJ/OBJ/INST opcodes now recognize safe ML classes (eliminates sklearn model false positives)
  - Applied same safety logic as REDUCE opcode: check if class is in ML_SAFE_GLOBALS allowlist
  - sklearn models like LogisticRegression now correctly identified as INFO instead of WARNING
  - Added support for nested sklearn modules (e.g., sklearn.linear_model.\_logistic)
  - Added joblib.numpy_pickle.NumpyArrayWrapper and dtype.dtype to safe class list
- **fix**: handle joblib protocol mismatches gracefully (protocol 4 files using protocol 5 opcodes)
  - joblib files may declare protocol 4 but use protocol 5 opcodes like READONLY_BUFFER (0x0f)
  - Scanner now parses as much as possible before unknown opcodes, logs INFO instead of failing
  - Eliminates false positive "Invalid pickle format - unrecognized opcode" WARNING on joblib files
- **fix**: accept ZIP magic bytes for .npz files (NumPy compressed format is ZIP by design)
  - .npz files ARE ZIP archives containing multiple .npy files (numpy.savez format)
  - Now accepts both "zip" and "numpy" header formats for .npz extension
  - Fixed case-sensitivity bug: MODEL.NPZ, model.Npz now handled correctly
- **fix**: handle XML namespaces in PMML root element validation
  - PMML 4.x files with namespaces like `{http://www.dmg.org/PMML-4_4}PMML` now recognized
  - Strips namespace prefix before comparing tag name
- **fix**: add validation to prevent TFLite scanner crashes on malformed files
  - Pre-validates magic bytes ("TFL3") before parsing
  - Prevents buffer overflow crashes: "unpack_from requires a buffer of at least X bytes"
  - Added security rationale ("why" field) to magic bytes check

## [0.2.16] - 2025-11-04

### Added

- **feat**: content hash generation for regular scan mode - all scans (not just streaming) now generate `content_hash` field for model deduplication and verification

### Changed

- **refactor**: rename `--scan-and-delete` flag to `--stream` for clarity - streaming mode is now invoked with the more intuitive `--stream` flag

## [0.2.15] - 2025-10-31

### Added

- **feat**: universal streaming scan-and-delete mode for all sources to minimize disk usage
  - New `--scan-and-delete` CLI flag works with ALL sources (not just HuggingFace):
    - HuggingFace models (`hf://` or `https://huggingface.co/`)
    - Cloud storage (S3, GCS: `s3://`, `gs://`)
    - PyTorch Hub (`https://pytorch.org/hub/`)
    - Local directories
  - Files are downloaded/scanned one-by-one, then deleted immediately
  - Computes SHA256 hash for each file and aggregate content hash for deduplication
  - Adds `content_hash` field to scan results for identifying identical models
  - Ideal for CI/CD or constrained disk environments where downloading entire models (100GB+) isn't feasible

### Changed

- **chore**: move cloud storage dependencies (fsspec, s3fs, gcsfs) to default install - S3, GCS, and cloud storage now work without [cloud] extra

### Fixed

- **fix**: centralize MODEL_EXTENSIONS to ensure all scannable formats are downloaded from HuggingFace
  - Created single source of truth for model extensions (62+ formats including GGUF)
  - Previously: GGUF files relied on fallback download (inefficient, downloads all files)
  - Now: GGUF, JAX, Flax, NumPy and other formats are properly detected and selectively downloaded
  - Dynamically extracts extensions from scanner registry to stay in sync
- **fix**: restore fallback behavior in streaming downloads to maintain parity with non-streaming mode

## [0.2.14] - 2025-10-23

### Fixed

- **fix**: eliminate false positives across URL detection, CVE checks, GGUF parsing, and secret detection (#412)
- **fix**: improve shebang detection, fix fsspec usage, and resolve UnboundLocalError (#411)

## [0.2.13] - 2025-10-23

### Added

- **feat**: huggingface model whitelist (#409)

### Fixed

- **fix**: eliminate CVE-2025-32434 false positives for legitimate PyTorch models (#408)

## [0.2.12] - 2025-10-22

### Fixed

- **fix**: remove non-security format validation checks across scanners (#406)
- **fix**: eliminate false positives in stack depth, GGUF limits, and builtins detection (#405)

## [0.2.11] - 2025-10-22

### Fixed

- **fix**: INFO and DEBUG severity checks no longer count as failures in success rate calculations

## [0.2.10] - 2025-10-22

### Fixed

- **fix**: eliminate false positive REDUCE warnings for safe ML framework operations (#398)
- **fix**: eliminate ONNX custom domain and PyTorch pickle false positives (#400)
- **fix**: eliminate false positive JIT/Script warnings on ONNX files (#399)

## [0.2.9] - 2025-10-21

### Added

- **feat**: add context-aware severity for PyTorch pickle models (#395)
  - Implement SafeTensors detection utility to identify safer format alternatives
  - Add import analysis to distinguish legitimate vs malicious pickle imports
  - Consolidate opcode warnings into single check with evidence counts
  - Add `import_reference` field to pickle scanner GLOBAL checks for analysis
  - Provide actionable recommendations (use SafeTensors format)

### Changed

- **feat**: rewrite PyTorch pickle severity logic with context-awareness (#395)
  - CRITICAL: malicious imports detected (os.system, subprocess, eval)
  - WARNING: legitimate imports + SafeTensors alternative available
  - INFO: legitimate imports + no SafeTensors alternative
  - Reduces false positives while maintaining security detection accuracy
  - Example: sentence-transformers/all-MiniLM-L6-v2 now shows WARNING (was CRITICAL)

## [0.2.8] - 2025-10-21

### Added

- **feat**: add skops scanner for CVE-2025-54412/54413/54886 detection (#392)
  - Implement dedicated skops scanner for .skops model files
  - Detect CVE-2025-54412 (OperatorFuncNode RCE vulnerability)
  - Detect CVE-2025-54413 (MethodNode dangerous attribute access)
  - Detect CVE-2025-54886 (Card.get_model silent joblib fallback)
  - Add ZIP format validation and archive bomb detection

### Changed

- **refactor**: remove non-security checks prone to false positives (#391)
  - Remove blacklist checks from manifest scanner
  - Remove model name policy checks from manifest scanner
  - Streamline XGBoost scanner by removing non-security validation checks
  - Reduce false positives in metadata scanner

### Fixed

- **fix**: resolve XGBoost UBJ crash and network scanner false positives (#392)
  - Fix UBJ format JSON serialization crash by sanitizing bytes objects to hex strings
  - Eliminate network scanner false positives for pickle/joblib ML models by adding ML context awareness
  - Add comprehensive XGBoost testing documentation with 25-model test corpus

## [0.2.7] - 2025-10-20

### Fixed

- **fix**: improve XGBoost scanner severity levels and reduce false positives (#389)
  - Handle string-encoded numeric values in XGBoost JSON models
  - Add deterministic JSON validation to prevent claiming non-XGBoost files
  - Implement tiered file size thresholds (INFO → WARNING) for large models
  - Downgrade metadata scanner generic secret patterns from WARNING to INFO
  - Reduce false positives for BibTeX citations and code examples in README files
- **fix**: prevent ML confidence bypass and hash collision security exploits (#388)
  - Enable --verbose flag and accurate HuggingFace file sizes
  - Remove CoreML scanner and coremltools dependency
- **fix**: enable advanced TorchScript vulnerability detection (#384)
  - Enable comprehensive detection for serialization injection, module manipulation, and bytecode injection patterns

### Changed

- **refactor**: reorganize codebase into logical module structure (#387)
  - Create detectors/ module for security detection logic
  - Improve maintainability and reduce import complexity
- **chore(deps)**: bump tj-actions/changed-files from v46 to v47 (#386)

## [0.2.6] - 2025-09-10

### Added

- **feat**: add comprehensive JFrog folder scanning support (#380)
- **feat**: add comprehensive XGBoost model scanner with security analysis (#378)
- **feat**: consolidate duplicate caching logic into unified decorator (#347)
- **test**: improve test architecture with dependency mocking (#374)

### Fixed

- **fix**: exclude Python 3.13 from NumPy 1.x compatibility tests (#375)

## [0.2.5] - 2025-09-05

### Added

- **feat**: upgrade to CycloneDX v1.6 (ECMA-424) with enhanced ML-BOM support (#364)
- **feat**: add 7-Zip archive scanning support (#344)
- **feat**: re-enable check consolidation system (#353)
- **feat**: integrate ty type checker and enhance type safety (#372)

### Changed

- **BREAKING**: drop Python 3.9 support, require Python 3.10+ minimum
- **feat**: add Python 3.13 support
- **feat**: consolidate CLI from 25 to 12 flags using smart detection (#359)
- **feat**: enhance pickle static analysis with ML context awareness (#358)
- **feat**: enhance check consolidation system with PII sanitization and performance improvements (#356)
- **docs**: update AGENTS.md with exact CI compliance instructions (#357)
- **docs**: rewrite README with professional technical content (#370)
- **feat**: improve logging standards and consistency (#355)
- **chore(deps)**: bump the github-actions group with 2 updates (#362)
- **chore**: update dependencies and modernize type annotations (#360)
- **chore**: remove unnecessary files from root directory (#369)

### Fixed

- **fix**: handle GGUF tensor dictionaries in SBOM asset creation (#363)
- **fix**: correct release dates in CHANGELOG.md (#354)
- **fix**: resolve SBOM generation FileNotFoundError with URLs (#373)

## [0.2.4] - 2025-08-28

### Added

- **feat**: improve CVE-2025-32434 detection with density-based analysis (#351)
- **feat**: implement graceful degradation and enhanced error handling (#343)
- **feat**: improve PyTorch ZIP scanner maintainability by splitting scan() into smaller functions (#346)
- **feat**: add SARIF output format support for integration with security tools and CI/CD pipelines (#349)
- **feat**: optimize cache performance by reducing file system calls (#338)
- **feat**: comprehensive task list update and critical CLI usability audit (#340)
- **feat**: add cache management CLI commands mirroring promptfoo's pattern (#331)
- **feat**: add comprehensive metadata security scanner and enhanced HuggingFace support (#335)
- **feat**: add comprehensive CVE detection for pickle/joblib vulnerabilities (#326)
- **feat**: add Jinja2 template injection scanner (#323)
- **feat**: comprehensive deep Pydantic integration with advanced type safety (#322)
- **feat**: optimize CI for faster feedback (#320)
- **feat**: skip SafeTensors in WeightDistributionScanner for performance (#317)
- **feat**: add Pydantic models for JSON export with type safety (#315)
- **feat**: add support for multi-part archive suffixes (#307)
- **docs**: add comprehensive CI optimization guide (#319)
- **docs**: add Non-Interactive Commands guidance to AGENTS.md (#318)
- **docs**: add comprehensive publishing instructions (#302)
- **test**: speed up tests and CI runtime (#316)
- **test**: cover Windows path extraction scenarios (#313)
- **feat**: detect dangerous TensorFlow operations (#329)
- **feat**: enhance pickle scanner with STACK_GLOBAL and memo tracking (#330)
- **feat**: detect Windows and Unix OS module aliases to prevent system command execution via `nt` and `posix`

### Changed

- **chore**: organize root directory structure (#341)
- **chore**: make ctrl+c immediately terminate if pressed twice (#314)

### Fixed

- **fix**: aggregate security checks per file instead of per chunk (#352)
- **fix**: eliminate circular import between base.py and core.py (#342)
- **fix**: default bytes_scanned in streaming operations (#312)
- **fix**: validate directory file list before filtering (#311)
- **fix**: tighten ONNX preview signature validation (#310)
- **fix**: recurse cloud object size calculations (#309)
- **fix**: handle missing author in HuggingFace model info (#308)
- **fix**: handle PyTorch Hub URLs with multi-part extensions (#306)
- **fix**: avoid duplicated sharded file paths (#305)
- **fix**: handle None values in Keras H5 scanner to prevent TypeError (#303)

## [0.2.3] - 2025-08-21

### Added

- **feat**: increase default max_entry_size from 10GB to 100GB for large language models (#298)
- **feat**: add support for 1TB+ model scanning (#293)
- **docs**: improve models.md formatting and organization (#297)

### Fixed

- **fix**: improve cache file skip reporting to not count as failed checks (#300)
- **fix**: eliminate ZIP entry read failures with robust null checking and streaming (#299)

## [0.2.2] - 2025-08-21

### Added

- **feat**: increase default scan timeout to 1 hour (#292)
- **feat**: improve CLI output user experience with verbose summary (#290)
- **feat**: add promptfoo authentication delegation system (#287)
- **feat**: expand malicious model test corpus with 42+ new models (#286)
- **feat**: streamline file format detection I/O (#285)
- **feat**: add comprehensive progress tracking for large model scans (#281)
- **feat**: raise large model thresholds to 10GB (#280)
- **feat**: enable scanner-driven streaming analysis (#278)
- **feat**: safely parse PyTorch ZIP weights (#268)
- **feat**: add comprehensive authentication system with semgrep-inspired UX (#50)
- **docs**: document security features and CLI options in README (#279)

### Changed

- **perf**: cache port regex patterns for network detector (#269)
- **refactor**: reduce file handle usage in format detection (#283)

### Fixed

- **fix**: eliminate SafeTensors recursion errors with high default recursion limit (#295)
- **fix**: add interrupt handling to ONNX scanner for graceful shutdown (#294)
- **fix**: eliminate duplicate checks through content deduplication (#289)
- **fix**: implement ML-context-aware stack depth limits to eliminate false positives (#284)
- **fix**: optimize directory detection (#282)
- **fix**: include license files in metadata scan (#277)
- **fix**: validate cloud metadata before download (#276)
- **fix**: handle async event loop in cloud download (#273)
- **fix**: add pdiparams extension to cloud storage filter (#272)
- **fix**: streamline magic byte detection (#271)
- **fix**: close cloud storage filesystems (#267)
- **fix**: flag critical scan errors (#266)
- **fix**: finalize early scan file exits (#265)
- **fix**: isolate network detector custom patterns (#264)
- **fix**: warn when JFrog auth missing (#263)
- **fix**: refine dangerous pattern detection check (#262)
- **fix**: handle deeply nested SafeTensors headers (#244)

### Removed

- **chore**: remove outdated markdown documentation files (#296)

## [0.2.1] - 2025-08-15

### Added

- **feat**: enhance timeout configuration for progressive scanning (#252)
- **feat**: add Keras ZIP scanner for new .keras format (#251)
- **feat**: add enhanced TensorFlow SavedModel scanner for Lambda layer detection (#250)
- **feat**: add compile() and eval() variants detection (#249)
- **feat**: improve os/subprocess detection for command execution patterns (#247)
- **feat**: add runpy module detection as critical security risk (#246)
- **feat**: add importlib and runpy module detection as CRITICAL security issues (#245)
- **feat**: add webbrowser module detection as CRITICAL security issue (#243)
- **feat**: add record path and size validation checks (#242)
- **feat**: enhance detection of dangerous builtin operators (#241)
- **feat**: add network communication detection (#238)
- **feat**: add JIT/Script code execution detection (#237)
- **feat**: add embedded secrets detection (#236)
- **feat**: add comprehensive security check tracking and reporting (#235)
- **feat**: add JFrog integration helper (#230)
- **feat**: add PyTorch Hub URL scanning (#228)
- **feat**: add tar archive scanning (#227)
- **feat**: add SPDX license checks (#223)
- **feat**: add RAIL and BigScience license patterns (#221)
- **feat**: expand DVC targets during directory scan (#215)
- **feat**: adjust SBOM risk scoring (#212)
- **feat**: add py_compile validation to reduce false positives (#206)
- **feat**: add disk space checking before model downloads (#201)
- **feat**: add interrupt handling for graceful scan termination (#196)
- **feat**: add CI-friendly output mode with automatic TTY detection (#195)

### Changed

- **perf**: use bytearray for chunked file reads (#217)
- **chore**: improve code professionalism and remove casual language (#258)
- **refactor**: remove unreachable branches (#222)
- **refactor**: remove type ignore comments (#211)

### Fixed

- **fix**: improve detection of evasive malicious models and optimize large file handling (#256)
- **fix**: eliminate false positives and false negatives in model scanning (#253)
- **fix**: improve PyTorch ZIP scanner detection for .bin files (#248)
- **fix**: add dangerous pattern detection to embedded pickles in PyTorch models (#240)
- **fix**: reduce false positives in multiple scanners (#229)
- **fix**: cast sbom output string (#220)
- **fix**: stream zip entries to temp file (#218)
- **fix**: handle broken symlinks safely (#214)
- **fix**: enforce UTF-8 file writes (#213)
- **fix**: update PyTorch minimum version to address CVE-2025-32434 (#205)
- **fix**: add **main**.py module and improve interrupt test reliability (#204)
- **fix**: resolve linting and formatting issues (#203)
- **fix**: return non-zero exit code when no files are scanned (#200)
- **fix**: improve directory scanning with multiple enhancements (#194)
- **fix**: add missing type annotations to scanner registry (#191)
- **fix**: resolve CI timeout by running only explicitly marked slow/integration tests (#190)
- **fix**: change false positive messages from INFO to DEBUG level (#189)

### Security

- **fix**: resolve PyTorch scanner pickle path context and version bump to 0.2.1 (#257)

## [0.2.0] - 2025-07-17

### Added

- **feat**: add scan command as default - improved UX with scan as the default command (#180)
- **feat**: add TensorRT engine scanner - support for NVIDIA TensorRT optimized models (#174)
- **feat**: add Core ML model scanner - support for Apple's Core ML .mlmodel format (#173)
- **feat**: add PaddlePaddle model scanner - support for Baidu's PaddlePaddle framework models (#172)
- **feat**: add ExecuTorch scanner - support for Meta's ExecuTorch mobile inference format (#171)
- **feat**: add TensorFlow SavedModel weight analysis - deep analysis of TensorFlow model weights (#138)
- **ci**: add GitHub Actions dependency caching - optimized CI pipeline performance (#183)

### Fixed

- **fix**: optimize CI test performance for large blob detection (#184)
- **fix**: properly handle HuggingFace cache symlinks to avoid path traversal warnings (#178)

## [0.1.5] - 2025-06-20

### Added

- **feat**: add cloud storage support - Direct scanning from S3, GCS, and other cloud storage (#168)
- **feat**: add JFrog Artifactory integration - Download and scan models from JFrog repositories (#167)
- **feat**: add JAX/Flax model scanner - Enhanced support for JAX/Flax model formats (#166)
- **feat**: add NumPy 2.x compatibility - Graceful fallback and compatibility layer (#163)
- **feat**: add MLflow model integration - Native support for MLflow model registry scanning (#160)
- **feat**: add DVC pointer support - Automatic resolution and scanning of DVC-tracked models (#159)
- **feat**: add nested pickle payload detection - Advanced analysis for deeply embedded malicious code (#153)
- **feat**: enhance SafeTensors scanner - Suspicious metadata and anomaly detection (#152)
- **feat**: add HuggingFace Hub integration - Direct model scanning from HuggingFace Hub URLs (#144, #158)
- **feat**: improve output formatting for better user experience (#143)
- **feat**: add PythonOp detection in ONNX - Critical security check for custom Python operations (#140)
- **feat**: add dangerous symlink detection - Identify malicious symbolic links in ZIP archives (#137)
- **feat**: add TFLite model scanner - Support for TensorFlow Lite mobile models (#103)
- **feat**: add asset inventory reporting - Comprehensive model asset discovery and cataloging (#102)
- **feat**: add Flax msgpack scanner - Support for Flax models using MessagePack serialization (#99)
- **feat**: add PMML model scanner - Support for Predictive Model Markup Language files (#98)
- **feat**: add header-based format detection - Improved accuracy for model format identification (#72)
- **feat**: add CycloneDX SBOM output - Generate Software Bill of Materials in standard format (#59)
- **feat**: add OCI layer scanning - Security analysis of containerized model layers (#53)
- **test**: add comprehensive test coverage for TFLite scanner (#165)
- **perf**: achieve 2074x faster startup - Lazy loading optimization for scanner dependencies (#129)

### Changed

- **perf**: stop scanning when size limit reached for better performance (#139)

### Fixed

- **fix**: reduce HuggingFace model false positives (#164)
- **fix**: reduce false positives for Windows executable detection in model files (#162)

## [0.1.4] - 2025-06-20

### Added

- **feat**: add binary pattern validation - Executable signature and pattern analysis (#134)
- **feat**: refine import pattern detection - Enhanced detection of malicious imports (#133)
- **feat**: centralize security patterns with validation system (#128)
- **feat**: add unified scanner logging - Consistent logging across all scanner modules (#125)
- **feat**: add magic byte-based file type validation - Improved format detection accuracy (#117)
- **feat**: add centralized dangerous pattern definitions - Unified security rule management (#112)
- **feat**: add scan configuration validation - Input validation and error handling (#107)
- **feat**: add total size limit enforcement - Configurable scanning limits across all scanners (#106, #119)
- **feat**: enhance dill and joblib serialization support - Advanced security scanning for scientific computing libraries (#55)
- **feat**: add GGML format variants support for better compatibility (4c3d842)
- **test**: organize comprehensive security test assets with CI optimization (#45)

## [0.1.3] - 2025-06-17

### Added

- **feat**: add security issue explanations - User-friendly 'why' explanations for detected threats (#92)
- **feat**: add modern single-source version management - Streamlined release process (#91)
- **feat**: add GGUF/GGML scanner - Support for llama.cpp and other quantized model formats (#66)
- **feat**: add ONNX model scanner - Security analysis for Open Neural Network Exchange format (#62)
- **feat**: add dill, joblib, and NumPy format support - Extended serialization format coverage (#60)
- **feat**: add comprehensive GGUF/GGML security checks - Advanced threat detection for quantized models (#56)

### Changed

- **chore**: modernize pyproject configuration (#87)
- **chore**: refine package build configuration (#82)

### Fixed

- **fix**: broaden ZIP signature detection (#95)
- **fix**: synchronize version between pyproject.toml and **init**.py to 0.1.3 (#90)
- **fix**: eliminate false positives in GPT-2 and HuggingFace models (#89)

## [0.1.2] - 2025-06-17

### Added

- **feat**: add Biome formatter integration - Code quality tooling for JSON and YAML files (#79)
- **feat**: enable full scan for .bin files (#76)
- **feat**: add zip-slip attack protection - Prevent directory traversal attacks in ZIP archives (#63)
- **feat**: add SafeTensors scanner - Security analysis for Hugging Face's SafeTensors format (#61)
- **feat**: add dill pickle support - Extended pickle format security scanning (#48)
- **feat**: add CLI version command - Easy version identification for users (#44)
- **feat**: add weight distribution anomaly detector - Advanced backdoor detection through statistical analysis (#32)
- **docs**: optimize README and documentation for PyPI package distribution (#83)

### Changed

- **chore**: update biome configuration to v2.0.0 schema (#85)
- **chore**: change errors → findings (#67)

### Fixed

- **fix**: reduce PyTorch pickle false positives (#78)
- **fix**: log weight extraction failures (#75)
- **fix**: log debug issues at debug level (#74)
- **fix**: clarify missing data.pkl warning (#73)
- **fix**: clarify missing dependency error messages (#71)
- **fix**: change weight distribution warnings to info level (#69)
- **fix**: correct duration calculation (#68)

## [0.1.1] - 2025-06-16

### Added

- **feat**: add multi-format .bin file support - Enhanced detection for various binary model formats (#57)
- **feat**: add PR title validation - Development workflow improvements (#35)
- **feat**: add manifest parser error handling - Better diagnostics for corrupted model metadata (#30)
- **feat**: change output label of ERROR severity to CRITICAL (#25)

### Changed

- **chore**: replace Black, isort, flake8 with Ruff for faster linting and formatting (#24)

### Fixed

- **fix**: treat raw .pt files as unsupported (#40)
- **fix**: avoid double counting bytes in zip scanner (#39)
- **fix**: mark scan result unsuccessful on pickle open failure and test (#29)
- **fix**: ignore debug issues in output status (#28)
- **fix**: use supported color for debug output (#27)
- **fix**: switch config keys to info and reduce false positives (#8)
- **fix**: reduce false positives for ML model configurations (#3)

## [0.1.0] - 2025-03-08

### Added

- **feat**: add ZIP archive security analysis - Comprehensive scanning of compressed model packages (#15)
- **feat**: add stack_global opcode detection - Critical security check for dangerous pickle operations (#7)
- **feat**: add configurable exit codes - Standardized return codes for CI/CD integration (#6)
- **feat**: add core pickle scanning engine - foundation for malicious code detection in Python pickles (f3b56a7)
- **docs**: add AI development guidance - CLAUDE.md for AI-assisted development (#16)
- **ci**: add GitHub Actions CI/CD - Automated testing and security validation (#4)

### Fixed

- **style**: improve code formatting and documentation standards (#12, #23)
- **fix**: improve core scanner functionality and comprehensive test coverage (#11)

[unreleased]: https://github.com/promptfoo/modelaudit/compare/v0.2.53...HEAD
[0.2.25]: https://github.com/promptfoo/modelaudit/compare/v0.2.24...v0.2.25
[0.2.24]: https://github.com/promptfoo/modelaudit/compare/v0.2.23...v0.2.24
[0.2.23]: https://github.com/promptfoo/modelaudit/compare/v0.2.22...v0.2.23
[0.2.22]: https://github.com/promptfoo/modelaudit/compare/v0.2.21...v0.2.22
[0.2.21]: https://github.com/promptfoo/modelaudit/compare/v0.2.20...v0.2.21
[0.2.20]: https://github.com/promptfoo/modelaudit/compare/v0.2.19...v0.2.20
[0.2.19]: https://github.com/promptfoo/modelaudit/compare/v0.2.18...v0.2.19
[0.2.18]: https://github.com/promptfoo/modelaudit/compare/v0.2.17...v0.2.18
[0.2.17]: https://github.com/promptfoo/modelaudit/compare/v0.2.16...v0.2.17
[0.2.16]: https://github.com/promptfoo/modelaudit/compare/v0.2.15...v0.2.16
[0.2.15]: https://github.com/promptfoo/modelaudit/compare/v0.2.14...v0.2.15
[0.2.14]: https://github.com/promptfoo/modelaudit/compare/v0.2.13...v0.2.14
[0.2.13]: https://github.com/promptfoo/modelaudit/compare/v0.2.12...v0.2.13
[0.2.12]: https://github.com/promptfoo/modelaudit/compare/v0.2.11...v0.2.12
[0.2.11]: https://github.com/promptfoo/modelaudit/compare/v0.2.10...v0.2.11
[0.2.10]: https://github.com/promptfoo/modelaudit/compare/v0.2.9...v0.2.10
[0.2.9]: https://github.com/promptfoo/modelaudit/compare/v0.2.8...v0.2.9
[0.2.8]: https://github.com/promptfoo/modelaudit/compare/v0.2.7...v0.2.8
[0.2.7]: https://github.com/promptfoo/modelaudit/compare/v0.2.6...v0.2.7
[0.2.6]: https://github.com/promptfoo/modelaudit/compare/v0.2.5...v0.2.6
[0.2.5]: https://github.com/promptfoo/modelaudit/compare/v0.2.4...v0.2.5
[0.2.4]: https://github.com/promptfoo/modelaudit/compare/v0.2.3...v0.2.4
[0.2.3]: https://github.com/promptfoo/modelaudit/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/promptfoo/modelaudit/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/promptfoo/modelaudit/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/promptfoo/modelaudit/compare/v0.1.5...v0.2.0
[0.1.5]: https://github.com/promptfoo/modelaudit/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/promptfoo/modelaudit/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/promptfoo/modelaudit/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/promptfoo/modelaudit/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/promptfoo/modelaudit/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/promptfoo/modelaudit/releases/tag/v0.1.0
