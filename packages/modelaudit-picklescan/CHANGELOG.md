# Changelog

All notable changes to `modelaudit-picklescan` will be documented in this file.

Features and fixes increment the patch version. Breaking changes increment the minor version during 0.x. See the [version policy](../../docs/agents/release-process.md#version-scheme-0ver).

## [Unreleased]

[Commits since the latest release](https://github.com/promptfoo/modelaudit/compare/modelaudit-picklescan-v0.3.0...main). To preview pending [release note fragments](changes/), run `python scripts/release_notes.py pending --package modelaudit-picklescan` from the repository root.

## [0.3.0](https://github.com/promptfoo/modelaudit/compare/modelaudit-picklescan-v0.2.1...modelaudit-picklescan-v0.3.0) (2027-01-02)

<!-- release-note-source: d333d9bdd6e6a4c8afe52548f71093ff1ed283c3 -->

<!-- release-note-entries: 25 -->

### Security

- Bound native pickle stack, memo, dictionary, and reducer copies, including regex rules. Scans that exceed the tracked-state budget report incomplete coverage.
- Bound repeated checkpoint member labels, release per-member invocation metadata during scans, and return structured errors for malformed ZIP directory metadata.
- Bound shared-graph traversal in NumPy and PyTorch safety checks and preserve work and timeout limits during nested ZIP storage inspection.
- Check companion precedence and timestamp-dependent bytecode, reject non-regular input paths, bound qualified names and retain reached callbacks during analysis of regular expressions and mutable binary data.
- Check package initializers, source links and distribution metadata before trusting imports or suppressing storage warnings.
- Detect callable class attributes hidden by dictionary aliases, removals, bytes keys, or uninitialized dictionaries created by NEWOBJ and NEWOBJ_EX.
- Detect calls selected by boolean or negative tuple indices and report incomplete coverage when tuple tracking or index resolution fails.
- Detect dangerous pickle calls through built-in owners, module state and recorded callbacks, flag writes to shared objects, and report incomplete coverage when a dynamic call target cannot be established.
- Detect expanded keys built through shared tuples, frozensets, and dictionary constructors even when memo slots are reordered, sparse, or reused.
- Enforce ZIP decoding allowances before truncating member output, charge failed probes, and preserve ZIP scans with accented text labels.
- Handle escaped Unicode characters across pickle literal windows and report expired scans as incomplete, preserving detected threats.
- Keep looking for complete nested pickles when a ZIP header or other binary prefix forms an incomplete pickle with a persistent ID. Preserve the callback warning, combine duplicate critical findings for the incomplete prefix, and report a byte limit only when it truncated the probe.
- PickleScan now distinguishes global references found after the opcode limit even when they share an offset. Stable identifiers in the messages help downstream reports retain separate findings across decoded streams and duplicate archive members.

  If you also use ModelAudit, upgrade it with its dependencies and run `python -m pip check`. Earlier ModelAudit releases require PickleScan below 0.3.0 and can hide critical references when archive entries share a name and opcode offset. Rescan affected archives after upgrading.

- PickleScan now limits the work and memory used to check overlapping global references and repeated memo reads after the opcode or time limit. Reports retain earlier findings and include a `post_budget_global_limit` notice when these checks lose coverage.

  The fallback also resolves memoized global names correctly after a duplicated dictionary or an overwrite of a sparse memo slot. Rescan files that previously reached the opcode or time limit to check for missed dangerous references.

- Preserve NumPy and SciPy call-graph findings across circular imports and recognize NumPy 2.6's native method dispatcher.
- Prevent companion analysis from importing project-supplied helpers when inspecting source, ZIP paths and distribution records. Isolated workers respect the scan deadline and the interpreter's integer conversion limit.
- Reject ambiguous checkpoint layouts and conflicting ZIP member names. Skip unsupported PyTorch ZIP compression methods before decoding, preserve readable pickle findings, and report incomplete coverage without trusting partial storage metadata.
- Resolve padded pickle memo indices and preserve future callback identity across reassigned slots. For ambiguous legacy tuple selectors, compare bounded text candidates and retain a likely dangerous global. Diverging interpretations leave coverage incomplete.
- Track reconstructed class arguments, legacy pickle calls, live namespace writes, and mutable container aliases. Detect collection callbacks installed through restored instance state when later pickle operations invoke them.

### Other changes

- Avoid warnings for trusted NumPy array reconstruction in protocol 4 pickles that use `STACK_GLOBAL`. [#2395](https://github.com/promptfoo/modelaudit/issues/2395)
- After reaching the opcode limit, the raw pickle scan now reuses line boundaries when checking possible global references. Repeated markers in an unterminated line no longer cause repeated searches through the remaining bytes. When both passes detect the same GLOBAL or INST, one finding remains at the opcode position with the structured evidence. Raw-only matches retain the original module position.
- Nested pickle detection now checks extension and binary opcodes in byte order without repeatedly searching the same bytes for absent markers.
- PickleScan now checks deeply nested mapping lookups and aliases iteratively. It preserves the traversal limit and reports incomplete analysis when a lookup exceeds that limit.
- PickleScan now handles single and batched PyTorch dictionary writes together. A malformed operation that drops a storage reference still prevents trust in later tensor rebuilds.
- PickleScan uses a single bounded reader for opcode operands and shares stream handling across complete and partial scans. Import analysis and nested payload probes reuse their evidence while preserving separate failure and coverage diagnostics.

  If a custom stream returns more bytes than requested at the scan boundary, PickleScan keeps the findings from the returned data and reports incomplete coverage without another read. Custom readers should honor the size passed to `read`.

<details>
<summary>All changes</summary>

### ⚠ BREAKING CHANGES

- retain distinct archive findings across both packages and rotate the cache schema ([#2355](https://github.com/promptfoo/modelaudit/issues/2355))

### Bug Fixes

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
- retain distinct archive findings across both packages and rotate the cache schema ([#2355](https://github.com/promptfoo/modelaudit/issues/2355)) ([00a43f7](https://github.com/promptfoo/modelaudit/commit/00a43f75a5356d80e15b78d0267db0b0593ff74c))
- **scanners:** enforce archive and companion checks in ModelAudit ([#2367](https://github.com/promptfoo/modelaudit/issues/2367)) ([63e6a8d](https://github.com/promptfoo/modelaudit/commit/63e6a8d4fef9d70188588076075cacb9b12f39c2))

[Full comparison](https://github.com/promptfoo/modelaudit/compare/modelaudit-picklescan-v0.2.1...modelaudit-picklescan-v0.3.0)

</details>

## [0.2.1](https://github.com/promptfoo/modelaudit/compare/modelaudit-picklescan-v0.2.0...modelaudit-picklescan-v0.2.1) (2026-12-14)

<!-- release-note-source: 496d9bff44261bff95f04f34bba9681c2f2f4a26 -->

<!-- release-note-entries: 0 -->

### Changes

- reuse syntax and bytecode in pickle call graph analysis ([#2216](https://github.com/promptfoo/modelaudit/issues/2216)) ([7427e63](https://github.com/promptfoo/modelaudit/commit/7427e6306f7648ace484923c0e4160dd6b02a70e))

<details>
<summary>All changes</summary>

### Performance Improvements

- reuse syntax and bytecode in pickle call graph analysis ([#2216](https://github.com/promptfoo/modelaudit/issues/2216)) ([7427e63](https://github.com/promptfoo/modelaudit/commit/7427e6306f7648ace484923c0e4160dd6b02a70e))

[Full comparison](https://github.com/promptfoo/modelaudit/compare/modelaudit-picklescan-v0.2.0...modelaudit-picklescan-v0.2.1)

</details>

## [0.2.0](https://github.com/promptfoo/modelaudit/compare/modelaudit-picklescan-v0.1.17...modelaudit-picklescan-v0.2.0) (2026-12-12)

<!-- release-note-source: 318123ac6661a80390905339a635b4c67388eb05 -->

<!-- release-note-entries: 3 -->

### Upgrade notes

- PickleScan now requires Python 3.11 or newer. Upgrade from Python 3.10 before installing this release. The native wheels keep the `cp310-abi3` tag.

### Other changes

- Avoid deep recursion when expanding a PyTorch ZIP storage probe filled with repeated NONE values.
- Speed up pickle scans that repeatedly analyze the same Python function by reusing its assignment and loop nodes.

<details>
<summary>All changes</summary>

### ⚠ BREAKING CHANGES

- ModelAudit and PickleScan require Python 3.11 or newer.

### Features

- require Python 3.11 or newer ([#2179](https://github.com/promptfoo/modelaudit/issues/2179)) ([318123a](https://github.com/promptfoo/modelaudit/commit/318123ac6661a80390905339a635b4c67388eb05))

### Bug Fixes

- bound trusted pickle probe work and isolate scanner tests ([#2177](https://github.com/promptfoo/modelaudit/issues/2177)) ([a668b18](https://github.com/promptfoo/modelaudit/commit/a668b185b39b525ab04394e726c271a009179261))

### Performance Improvements

- reuse assignment walks during call graph analysis ([#2182](https://github.com/promptfoo/modelaudit/issues/2182)) ([c34a48b](https://github.com/promptfoo/modelaudit/commit/c34a48bdfac8448d1c276ca5d09ee5f74e540bd8))
- reuse instruction paths for the original ZIP reader ([#2150](https://github.com/promptfoo/modelaudit/issues/2150)) ([f886a92](https://github.com/promptfoo/modelaudit/commit/f886a929a971570c1fa8c8fe9e14fdba34495b27))

[Full comparison](https://github.com/promptfoo/modelaudit/compare/modelaudit-picklescan-v0.1.17...modelaudit-picklescan-v0.2.0)

</details>

## [0.1.17](https://github.com/promptfoo/modelaudit/compare/modelaudit-picklescan-v0.1.16...modelaudit-picklescan-v0.1.17) (2026-11-30)

<!-- release-note-source: 359e72d5813c330d29ff2894a76a2c3333110a80 -->

<!-- release-note-entries: 7 -->

### Security

- Check adjacent Python bytecode with bounded reads. A changed or nonregular cache file prevents the scanner from trusting the adjacent source.
- Detect pickles that load code through Python 3.15 lazy imports, including calls through aliases and wrapper functions.
  On Python 3.15, keep analyzing calls in imported modules when their bytecode cache matches the source.
- Flag calls to Python 3.15’s `__lazy_import__` in plain or Base64-encoded pickle strings, including PyTorch storage members.
- Pickle scans now check Python source encoding declarations before trusting a referenced module. They treat unsupported encodings and bytecode caches that could require excessive compilation of nested `finally` blocks as untrusted.

### Other changes

- Missing-source notices now record whether the rest of the pickle analysis was complete so archive scanners can resolve verified loader references without clearing unrelated coverage gaps.
- Reduce peak memory when scanning PyTorch storage literals with many line continuations or whitespace runs.
- Verify installed PyTorch source hashes and bytecode caches when ModelAudit checks legacy tensor reconstruction.

<details>
<summary>All changes</summary>

### Features

- support CPython 3.15 and detect deferred imports in pickle scans ([#2059](https://github.com/promptfoo/modelaudit/issues/2059)) ([59ea813](https://github.com/promptfoo/modelaudit/commit/59ea813feafac3b405a745bb2500b1db119fb182))

### Bug Fixes

- **picklescan:** detect lazy import calls and share PyTorch literal matching ([#2069](https://github.com/promptfoo/modelaudit/issues/2069)) ([48c8bad](https://github.com/promptfoo/modelaudit/commit/48c8bad3f205faa9ee1fac978a9bfe36821e1f35))
- **picklescan:** share bounded reads for bytecode and scan cache validation ([#2075](https://github.com/promptfoo/modelaudit/issues/2075)) ([216377d](https://github.com/promptfoo/modelaudit/commit/216377ddb146f43073cc119ed9f1f80d32ff131f))
- **picklescan:** validate source encodings and limit bytecode recompilation ([#2078](https://github.com/promptfoo/modelaudit/issues/2078)) ([acde5b2](https://github.com/promptfoo/modelaudit/commit/acde5b22b023b6c7749204c48ebc2cfd59baad7e))
- **pytorch:** clear warnings for verified legacy model loading ([#2101](https://github.com/promptfoo/modelaudit/issues/2101)) ([e4249ff](https://github.com/promptfoo/modelaudit/commit/e4249ff469f62195561606160cf935eea9a6d81c))
- **pytorch:** stop searching verified numeric weights for standalone pickles ([#2092](https://github.com/promptfoo/modelaudit/issues/2092)) ([342a28d](https://github.com/promptfoo/modelaudit/commit/342a28d5a60fc023553ff8b06a32644025afa112))

[Full comparison](https://github.com/promptfoo/modelaudit/compare/modelaudit-picklescan-v0.1.16...modelaudit-picklescan-v0.1.17)

</details>

## [0.1.16](https://github.com/promptfoo/modelaudit/compare/modelaudit-picklescan-v0.1.15...modelaudit-picklescan-v0.1.16) (2026-11-20)

<!-- release-note-source: 9415dfd72ec870ed3506e6527718692adefcf2f8 -->

<!-- release-note-entries: 1 -->

### Other changes

- Stop flagging ordinary checkpoint reconstruction by trusted PyTorch, NumPy, Transformers and Accelerate installations.

<details>
<summary>All changes</summary>

### Bug Fixes

- stop flagging normal PyTorch and Transformers checkpoints ([#2051](https://github.com/promptfoo/modelaudit/issues/2051)) ([f10748f](https://github.com/promptfoo/modelaudit/commit/f10748f32c5a2f5c1f3bd07ac283eab91a6ae12b))

[Full comparison](https://github.com/promptfoo/modelaudit/compare/modelaudit-picklescan-v0.1.15...modelaudit-picklescan-v0.1.16)

</details>

## [0.1.15](https://github.com/promptfoo/modelaudit/compare/modelaudit-picklescan-v0.1.14...modelaudit-picklescan-v0.1.15) (2026-11-18)

<!-- release-note-source: 754c59bb7c0b7de016efa2f0539c87980510db9c -->

<!-- release-note-entries: 1 -->

### Bug fix

- Pickle scans avoid a false oversized frame warning when encoded data resembles a nested pickle with an invalid persistent ID. [#2022](https://github.com/promptfoo/modelaudit/pull/2022)

<details>
<summary>All changes</summary>

### Bug Fixes

- **picklescan:** qualify frame warnings from encoded probes ([#2022](https://github.com/promptfoo/modelaudit/issues/2022)) ([098e156](https://github.com/promptfoo/modelaudit/commit/098e15605af4e789185ee70d9cf7a39f69dba687))
- **pytorch:** attribute verified legacy TorchScript controls to the native loader ([#2025](https://github.com/promptfoo/modelaudit/issues/2025)) ([78936e3](https://github.com/promptfoo/modelaudit/commit/78936e307bbd71320f9d6e2d8f335dddbc3e3fa5))

[Full comparison](https://github.com/promptfoo/modelaudit/compare/modelaudit-picklescan-v0.1.14...modelaudit-picklescan-v0.1.15)

</details>

## [0.1.14](https://github.com/promptfoo/modelaudit/compare/modelaudit-picklescan-v0.1.13...modelaudit-picklescan-v0.1.14) (2026-11-09)

<!-- release-note-source: 8580203074372f6749ce018943bf5710c78eab0f -->

<!-- release-note-entries: 8 -->

### Highlights

- Include bounded changed-context and source-fingerprint details when call-graph analysis fails closed because its source snapshot becomes unstable. Refresh shared source snapshots before the first pickle report so earlier import-context changes do not cause false incomplete scans. [#1931](https://github.com/promptfoo/modelaudit/issues/1931)
- Distinguish non-allowlisted globals used in pickle invocations from import-only references in warning messages and explanations. [#1951](https://github.com/promptfoo/modelaudit/issues/1951)

<details>
<summary>Other changes</summary>

- Reject non-ASCII protocol 0 persistent IDs so an invalid operand inside tensor storage no longer produces a nested persistent-ID finding. [#1956](https://github.com/promptfoo/modelaudit/issues/1956)
- Validate storage IDs in large PyTorch tensor batches and legacy TorchScript v1 parameter mappings with a separate budget of 256,000 metadata opcodes and two million provenance-node visits per archive. Member discovery limits and coverage diagnostics still apply. [#1957](https://github.com/promptfoo/modelaudit/issues/1957)
- Show the REDUCE byte position and requested spelling when a pickle calls `_codecs.encode` with a Latin-1 text encoding. The warning explains how the consumer selects the encoder. [#1969](https://github.com/promptfoo/modelaudit/issues/1969)
- PickleScan reports the original byte position of references invoked after the opcode budget, including separate occurrences of the same global. [#1997](https://github.com/promptfoo/modelaudit/issues/1997)
- The native scanner uses less memory when scanning repeated global references and avoids copying reducer arguments while identifying their result types. [#2018](https://github.com/promptfoo/modelaudit/issues/2018)
- NumPy reconstruction checks scan concatenated pickle streams without copying the remaining input after each stream. [#2019](https://github.com/promptfoo/modelaudit/issues/2019)

</details>

<details>
<summary>All changes</summary>

### Features

- **release:** build reviewed package notes with Towncrier ([#1981](https://github.com/promptfoo/modelaudit/issues/1981)) ([828ee0a](https://github.com/promptfoo/modelaudit/commit/828ee0ac4ca180b40357c0fb3cc68b3d19b70652))

### Bug Fixes

- **picklescan:** describe non-allowlisted globals used in invocations ([#1951](https://github.com/promptfoo/modelaudit/issues/1951)) ([4b7cd0a](https://github.com/promptfoo/modelaudit/commit/4b7cd0ab91d5daca7f7ce3c6ee3e008963bd3de4))
- **picklescan:** preserve reference positions across the opcode budget ([#1997](https://github.com/promptfoo/modelaudit/issues/1997)) ([c700103](https://github.com/promptfoo/modelaudit/commit/c700103b8026998a640280c9d4c703758d4ed0dc))
- **picklescan:** refresh report context and explain stability failures ([#1931](https://github.com/promptfoo/modelaudit/issues/1931)) ([f9d9fff](https://github.com/promptfoo/modelaudit/commit/f9d9fffba0fad3e3cfbbebb3596f33773b238273))
- **picklescan:** reject non-ASCII protocol 0 persistent IDs ([#1956](https://github.com/promptfoo/modelaudit/issues/1956)) ([e4cfd66](https://github.com/promptfoo/modelaudit/commit/e4cfd667dea45175f0cb87e63c4c490d53d502f5))
- **picklescan:** report observed Latin-1 codec requests ([#1969](https://github.com/promptfoo/modelaudit/issues/1969)) ([76e1a8c](https://github.com/promptfoo/modelaudit/commit/76e1a8c9b754070e002893445fcf4cc868e6736f))
- **picklescan:** validate storage IDs in large PyTorch checkpoints ([#1957](https://github.com/promptfoo/modelaudit/issues/1957)) ([adc0dc4](https://github.com/promptfoo/modelaudit/commit/adc0dc47eea2e5843221143b07062cdd9ced4c44))

### Performance Improvements

- **picklescan:** avoid redundant work when building reports ([#2001](https://github.com/promptfoo/modelaudit/issues/2001)) ([a5ef97b](https://github.com/promptfoo/modelaudit/commit/a5ef97b1121147a5b1f88c2de89b7b76eafff332))
- **picklescan:** avoid repeated copies while traversing pickle streams ([#2019](https://github.com/promptfoo/modelaudit/issues/2019)) ([e4230d6](https://github.com/promptfoo/modelaudit/commit/e4230d65d09fd7eefc96b50b19a68be353704cb1))
- **picklescan:** bound reference tracking and avoid reducer operand copies ([#2018](https://github.com/promptfoo/modelaudit/issues/2018)) ([31d8520](https://github.com/promptfoo/modelaudit/commit/31d85203686d18affc3dfb664d683b9956c46a8d))

[Full comparison](https://github.com/promptfoo/modelaudit/compare/modelaudit-picklescan-v0.1.13...modelaudit-picklescan-v0.1.14)

</details>

## [0.1.13](https://github.com/promptfoo/modelaudit/compare/modelaudit-picklescan-v0.1.12...modelaudit-picklescan-v0.1.13) (2026-11-06)

### Highlights

- Use the standalone scanner with standard CPython 3.14, including detection through lazy annotation helpers. Python 3.10 remains supported.
- Preserve detections through Click 8.5 compatibility exports. Ordinary license text in an archive no longer produces a pickle finding solely from an invalid opcode sequence.
- Track up to 2,048 entries per pickle dictionary within the existing 4 MiB aggregate budget. Entry-limit notices include the observed count and limit.

### Upgrade notes

- Building the native extension from source requires Rust 1.85 or newer for PyO3 0.30. Installing a supported prebuilt wheel does not require Rust.

<details>
<summary>All changes</summary>

### Features

- **python:** support standard CPython 3.14 in ModelAudit ([#1908](https://github.com/promptfoo/modelaudit/issues/1908)) ([58a6784](https://github.com/promptfoo/modelaudit/commit/58a67841beb8eab124dcfad457bb281597d50e75))

### Bug Fixes

- **ci:** restore Click 8.5 scanning and Windows fixtures ([#1906](https://github.com/promptfoo/modelaudit/issues/1906)) ([f996f12](https://github.com/promptfoo/modelaudit/commit/f996f12c7f3b3f338844a4380639cadc095a9c1f))
- **deps:** update rust crate pyo3 to 0.30.0 ([#1914](https://github.com/promptfoo/modelaudit/issues/1914)) ([415819f](https://github.com/promptfoo/modelaudit/commit/415819fa0b58d097dd201c0fa3f41eba33431c78))
- improve scanner coverage and preserve per-member diagnostics ([#1942](https://github.com/promptfoo/modelaudit/issues/1942)) ([71aa359](https://github.com/promptfoo/modelaudit/commit/71aa359096c83f84b8fc3831171f63ccb6a60d47))
- **picklescan:** restore Click 8.5 detection and Windows test portability ([#1864](https://github.com/promptfoo/modelaudit/issues/1864)) ([2838c99](https://github.com/promptfoo/modelaudit/commit/2838c9978c2254ae699c63712b311b2491d047a7))
- **picklescan:** support standard CPython 3.14 ([#1907](https://github.com/promptfoo/modelaudit/issues/1907)) ([5cda52b](https://github.com/promptfoo/modelaudit/commit/5cda52b0698109e479d10394579cf2128bf3d577))
- **routing:** avoid pickle false positives on license text ([#1911](https://github.com/promptfoo/modelaudit/issues/1911)) ([6128247](https://github.com/promptfoo/modelaudit/commit/6128247b084f3bb64724706ab037c7de8ab242f5))

[Detailed scanner changes at the release tag](https://github.com/promptfoo/modelaudit/blob/modelaudit-picklescan-v0.1.13/packages/modelaudit-picklescan/CHANGELOG.md#unreleased) · [Full comparison](https://github.com/promptfoo/modelaudit/compare/modelaudit-picklescan-v0.1.12...modelaudit-picklescan-v0.1.13)

</details>

## [0.1.12](https://github.com/promptfoo/modelaudit/compare/modelaudit-picklescan-v0.1.11...modelaudit-picklescan-v0.1.12) (2026-10-06)

### Fixed

- Reuse scalar-stream skipping during nested storage probes and bound matcher repetition memory so long runs of harmless scalar pickles do not delay scan timeout handling; preserve nested payload detection.
- Refresh cached import-directory snapshots between scans so an earlier directory change does not cause a false incomplete call-graph result when Python refreshes its import cache.

### Bug Fixes

- **picklescan:** bound repeated scalar probe work ([#1878](https://github.com/promptfoo/modelaudit/issues/1878)) ([3b63c24](https://github.com/promptfoo/modelaudit/commit/3b63c240906122cbd95f573baa3c82901a38b0cf))
- refresh importer snapshots between pickle scans ([#1877](https://github.com/promptfoo/modelaudit/issues/1877)) ([9b60dd2](https://github.com/promptfoo/modelaudit/commit/9b60dd239f7b0bd20a6016afda97275c7b40bb4f))

## [0.1.11](https://github.com/promptfoo/modelaudit/compare/modelaudit-picklescan-v0.1.10...modelaudit-picklescan-v0.1.11) (2026-10-03)

### Bug Fixes

- **picklescan:** avoid scalar storage pickle false positives ([#1842](https://github.com/promptfoo/modelaudit/issues/1842)) ([7408ed1](https://github.com/promptfoo/modelaudit/commit/7408ed1ac48a202ba931a2d6efc5ac79dde4d8ed))
- **picklescan:** diagnose Windows call-graph source-stability failures ([#1789](https://github.com/promptfoo/modelaudit/issues/1789)) ([89b5024](https://github.com/promptfoo/modelaudit/commit/89b50246fc9226770d46b26e8582a6d161dc0244))
- **picklescan:** preserve nested storage probe coverage ([#1846](https://github.com/promptfoo/modelaudit/issues/1846)) ([28ad1c9](https://github.com/promptfoo/modelaudit/commit/28ad1c9b5c7b98d76b4b3db466f5c55526fd3fa7))
- **picklescan:** safely parse bounded PyTorch tensor batches ([#1783](https://github.com/promptfoo/modelaudit/issues/1783)) ([705059c](https://github.com/promptfoo/modelaudit/commit/705059c4280056a4b72106fbd474c00e270ecf0b))
- preserve PyTorch storage import trust ([#1841](https://github.com/promptfoo/modelaudit/issues/1841)) ([a2f040e](https://github.com/promptfoo/modelaudit/commit/a2f040e5af66bde03cc31ffc3ee545dd8d96fa26))
- Ignore canonical PyTorch storage persistent-ID globals during source-sensitive call-graph enrichment.
- Report which snapshot gate invalidated a shared call-graph source-stability failure.
- Validate bounded batched PyTorch state-dictionary entries without falsely flagging canonical tensor reconstruction.
- Keep scanning PyTorch storage members when hidden pickle, encoded literal, frame-first, or malformed-separator payloads cross trusted probe boundaries.
- Preserve call-graph coverage for source-backed builtin aliases and non-canonical stdlib mailbox constructors.

## [0.1.10](https://github.com/promptfoo/modelaudit/compare/modelaudit-picklescan-v0.1.9...modelaudit-picklescan-v0.1.10) (2026-07-22)

### Bug Fixes

- **picklescan:** recognize uv bytes-encoded package overlays ([#1777](https://github.com/promptfoo/modelaudit/issues/1777)) ([e9910fa](https://github.com/promptfoo/modelaudit/commit/e9910fac59db6fe0d286504cc6b85ac380617e0a))

## [0.1.9](https://github.com/promptfoo/modelaudit/compare/modelaudit-picklescan-v0.1.8...modelaudit-picklescan-v0.1.9) (2026-07-20)

### Bug Fixes

- **picklescan:** preserve POSIX ctime checks ([#1719](https://github.com/promptfoo/modelaudit/issues/1719)) ([cbde525](https://github.com/promptfoo/modelaudit/commit/cbde5250755288d783467420990bd9c5c15e4631))
- **picklescan:** restore standalone CI ([#1742](https://github.com/promptfoo/modelaudit/issues/1742)) ([88632fe](https://github.com/promptfoo/modelaudit/commit/88632fe3eb113416e34cb911952ce0a56779e4fb))
- resolve reviewed runtime `hasattr(typing, ...)` guards before flattening module scope so current `typing_extensions.get_type_hints` remains connected to its evaluation sinks
- restore cross-platform nightly CI safety ([#1704](https://github.com/promptfoo/modelaudit/issues/1704)) ([9df81da](https://github.com/promptfoo/modelaudit/commit/9df81dab9aed308024b814afddb617eee6ab3b1a))

## [0.1.8](https://github.com/promptfoo/modelaudit/compare/modelaudit-picklescan-v0.1.7...modelaudit-picklescan-v0.1.8) (2026-06-25)

### Bug Fixes

- **picklescan:** restore Windows call-graph detection via cross-view stat identity ([#1715](https://github.com/promptfoo/modelaudit/issues/1715)) ([51c0074](https://github.com/promptfoo/modelaudit/commit/51c00742ad1c090e5a3f61c1f0c6662e66d06a40))

## [0.1.7](https://github.com/promptfoo/modelaudit/compare/modelaudit-picklescan-v0.1.6...modelaudit-picklescan-v0.1.7) (2026-06-24)

### Bug Fixes

- bound picklescan pytorch zip members ([#1569](https://github.com/promptfoo/modelaudit/issues/1569)) ([322c01b](https://github.com/promptfoo/modelaudit/commit/322c01b5be89e22043cee4f414eeebb502a59df6))
- bound protocol0 line operands ([#1534](https://github.com/promptfoo/modelaudit/issues/1534)) ([95e27df](https://github.com/promptfoo/modelaudit/commit/95e27dff409b0229bd3f3984a87759640a012454))
- contextualize SafeTensors license metadata ([#1661](https://github.com/promptfoo/modelaudit/issues/1661)) ([0904a91](https://github.com/promptfoo/modelaudit/commit/0904a91c414eac1bcc6cffdef528c56d160cc5fa))
- **deps:** update rust crate pyo3 to 0.29.0 [security] ([#1677](https://github.com/promptfoo/modelaudit/issues/1677)) ([a2fe49c](https://github.com/promptfoo/modelaudit/commit/a2fe49cd7fe9ef3c8d2946d1bac90344631441b2))
- fail closed on nested protocol0 operand limits ([#1536](https://github.com/promptfoo/modelaudit/issues/1536)) ([c018c26](https://github.com/promptfoo/modelaudit/commit/c018c2652b55dec69aaa391882862f4c455bd8bd))
- harden picklescan spec resolution ([#1568](https://github.com/promptfoo/modelaudit/issues/1568)) ([b5b1355](https://github.com/promptfoo/modelaudit/commit/b5b1355528383bde54f20448ff49c14d64acd97d))
- invalidate pickle cache on source changes ([#1447](https://github.com/promptfoo/modelaudit/issues/1447)) ([beac45c](https://github.com/promptfoo/modelaudit/commit/beac45c4b7d5c5920f36192072eacab45c126f18))
- isolate legacy pytorch storage controls ([#1699](https://github.com/promptfoo/modelaudit/issues/1699)) ([1a9b556](https://github.com/promptfoo/modelaudit/commit/1a9b556ad33bfb7ef89dfa2514f209e38f9f8674))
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
- **pytorch:** aggregate exact pickle opcodes ([#1611](https://github.com/promptfoo/modelaudit/issues/1611)) ([3728964](https://github.com/promptfoo/modelaudit/commit/37289644f219a57e4c043dcc083c3eea434aaca3))
- **pytorch:** trust referenced storage members ([#1654](https://github.com/promptfoo/modelaudit/issues/1654)) ([3a4f64b](https://github.com/promptfoo/modelaudit/commit/3a4f64bf6c05c32bc77b662cf0b6d23e0575bac7))
- reject undersized nested pickle budgets ([#1532](https://github.com/promptfoo/modelaudit/issues/1532)) ([0ce9bf3](https://github.com/promptfoo/modelaudit/commit/0ce9bf37a4a26e50c9c7d1a10d2023ee12cb7755))
- restore main CI coverage ([#1606](https://github.com/promptfoo/modelaudit/issues/1606)) ([c81db69](https://github.com/promptfoo/modelaudit/commit/c81db697363f5b50187a1b555b8adcf2f2a38c0d))
- **routing:** prefer validated safetensors framing ([#1612](https://github.com/promptfoo/modelaudit/issues/1612)) ([2f782ba](https://github.com/promptfoo/modelaudit/commit/2f782ba1f18ab5aac4716c8c7ac6f0a16f0c6f60))
- strictly pin picklescan maturin backend ([#1531](https://github.com/promptfoo/modelaudit/issues/1531)) ([ac07522](https://github.com/promptfoo/modelaudit/commit/ac07522e39398d94e334fbc3d688a6ec5b10dff2))
- **text:** validate basic auth credential context ([#1669](https://github.com/promptfoo/modelaudit/issues/1669)) ([a675581](https://github.com/promptfoo/modelaudit/commit/a675581e3a448a0ddade29d3b051c1d5fbb6b56e))
- validate pickle getattr reconstruction ([c6c4713](https://github.com/promptfoo/modelaudit/commit/c6c4713f3240012888ad5d8915bf5726e4e86c6d))

### Documentation

- add agent trace lessons ([#1627](https://github.com/promptfoo/modelaudit/issues/1627)) ([cadc17d](https://github.com/promptfoo/modelaudit/commit/cadc17d2e85a150fcb8a6571b17448c7b77ce2fc))

### Bug Fixes

- ignore executable-looking terms inside inert URL string literals while preserving network reducer detections
- isolate canonical legacy PyTorch storage globals across concatenated control pickle streams before source-sensitive call-graph enrichment while malformed tails still fail closed
- mirror cached path-importer semantics for call-graph origin proofs and shared snapshots with symlink-sensitive lexical paths, loaded-package contexts, bounded memoized `FileFinder` summaries, preflighted and archive-validated ZIP directories, and startup-frozen distribution roots across Python 3.10-3.13, failing closed on cached misses and untrusted earlier finders while preserving trusted earlier resolutions and metadata-only finder removal
- suppress canonical PyTorch tensor rebuild warnings only for validated unloaded-runtime ZIP `data.pkl` storage context
- suppress installed source-trusted inert Hugging Face training metadata and safe NumPy ndarray reconstruction noise while keeping default-install, unresolved, rebound, or shadowed framework metadata suspicious
- skip PyTorch ZIP tensor storage members referenced by `data.pkl` during hidden-pickle discovery while preserving inconclusive outcomes for ambiguous storage evidence
- avoid critical `getattr` findings for proven Ultralytics `Detect.forward` reconstruction while preserving unsafe traversal controls
- avoid routing trusted NumPy extension reconstruction exports through module `__getattr__` fallbacks while preserving legacy dotted-`GLOBAL` hook detection
- preserve nested and aliased callable opcode evidence for downstream scanners

## [0.1.6](https://github.com/promptfoo/modelaudit/compare/modelaudit-picklescan-v0.1.5...modelaudit-picklescan-v0.1.6) (2026-06-05)

### Bug Fixes

- avoid pickle meta-path source probing ([#1493](https://github.com/promptfoo/modelaudit/issues/1493)) ([a31df76](https://github.com/promptfoo/modelaudit/commit/a31df7630614cf35d47031c92e4d735eb049c33e))
- bound native picklescan state simulation ([#1501](https://github.com/promptfoo/modelaudit/issues/1501)) ([f4c9cdf](https://github.com/promptfoo/modelaudit/commit/f4c9cdf0f13141e31f285d6d9fd249e6af90dd4b))
- detect dynamic picklescan protocol hooks ([#1375](https://github.com/promptfoo/modelaudit/issues/1375)) ([400c132](https://github.com/promptfoo/modelaudit/commit/400c132628dd4cd31e243e4e9c46cdb5af1db46a))
- detect newline-separated picklescan calls ([#1481](https://github.com/promptfoo/modelaudit/issues/1481)) ([8dcbbb1](https://github.com/promptfoo/modelaudit/commit/8dcbbb1776e68d1317b0f8c94807ebb20bac24cc))
- fail closed on encoded nested probe cap ([6633dac](https://github.com/promptfoo/modelaudit/commit/6633dac9d284b4f3bcd994349cb2d16306e01842))
- fail closed on pickle import reference truncation ([#1449](https://github.com/promptfoo/modelaudit/issues/1449)) ([5ddac28](https://github.com/promptfoo/modelaudit/commit/5ddac28195813e8f5cb425a158b7c1f5d03caa79))
- fail closed on protocol 5 pickle buffers ([#1450](https://github.com/promptfoo/modelaudit/issues/1450)) ([e696a1f](https://github.com/promptfoo/modelaudit/commit/e696a1ff9452c9b9a7156325a1ff791f8ecd8ac6))
- flag import-only custom pickle globals ([#1499](https://github.com/promptfoo/modelaudit/issues/1499)) ([ca3a476](https://github.com/promptfoo/modelaudit/commit/ca3a4768b2dd691fb03f98da24d17a655a378162))
- flag oversized pickle frames as tampered ([#1448](https://github.com/promptfoo/modelaudit/issues/1448)) ([c4758fd](https://github.com/promptfoo/modelaudit/commit/c4758fdc66dd831e346a5445c60a02c55fe6186a))
- redact Keras evidence secrets ([#1475](https://github.com/promptfoo/modelaudit/issues/1475)) ([37eda4e](https://github.com/promptfoo/modelaudit/commit/37eda4e69404458d14aeba95f64a03de97761891))
- resolve follow-up quality findings ([#1222](https://github.com/promptfoo/modelaudit/issues/1222)) ([2968961](https://github.com/promptfoo/modelaudit/commit/2968961a40adf5c9e9333d1a2c601cc9aca7fa4e))
- **routing:** preserve Torch7 findings in Llamafile polyglots ([#1376](https://github.com/promptfoo/modelaudit/issues/1376)) ([2e95c88](https://github.com/promptfoo/modelaudit/commit/2e95c88eb37043a72551a636e30e9df54e72f486))
- scan raw nested pickles in unicode strings ([#1461](https://github.com/promptfoo/modelaudit/issues/1461)) ([4278da9](https://github.com/promptfoo/modelaudit/commit/4278da93863ae5972de9e79eddc06bd5692974b5))
- terminate call-graph alias fixpoint on oscillating rebinds ([#1247](https://github.com/promptfoo/modelaudit/issues/1247)) ([#1259](https://github.com/promptfoo/modelaudit/issues/1259)) ([89895a4](https://github.com/promptfoo/modelaudit/commit/89895a4c646feabb98888fece9cf12ef283d351e))

### Performance Improvements

- reuse call graph analysis in directory scans ([#1266](https://github.com/promptfoo/modelaudit/issues/1266)) ([2f01ddf](https://github.com/promptfoo/modelaudit/commit/2f01ddfc88d1b625687867b6745237fe25aa3bb3))

### Documentation

- align picklescan version guidance ([#1279](https://github.com/promptfoo/modelaudit/issues/1279)) ([a53eb11](https://github.com/promptfoo/modelaudit/commit/a53eb112fcbdf4d6baca1ae0124aba8129cb95e1))

## [0.1.5](https://github.com/promptfoo/modelaudit/compare/modelaudit-picklescan-v0.1.4...modelaudit-picklescan-v0.1.5) (2026-05-03)

### Bug Fixes

- address ai quality findings ([#1218](https://github.com/promptfoo/modelaudit/issues/1218)) ([30f4ef2](https://github.com/promptfoo/modelaudit/commit/30f4ef246f7e26a4c6f85e684bfb35ceaea7c43d))
- clear remaining security-quality findings ([#1219](https://github.com/promptfoo/modelaudit/issues/1219)) ([259f931](https://github.com/promptfoo/modelaudit/commit/259f931fa573e234734b7d72850e0ca09d775f45))

### Performance Improvements

- cache call graph call nodes ([#1215](https://github.com/promptfoo/modelaudit/issues/1215)) ([aa52759](https://github.com/promptfoo/modelaudit/commit/aa52759aabaac335b87e30e2cbf042d141dc4e9f))
- cache function import aliases ([#1214](https://github.com/promptfoo/modelaudit/issues/1214)) ([d56eef2](https://github.com/promptfoo/modelaudit/commit/d56eef2de18652fee1a759642165e404b8202be9))
- cache parameter controlled names ([#1213](https://github.com/promptfoo/modelaudit/issues/1213)) ([41b8f45](https://github.com/promptfoo/modelaudit/commit/41b8f4541c9b62204c74c04199931ef0484ba1a5))
- cache split call graph names ([#1212](https://github.com/promptfoo/modelaudit/issues/1212)) ([77ab177](https://github.com/promptfoo/modelaudit/commit/77ab17782f23de46c57f6e2a7302a539fb0bfb98))
- reuse call graph controlled names ([#1198](https://github.com/promptfoo/modelaudit/issues/1198)) ([84e6a9b](https://github.com/promptfoo/modelaudit/commit/84e6a9bd841095917e2199e9004759bcbe9c0eb3))
- reuse call graph module parses ([#1167](https://github.com/promptfoo/modelaudit/issues/1167)) ([0822b40](https://github.com/promptfoo/modelaudit/commit/0822b4043db270882b8fd14ff04de1cf3d3fb134))
- share call graph caches within reports ([#1156](https://github.com/promptfoo/modelaudit/issues/1156)) ([b16d37c](https://github.com/promptfoo/modelaudit/commit/b16d37c3b4439b4e6d966b8b9624642307c2a322))
- share getattr assignment candidates ([#1199](https://github.com/promptfoo/modelaudit/issues/1199)) ([5d12903](https://github.com/promptfoo/modelaudit/commit/5d1290330328ad4fb6e6f88bddc34e7bfba9d310))
- skip call graph enrichment in pickle validation ([#1196](https://github.com/promptfoo/modelaudit/issues/1196)) ([2347d80](https://github.com/promptfoo/modelaudit/commit/2347d80a2d110f582c188679b4a0c04489779745))

## [0.1.4](https://github.com/promptfoo/modelaudit/compare/modelaudit-picklescan-v0.1.3...modelaudit-picklescan-v0.1.4) (2026-05-01)

### Bug Fixes

- cover eager statistics consumers in picklescan ([#1148](https://github.com/promptfoo/modelaudit/issues/1148)) ([0d5ea8e](https://github.com/promptfoo/modelaudit/commit/0d5ea8e5a0be4f96d3ca97c55640cdb35b55215c))
- detect nested brace-format mapping lookups ([#1151](https://github.com/promptfoo/modelaudit/issues/1151)) ([fc296ad](https://github.com/promptfoo/modelaudit/commit/fc296adaa97815b4067f0a764e653cdf777a5724))
- fail closed on call graph errors ([#1143](https://github.com/promptfoo/modelaudit/issues/1143)) ([1a08449](https://github.com/promptfoo/modelaudit/commit/1a084493b16b5c62b0cd7022b79e60795e88b07b))
- fail closed on unanalyzable call graphs ([#1108](https://github.com/promptfoo/modelaudit/issues/1108)) ([dcb8bbe](https://github.com/promptfoo/modelaudit/commit/dcb8bbe4683c284a1ea6c84231dee6808a93fc52))
- ignore inert format placeholders ([#1142](https://github.com/promptfoo/modelaudit/issues/1142)) ([8f728e8](https://github.com/promptfoo/modelaudit/commit/8f728e8454578ba34ce5b28389258fa2eba29fe8))
- keep inert dotted global metadata clean ([#1150](https://github.com/promptfoo/modelaudit/issues/1150)) ([9a76915](https://github.com/promptfoo/modelaudit/commit/9a769151c0ffd29a1638f1dacc78d2eb77b0f268))
- **picklescan:** detect hidden-only pytorch zips ([#1098](https://github.com/promptfoo/modelaudit/issues/1098)) ([3e94f70](https://github.com/promptfoo/modelaudit/commit/3e94f7020d5a28fc150afed1520adcac8d58ce73))
- **picklescan:** detect statistics quantiles iterator consumption ([#1152](https://github.com/promptfoo/modelaudit/issues/1152)) ([b357fdb](https://github.com/promptfoo/modelaudit/commit/b357fdb7db320d3485cf0458a4cf0f16b86717c1))
- **picklescan:** fail closed on late encoded payload probes ([#1107](https://github.com/promptfoo/modelaudit/issues/1107)) ([55b43a5](https://github.com/promptfoo/modelaudit/commit/55b43a5229baadf1c3673b4d89838e55c5cf6ae3))
- **picklescan:** model str.format lookups ([#1097](https://github.com/promptfoo/modelaudit/issues/1097)) ([2c87acb](https://github.com/promptfoo/modelaudit/commit/2c87acbb01285289872203063074baf51d0cd28c))
- preserve str.format lookup keys in picklescan ([#1149](https://github.com/promptfoo/modelaudit/issues/1149)) ([feb3e1c](https://github.com/promptfoo/modelaudit/commit/feb3e1ccb629344180e3a27e093e24b707c671e6))
- require startup hook invocations ([#1140](https://github.com/promptfoo/modelaudit/issues/1140)) ([7e0777d](https://github.com/promptfoo/modelaudit/commit/7e0777dcc71bfdbd8212358aa548ee45d3808642))
- resync post-budget pickle replay ([#1141](https://github.com/promptfoo/modelaudit/issues/1141)) ([e275676](https://github.com/promptfoo/modelaudit/commit/e27567661295a96d94cd1ea29abd4f42c6c249e3))
- stabilize non-pytorch zip status ([7449aae](https://github.com/promptfoo/modelaudit/commit/7449aae0e36a38de7681acfd0f5f77033afea059))

### Documentation

- narrow scan coverage claims ([#1139](https://github.com/promptfoo/modelaudit/issues/1139)) ([47ec8cf](https://github.com/promptfoo/modelaudit/commit/47ec8cf3bc5a5ac3166757bbaae0c5a3c6adb73d))

### Bug Fixes

- ignore single-quartet Base64 pickle prefixes in ordinary text while preserving explicit payloads and security evidence
- honor the string-literal scan cap during bounded raw nested-pickle analysis and avoid duplicate probes inside complete encoded pickles
- preserve raw persistent-ID probes and later encoded payloads when byte literals also contain complete or unterminated Base64 pickles
- scan encoded nested pickles in bounded byte and bytearray literals without treating benign execution-like text or complete encoded payloads as raw pickle fragments
- continue probing encoded protocol 0 payloads after long line operands, lenient base64 separators, and wrapper alignment shifts while failing closed beyond bounded mid-scan coverage
- reject nested-pickle analysis budgets below two bytes, recognize explicit protocol 0 headers, and use bounded structural probes to avoid prose false positives without missing valid suffixes
- preserve fail-closed nested protocol 0 analysis after `INST` opcodes
- fail closed when known-size pickle boundaries cannot be verified or contain trailing bytes, and bind file scans to one descriptor
- fail closed before copying protocol 0 line operands larger than 8 MiB
- fail closed before copying protocol 0 line operands larger than 8 MiB,
  including nested payload probes
- fail closed when nested protocol 0 operand analysis reaches the recursion depth limit
- detect nested pickles accepted by permissive base64 and hex decoders, and fail
  closed when decoded prefixes leave over-budget encoded tails
- Invalidate cached call-graph analysis when Python sources, import hooks, loaded module origins, or parent package markers change.
- bound aggregate decompressed bytes used to probe PyTorch ZIP members for hidden pickles
- fail closed when PyTorch ZIP archives exceed the standalone pickle-member scan budget
- detect dangerous call-like strings split across newline-separated statements
- scan raw nested pickle payloads carried inside Unicode string literals
- fail closed on protocol 5 `NEXT_BUFFER` opcodes instead of reporting clean coverage
- detect dynamic `type()` namespaces that can hide callable protocol hooks
- preserve exact framework reconstruction globals when optional dependencies are not installed
- bound native pickle state simulation for tracked dictionaries, memo clones,
  dotted globals, and recursive mappings
- fail closed when encoded nested-pickle probe candidates exhaust the analysis cap
- warn on import-only pickle globals that reference non-allowlisted custom modules,
  shadow trusted modules or transitive standard-library imports, rewrite package
  import paths, or rely on unchecked bytecode caches
- preserve `NEWOBJ_EX` keyword arguments when analyzing constructor import execution
- avoid import-only false positives for legacy Python 2 aliases and large native
  extension source candidates
- detect `BUILD` slot-state execution through custom attribute hooks without
  flagging ordinary dictionary state
- preserve reviewed safe callable references in dependency-minimal environments and
  recognize active-environment package overlays without trusting project-local shadows
- avoid custom meta-path finder calls during pickle call-graph source probing
- avoid hookable builtin/frozen finders, mutable import-runtime dependencies, forged
  loaded specs, and in-place trusted-reference mutations during pickle call-graph module
  resolution
- prevent call-graph alias cycles from hanging scans
- detect nested brace-format lookups that reach tracked `defaultdict` factories
- avoid `str.format` false positives when a `ChainMap` shadows a `defaultdict`
- block `statistics.quantiles` call-iterator consumption in call-graph analysis
- block additional eager `statistics` consumers in call-graph analysis
- avoid false positives for inert metadata under dangerous dotted globals
- detect dangerous positional lookups inside `str.format` replacement fields
- recognize PyTorch ZIP archives that contain only hidden pickle members
- report proven oversized pickle `FRAME` length mismatches as structural tampering without misclassifying bounded or short-read frame prefixes
- fail closed when novel pickle import-reference metadata exceeds the reporting cap without penalizing repeated benign imports

### Performance Improvements

- expose a bounded, source-validated analysis cache scope for multi-artifact scan operations
- skip redundant raw nested-pickle probes for fully recognized base64 and hex literals
- skip Python call-graph enrichment when native analysis has no references or
  has already classified every reference as critical

## [0.1.3](https://github.com/promptfoo/modelaudit/compare/modelaudit-picklescan-v0.1.2...modelaudit-picklescan-v0.1.3) (2026-04-27)

### Bug Fixes

- **ci:** skip POSIX proof cases on Windows ([#1072](https://github.com/promptfoo/modelaudit/issues/1072)) ([bfa17a3](https://github.com/promptfoo/modelaudit/commit/bfa17a3e152cd178c5d1fdbfec55dd3f124778ef))
- harden picklescan call graph RCE detection ([#1061](https://github.com/promptfoo/modelaudit/issues/1061)) ([19c4fc4](https://github.com/promptfoo/modelaudit/commit/19c4fc487b4758462ac2107a3f3e59463e5d888b))
- harden picklescan stdlib callable detection ([f0f57b4](https://github.com/promptfoo/modelaudit/commit/f0f57b47f3355bea008a48779dbd856e6f550ec7))
- improve test isolation, reduce duplication, and fix command injection risk in test suite ([#1078](https://github.com/promptfoo/modelaudit/issues/1078)) ([3867c83](https://github.com/promptfoo/modelaudit/commit/3867c83b2dd0d5ab6a83b650c28d64122a675dea))
- **picklescan:** avoid call-graph false positives for PyTorch storage IDs ([#1069](https://github.com/promptfoo/modelaudit/issues/1069)) ([e75ed24](https://github.com/promptfoo/modelaudit/commit/e75ed249948558864d8f56882a02f1327323205d))

### Documentation

- improve PyPI READMEs ([#1057](https://github.com/promptfoo/modelaudit/issues/1057)) ([1cfb27d](https://github.com/promptfoo/modelaudit/commit/1cfb27de814125470d1e1a38eec03a83d79ff3d9))

## [0.1.2](https://github.com/promptfoo/modelaudit/releases/tag/modelaudit-picklescan-v0.1.2) (2026-04-17)

### Bug Fixes

- repair picklescan release wheel jobs ([#1051](https://github.com/promptfoo/modelaudit/issues/1051)) ([6c23190](https://github.com/promptfoo/modelaudit/commit/6c23190f9b23686d33d5da0a8b5522a59490084e))

## [0.1.1](https://github.com/promptfoo/modelaudit/releases/tag/modelaudit-picklescan-v0.1.1) (2026-04-17)

### Features

- extract standalone pickle scanner package with parity harness ([#832](https://github.com/promptfoo/modelaudit/issues/832)) ([e2986cd](https://github.com/promptfoo/modelaudit/commit/e2986cddaa592306cc10541865f011b3dc99a0ba))

### Bug Fixes

- address code quality findings ([#1038](https://github.com/promptfoo/modelaudit/issues/1038)) ([7af03cf](https://github.com/promptfoo/modelaudit/commit/7af03cf42f33f1b255eb9f9cbcaac6caccd48bc1))
- bound standalone pickle stream reads ([4d0cb84](https://github.com/promptfoo/modelaudit/commit/4d0cb84af010b4ed332ebbf17fc8bd0769fa8b6e))
- **deps:** update rust crate pyo3 to 0.28.0 ([#1006](https://github.com/promptfoo/modelaudit/issues/1006)) ([fe93b47](https://github.com/promptfoo/modelaudit/commit/fe93b47c839588b3f33cfd21f4380306ec418f2a))
- detect hidden pytorch zip pickles ([#1043](https://github.com/promptfoo/modelaudit/issues/1043)) ([19b6ebe](https://github.com/promptfoo/modelaudit/commit/19b6ebe505d2ba90f81d6284d07e111f77cbf0b5))
- flag pickle persistent ids ([#938](https://github.com/promptfoo/modelaudit/issues/938)) ([2cfba40](https://github.com/promptfoo/modelaudit/commit/2cfba403e21d53f46ba7089b655cebc564dcddaf))
- harden pickle nested bypass detection ([#1027](https://github.com/promptfoo/modelaudit/issues/1027)) ([c3a3b9d](https://github.com/promptfoo/modelaudit/commit/c3a3b9d1e4ffbd854e6003afbf6ebef1e708a619))
- harden standalone pickle scanner ([#901](https://github.com/promptfoo/modelaudit/issues/901)) ([31f7dd3](https://github.com/promptfoo/modelaudit/commit/31f7dd38c6bd77631ccdca90438312c4db2ac857))
- narrow suspicious dunder string detection ([#947](https://github.com/promptfoo/modelaudit/issues/947)) ([e866760](https://github.com/promptfoo/modelaudit/commit/e8667609d293d4391205ce4e8884fa3559030604))
- preserve picklescan stack state ([#910](https://github.com/promptfoo/modelaudit/issues/910)) ([fabac5c](https://github.com/promptfoo/modelaudit/commit/fabac5c9ead49c2ed5f8357dfa53ccdcce946527))

### Documentation

- align markdown with current repo state ([#1035](https://github.com/promptfoo/modelaudit/issues/1035)) ([690bc52](https://github.com/promptfoo/modelaudit/commit/690bc5274198eb3428db9779ada0bdc2d40702ee))

### Added

- Detect `mailcap.findmatch` pickle call targets that can execute
  attacker-controlled mailcap `test` commands on Python versions that still
  provide `mailcap`.
- Detect `setuptools._distutils.spawn.spawn` pickle call targets that can
  execute attacker-controlled subprocess command lists when `setuptools` is
  installed.
- Detect `pipes.Template` pickle call targets that can execute
  attacker-controlled shell pipelines on Python versions that still provide
  `pipes`.
- Detect high-level `tkinter.Misc` pickle call targets that can forward
  attacker-controlled commands into Tcl interpreter dispatch.
- Resolve module-level bound-method aliases and same-module constructor call
  paths in pickle call-graph analysis so process-dispatch wrappers are blocked.
- Resolve function-local import aliases in pickle call-graph analysis so
  wrappers that import RCE sinks inside function bodies are blocked.
- Preserve callable invocation aliases when import-reference metadata is
  crowded, while ignoring uninvoked nested function and lambda bodies during
  pickle call-graph analysis.
- Detect `typing._eval_type` pickle call targets that can evaluate
  attacker-controlled `ForwardRef` expressions.
- Detect `dataclasses._create_fn` pickle call targets that can execute
  attacker-controlled generated Python source.
- Detect `typing.get_type_hints` pickle call targets that can evaluate
  attacker-controlled annotation strings.
- Detect public `operator.call` pickle call targets that can invoke
  attacker-controlled callables.
- Detect `builtins.map` pickle call targets that can lazily invoke
  attacker-controlled callables when iterated.
- Detect `itertools.starmap` pickle call targets that can lazily invoke
  attacker-controlled callables when iterated.
- Detect `builtins.filter` pickle call targets that can lazily invoke
  attacker-controlled callables when iterated.
- Detect `itertools.accumulate` pickle call targets that can lazily invoke
  attacker-controlled binary functions when iterated.
- Detect `itertools.dropwhile` pickle call targets that can lazily invoke
  attacker-controlled callables when iterated.
- Detect `itertools.filterfalse` pickle call targets that can lazily invoke
  attacker-controlled callables when iterated.
- Detect `itertools.groupby` pickle call targets that can lazily invoke
  attacker-controlled key functions when iterated.
- Detect `itertools.takewhile` pickle call targets that can lazily invoke
  attacker-controlled callables when iterated.
- Introduce the Rust-native pickle scanning engine and standalone Python API package.
- Add `scan_bytes`, `scan_stream`, and `scan_file` entrypoints with typed immutable
  reports for findings, notices, errors, coverage, verdict, and scan status.
- Add direct PyTorch ZIP container handling for `data.pkl` and other pickle
  members, including per-member source locations and combined archive reports.
- Add detection coverage for dangerous pickle globals and executed calls,
  malformed `STACK_GLOBAL` operands, copyreg extension references, persistent
  IDs, `__main__` call escalation, `__dict__` import-only references, structural
  tamper, protocol-5 external-buffer opcodes, and memo/`DUP` expansion patterns.
- Add nested-pickle detection for raw bytes plus base64, hex, escaped-hex, and
  comment-wrapped encoded payloads, with recursive scans and bounded deep-scan
  limits.
- Add suspicious string-literal matching for execution helpers, loader helpers,
  `getattr` variants, `os.system`/`subprocess`/`runpy`/`webbrowser` patterns,
  encoded code strings, and pickle loader references.
- Improve detection so dangerous globals and expansion patterns remain
  reportable even when opcode-budget limits are reached.
- Add resource controls for timeout, opcode budget, post-budget byte scans,
  known-size and unknown-size stream reads, long string literal probing, nested
  pickle byte budgets, nested depth, and import-reference metadata volume.
- Add Python package tests, Rust unit tests, parity-corpus tests, wheel smoke
  checks, Ruff, mypy, cargo fmt/check/clippy/test, MSRV check, and manylinux
  release-wheel gates.
- Probe binary pickle operands for nested pickle streams while intentionally
  leaving arbitrary non-pickle text extraction from BINBYTES/tensor blobs to the
  root ModelAudit raw detector layer.

### Changed

- Use the Rust scanner as the only runtime engine; runtime engine selection and
  Python-engine fallback behavior are not part of the public API.
- Release the Python GIL during native scans and avoid hot-path byte-literal
  cloning by retaining borrowed payload spans for variable-length operands.
- Stream declared-size inputs in bounded chunks, normalize negative sizes as
  unknown-size streams, cap both known-size and unbounded streams, and scan
  partial bytes on declared-size short reads before returning an operational
  error.
- Preserve standalone rule details while exposing ModelAudit-compatible rule
  mappings for the root package, including dedicated nested-pickle, encoding,
  persistent-ID, extension, structural-tamper, and expansion findings.

### Fixed

- Fail closed when encoded nested-pickle discovery only searched a bounded interior window of a still-budgeted string literal.
- Fail closed when a whole-pass Python call-graph enrichment step raises.
- Avoid synthesizing format-helper lookups for literals with no executable
  placeholders.
- Resynchronize bounded post-budget replay after malformed bytes so later
  self-contained modern globals still surface critical findings.
- Require actual callable invocations before pairing startup-hook opener and
  writer imports, avoiding critical findings for pickles that only reconstruct
  those function objects.
- Mark invoked call-graph targets as incomplete when Python source cannot be
  analyzed, and refresh source-derived call-graph caches between scans.
- Detect additional stdlib callable pickle targets that can access files,
  mutate registries, suppress diagnostics, or change process state, including
  Python 3.13 `pathlib._local` concrete path aliases, public `operator.setitem`
  registry poisoning, target-aware `operator.imul` warning-filter mutation, and
  target-aware handling for list/dict mutators.
- Detect public `operator.setitem` pickle calls, preserve callable-invocation
  aliases before import-reference budget exhaustion, and dedupe repeated
  invocation metadata before applying the reporting cap.
- Track literal mapping keys through memoized dicts and mapping wrappers so
  shadowed `ChainMap` lookups stay clean while deeply wrapped `defaultdict`
  factories remain detected.
- Ignore nested function and lambda bodies when modeling an outer function's
  call graph.
- Detect policy-backed dangerous globals in post-budget tails instead of relying
  on a small hardcoded byte-needle table.
- Detect nested payloads that use PERSID/BINPERSID semantics, proto-0 payloads,
  uppercase escaped-hex prefixes, multiline/comment-wrapped encodings, and long
  literals with suspicious content outside prefix/suffix windows.
- Preserve stack state on operand underflow.
- Avoid wrapping MARK sentinels.
- Preserve `GLOBAL`/`INST` module/name operands without string roundtrips.
- Keep follow-on pickle streams at sibling depth.
- Cap import-reference metadata with an explicit notice, summarize repeated
  persistent IDs, coalesce protocol-5 buffer notices, and surface structural
  tamper severity without adapter downgrades.
