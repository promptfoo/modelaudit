# Reviewing [#2238](https://github.com/promptfoo/modelaudit/pull/2238)

**Start with the independent drafts.** Each targets `main`. Keep the integration draft open for comparison. Neither the queue nor this guide should be merged. Do not open a PR from the tip of the queue.

## Current batch

Review [#2251](https://github.com/promptfoo/modelaudit/pull/2251) first. Release a fresh cache schema with any new detection policy. For a quick security review, pair the MLflow allowlist and Hugging Face revision checks. Give the TorchServe and Keras changes their own reviewers.

| Draft                                                      |       + / − | Review focus                                                 |
| ---------------------------------------------------------- | ----------: | ------------------------------------------------------------ |
| [#2251](https://github.com/promptfoo/modelaudit/pull/2251) |    +56 / −7 | Invalidate retained keys, including caller-supplied contexts |
| [#2257](https://github.com/promptfoo/modelaudit/pull/2257) |   +14 / −16 | Reject malformed immutable revisions before listing          |
| [#2258](https://github.com/promptfoo/modelaudit/pull/2258) |    +20 / −4 | Apply the allowlist after delegation                         |
| [#2259](https://github.com/promptfoo/modelaudit/pull/2259) | +110 / −180 | Bound pointer reads and retain oversized object findings     |
| [#2252](https://github.com/promptfoo/modelaudit/pull/2252) |    +16 / −1 | Advance to the second compressed member at EOF               |
| [#2253](https://github.com/promptfoo/modelaudit/pull/2253) |    +23 / −4 | Count checkpoint and configuration depth                     |
| [#2256](https://github.com/promptfoo/modelaudit/pull/2256) | +290 / −312 | Honor MAR entry and byte caps for recursive includes         |
| [#2254](https://github.com/promptfoo/modelaudit/pull/2254) |    +21 / −0 | Retain static evidence after worker recursion                |
| [#2255](https://github.com/promptfoo/modelaudit/pull/2255) |   +38 / −23 | Keep later framed Python snippets and omission notices       |
| [#2260](https://github.com/promptfoo/modelaudit/pull/2260) | +387 / −155 | Check link components and continue past undecodable names    |

## The six earlier drafts

Their patches apply together on [`e0d68521`](https://github.com/promptfoo/modelaudit/commit/e0d6852122f3060d81808cb4dba168ee1109f5d7). Of their 28 paths, 27 match the comparison draft exactly. The remaining path, `tests/scanners/test_base_scanner.py`, includes additional changes in the detector API review. Keep the provenance assertions.

| Draft                                                      | Review decision                                                                                                                                                                                                                                                                                                                                                                |
| ---------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| [#2240](https://github.com/promptfoo/modelaudit/pull/2240) | Transport errors and backoff. Independent.                                                                                                                                                                                                                                                                                                                                     |
| [#2241](https://github.com/promptfoo/modelaudit/pull/2241) | Rule lookup order. Independent of rule configuration in step [19](https://github.com/promptfoo/modelaudit/commit/852b6109e0467a02b2ef07491169ac8ba47efcea).                                                                                                                                                                                                                    |
| [#2242](https://github.com/promptfoo/modelaudit/pull/2242) | Secret detection in authentication headers. Check invalid and benign inputs.                                                                                                                                                                                                                                                                                                   |
| [#2245](https://github.com/promptfoo/modelaudit/pull/2245) | Review evidence classification, stack headroom and URL boundaries separately. Then check the delimiter optimization at [`48e84f0d`](https://github.com/promptfoo/modelaudit/commit/48e84f0d8ac574d5d773a1260f6b7e5d73f0d131).                                                                                                                                                  |
| [#2244](https://github.com/promptfoo/modelaudit/pull/2244) | Read the [literal folding and edits](https://github.com/promptfoo/modelaudit/commit/1fbae953) and [operand handling](https://github.com/promptfoo/modelaudit/commit/5d5e2630) separately. Review the missing deep Keras regression and release note in step [3](https://github.com/promptfoo/modelaudit/commit/d2d1a354b03d3d76a7c74169831924ee37111d65) alongside this draft. |
| [#2243](https://github.com/promptfoo/modelaudit/pull/2243) | Hold for an explicit Python API decision. Verify downstream imports. The standalone analysis deletion is optional for the safeguards.                                                                                                                                                                                                                                          |

## Next reviews

- Start with step [1](https://github.com/promptfoo/modelaudit/commit/7b628120f0819f46874ad68053679845a009ea90) for failed scans that can lose their only critical issue when a provider returns a one-shot iterator. Preserve the alert and exit code. Then take step [2](https://github.com/promptfoo/modelaudit/commit/9657ffb31954d4fc765e21e3bc52c302764a5ad3) for incomplete grouped checks and cache admission.
- Take step [4](https://github.com/promptfoo/modelaudit/commit/dc01532ed8826a835ac0cb1f3bfc5dd848d776d5) early. Cached pickle extensions can bypass the optional weight reader’s class checks. The safeguard also checks frame alignment. The larger extractor rewrite and its API change stay in step [66](https://github.com/promptfoo/modelaudit/commit/fe401d24427f83f306b8347f182d047e868b833e).
- Steps [5](https://github.com/promptfoo/modelaudit/commit/da3def0d840d3a9edcbe214c2eae0f441b74bcb1) and [6](https://github.com/promptfoo/modelaudit/commit/c882af606d8312c94842ee9030d27b1dbe05d18e) cover separate R and Paddle detection boundaries. Step [7](https://github.com/promptfoo/modelaudit/commit/5c200cf71bb20a7715db2efa9efb4cecc1b4f3bd) preserves startup trust before CLI dependencies disappear. Its control already passes on main.
- Work through one format or provider at a time. Use one numbered diff as the default PR. Combine neighboring steps only if they implement one contract and remain small. Keep each API retirement and its migration note separate. No reviewer needs to approve the whole series.

## How to use the queue

The [queue](https://github.com/promptfoo/modelaudit/tree/review/2238-queue) starts with a synthetic merge of the 16 drafts onto [`e0d68521`](https://github.com/promptfoo/modelaudit/commit/e0d6852122f3060d81808cb4dba168ee1109f5d7). That baseline is [`01e41dce`](https://github.com/promptfoo/modelaudit/commit/01e41dced6a1b89dd12a60e4d7593773d1f75b73). Each row below links to a single diff against its immediate parent. There are 174 follow-up commits, with a median of 428 lines added or deleted and 2 files per commit. Twelve exceed 1,000 lines of churn. Four mostly delete retired features. Give the remaining eight dedicated reviews.

To promote step 1 from a clean checkout, fetch the queue and replay only that commit on the current base.

```sh
git fetch origin main review/2238-queue
git switch -c fix/provider-findings origin/main
git cherry-pick -x 7b628120f0819f46874ad68053679845a009ea90
git diff --stat origin/main...HEAD
```

For other steps, use the commit from the linked diff. If a prerequisite is still in review, base the new PR directly on that prerequisite and retarget it after merge. If a change has already landed, skip it. Rerun tests after rebasing, especially after a squash. The queue records an order that reconstructs the source, so unrelated earlier changes and optional API removals need not be included in a later PR.

## Integration audit

- Source [`f2e94f43`](https://github.com/promptfoo/modelaudit/commit/f2e94f43c623ff7c651098001efaf3778bf10465) was based on [`4bfa7eca`](https://github.com/promptfoo/modelaudit/commit/4bfa7eca136ec0d0125b6d9121539e0edc502c6c). Its 359 commits changed 333 files. Main has since gained [#2239](https://github.com/promptfoo/modelaudit/pull/2239) and [#2246](https://github.com/promptfoo/modelaudit/pull/2246). The CLI and manifest conflicts required preserving weight-index matching, inventory reconciliation across arguments, skip records and coverage warnings. The root version stays at 0.3.3.
- [#2247](https://github.com/promptfoo/modelaudit/pull/2247) conflicts with the registry refactor. Keep its Tekken tokenizer filenames and rerun its tokenizer tests if it lands. [#2248](https://github.com/promptfoo/modelaudit/pull/2248) also edits inventory paths and CLI tests. It merges textually, but path and streamed-shard tests still need to run after rebasing. Neither is part of this queue.
- At [`a46ce683`](https://github.com/promptfoo/modelaudit/commit/a46ce683f747ff21b178056e5bff10e1591ea87b), all production files, package manifests, locks and docs match the resolved merge of main and the source. Differences are confined to nine release-fragment paths and two test files. Migration notes travel with the relevant change. Added controls cover framed snippets and the interim cache schema.
- Of the five open threads on [#2238](https://github.com/promptfoo/modelaudit/pull/2238), check staging paths and member identity at [106](https://github.com/promptfoo/modelaudit/commit/4f85dc30ffcd33a641bc526b838f74c153a1bc56) and [116](https://github.com/promptfoo/modelaudit/commit/1ed2b87c4b0bb2978519937ea63e618c7e4cd65b). Check double counting of a single post-budget opcode at [152](https://github.com/promptfoo/modelaudit/commit/78af5f5973c2c675b250ca7f793f8ca78fdf840e). Recheck the provider test doubles for inequality, size and integer comparisons when reviewing SBOM, stream and adapter changes. The threads remain open for human review.
- Verify the static report, exit status, incomplete notices, individual severities and exact member locations on malicious **and** benign controls. The corpus checks parity on a limited set of fixtures. Check both `--no-cache` and warm-cache behavior using a new cache directory at each checkpoint.
- Keep `2.19-split` distinct from `2.19` in the integration draft. Rotate the schema for every separately shipped policy change. Pick a new unused schema if intermediate releases consume either value. Regenerate retained keys and rescan on rollback.
- Hold step [174](https://github.com/promptfoo/modelaudit/commit/a46ce683f747ff21b178056e5bff10e1591ea87b) for both package owners. The current root accepts PickleScan 0.2.1 through 0.2.x. The proposed range is 0.3.x. Rebuild matching wheels, test the old producer with the new consumer, verify the intended pair, and check that the previous root rejects the new version. Publish the sibling first and verify it is available before publishing the root. No release was performed.

## Verification

- On Linux with Python 3.12, the 38-case regression scorecards matched exactly after removing elapsed times on current main, all 16 drafts together and the completed queue. Each reported 36 complete and two expected inconclusive outcomes, zero operational errors, zero misses and zero false alarms. Main and the 16 drafts used the environment’s editable PickleScan. The final queue used the rebuilt 0.3.0 extension.
- All eight weight-coverage controls introduced by #2239 passed on the final queue. A separate selection covering cache keys, CLI coverage, weights and duplicate members passed 174 tests. These counts can overlap.
- All 174 individual commits passed Git whitespace checks and Ruff lint and format checks on changed Python files. Each of the first seven diffs applied cleanly in a three-way trial on current main. Step 3 relies on #2244 for the behavior it checks.
- The matching PickleScan target passed 235 Rust tests, formatting, Clippy and 108 Python cases from changed test functions. The earlier queue checkpoint with 0.2.1 package sources passed 103 cases. Both lock files were checked offline.
- This was targeted validation. The full platform suite and both wheel installations were not run for every commit. An early full-suite run stopped during collection when the Keras draft changed. Review live CI on each PR and repeat the full checks for each promoted group and the paired release. No live provider credentials were used.

## Individual diffs

The number in each row opens that commit on GitHub. Sizes include tests, notes and deletions. Bold sizes exceed 1,000 changed lines. A `!` in the Git subject flags an explicit compatibility decision. Check other direct imports and behavior changes too.

<details>
<summary>1–7 · Safety follow-ups</summary>

Take these independently after confirming their controls. Step 3 goes with #2244.

|                                                                                         Diff | Change                                                                          |      + / − | Files |
| -------------------------------------------------------------------------------------------: | ------------------------------------------------------------------------------- | ---------: | ----: |
| [1](https://github.com/promptfoo/modelaudit/commit/7b628120f0819f46874ad68053679845a009ea90) | fix(results): retain one-shot provider findings when merging failed scans       | +258 / −17 |     4 |
| [2](https://github.com/promptfoo/modelaudit/commit/9657ffb31954d4fc765e21e3bc52c302764a5ad3) | fix(results): retain incomplete grouped checks and skip caching partial reports | +210 / −53 |     7 |
| [3](https://github.com/promptfoo/modelaudit/commit/d2d1a354b03d3d76a7c74169831924ee37111d65) | test(keras): require detection after rendering deeply nested metadata           |   +24 / −0 |     2 |
| [4](https://github.com/promptfoo/modelaudit/commit/dc01532ed8826a835ac0cb1f3bfc5dd848d776d5) | fix(weights): block pickle extension codes and report misaligned frames         |   +70 / −3 |     3 |
| [5](https://github.com/promptfoo/modelaudit/commit/da3def0d840d3a9edcbe214c2eae0f441b74bcb1) | fix(r): handle corrupt DEFLATE and share decompression limits                   |  +45 / −41 |     3 |
| [6](https://github.com/promptfoo/modelaudit/commit/c882af606d8312c94842ee9030d27b1dbe05d18e) | fix(paddle): count decoded overlap characters in bounded windows                | +58 / −129 |     3 |
| [7](https://github.com/promptfoo/modelaudit/commit/5c200cf71bb20a7715db2efa9efb4cecc1b4f3bd) | fix(cli): preserve PickleScan import trust across startup changes               |  +74 / −12 |     4 |

</details>

<details>
<summary>8–16 · Cache and result handling</summary>

Keep 8–10 in order. Step 14 supplies the iterator helper used by embedded scanners. Keep failed and partial scans out of the cache.

|                                                                                          Diff | Change                                                                                            |       + / − | Files |
| --------------------------------------------------------------------------------------------: | ------------------------------------------------------------------------------------------------- | ----------: | ----: |
|  [8](https://github.com/promptfoo/modelaudit/commit/0d55bab6ca16338a60f9fdd0a2fd5ec6a8193b30) | fix(cache): refresh file fingerprints and bind cache keys to absolute paths                       |   +46 / −69 |     4 |
|  [9](https://github.com/promptfoo/modelaudit/commit/f50cdbfbc8190cb426bbdf50b18fc612b48572e9) | refactor(cache): share entry validation and atomic private writes                                 | +159 / −262 |     3 |
| [10](https://github.com/promptfoo/modelaudit/commit/997bb88c55f396375d0899b00c7b3a1e3e43db8c) | fix(cache): bind batch identities before scheduling and recheck scanner dependencies              | +240 / −267 |     4 |
| [11](https://github.com/promptfoo/modelaudit/commit/5bf0e98af44ca97c232cf5a6a2c04ec2467fdad2) | refactor(cache): unify bypass handling in the scan decorator                                      |  +63 / −159 |     2 |
| [12](https://github.com/promptfoo/modelaudit/commit/1c5286f64928cdaf208aada7fffd45186ecb2cf2) | refactor(cache): restore legacy findings and preserve explicit end times                          | +177 / −102 |     2 |
| [13](https://github.com/promptfoo/modelaudit/commit/c79793bcc2cd0f3b1eb053bbf9eaef4a8d66498b) | refactor(results): share private source fingerprint merges and preserve parent bindings           |   +94 / −23 |     2 |
| [14](https://github.com/promptfoo/modelaudit/commit/b99c7a1e689a9190dba65e64ed2b4cb85e54106a) | refactor(results): read archive issues after providers finish yielding checks                     |   +37 / −23 |     3 |
| [15](https://github.com/promptfoo/modelaudit/commit/0e7c9c2fc7dc067b7cc3bb4a4f3c196a3786986d) | refactor(results): share scanner name and metadata aggregation without losing lazy provider state |  +199 / −87 |     4 |
| [16](https://github.com/promptfoo/modelaudit/commit/e3d3fdb59d6e48b7601915ee021c6650355da9c5) | refactor(pickle): validate tail imports and honor deferred provider coverage in the adapter       |  +348 / −81 |     3 |

</details>

<details>
<summary>17–28 · Registry, files and shards</summary>

Steps 17–18 precede callers of the embedded selection policy. Verify signal restoration, EOF, file identity, cancellation and per-owner shard exclusions.

|                                                                                          Diff | Change                                                                       |       + / − | Files |
| --------------------------------------------------------------------------------------------: | ---------------------------------------------------------------------------- | ----------: | ----: |
| [17](https://github.com/promptfoo/modelaudit/commit/e1068a5165d94b66822e50c620f7ae6e0de978e7) | refactor: centralize scanner descriptors and preserve filename routing depth | +389 / −578 |     7 |
| [18](https://github.com/promptfoo/modelaudit/commit/95c8b23b1275be7cdce32f76df74f7827680cf54) | refactor: share scanner policy and embedded exclusion reporting              |  +74 / −113 |     2 |
| [19](https://github.com/promptfoo/modelaudit/commit/852b6109e0467a02b2ef07491169ac8ba47efcea) | refactor: validate suppression files before applying any rules               | +126 / −139 |     3 |
| [20](https://github.com/promptfoo/modelaudit/commit/d2b0e0c5b18141350b3e988e5c689c46c062fe1b) | refactor: share bounded metadata and credential checks                       | +194 / −334 |     2 |
| [21](https://github.com/promptfoo/modelaudit/commit/f4629940b04e7dd1b0aeb4076f8c766f3ebc58bd) | refactor: preserve interruption across nested handler scopes                 |  +52 / −165 |     2 |
| [22](https://github.com/promptfoo/modelaudit/commit/15bee4f53faf53f552a20f30938fc0b5b4cbb548) | refactor: sample weight data once in context analysis                        |  +83 / −195 |     2 |
| [23](https://github.com/promptfoo/modelaudit/commit/c9515ee7b383d1ca9ecb894fd5cc207e97a85014) | fix: bound hashing and verify EOF and file identity                          | +152 / −275 |     3 |
| [24](https://github.com/promptfoo/modelaudit/commit/67d1b7f950e9176f601e095cce02ea9d5456c9af) | refactor: normalize streaming read sizes and require an EOF proof            | +221 / −167 |     2 |
| [25](https://github.com/promptfoo/modelaudit/commit/c2151a6f5edc0a2c4fb6cad3a2b72f39bda9f570) | refactor: unify large-file cache bypass checks                               |  +56 / −131 |     2 |
| [26](https://github.com/promptfoo/modelaudit/commit/922163d27592cbbca15f3de859f8a5c55af74923) | refactor: recheck pinned shard handles and share large-file scan paths       | +209 / −358 |     2 |
| [27](https://github.com/promptfoo/modelaudit/commit/e2b0f55d7d50d0900021ee46d6e5dda175dea199) | refactor: reconcile shard exclusions consistently across scan paths          |  +69 / −103 |     3 |
| [28](https://github.com/promptfoo/modelaudit/commit/46b55774a20c9ffcb07cc0d3a88a0f77f9a58569) | refactor: retain DVC owner coverage across symlink resolution                |   +78 / −86 |     2 |

</details>

<details>
<summary>29–39 · Routing</summary>

Keep 29–30 together in the review order. Compare direct and archive outcomes with explicit scanner exclusions. Recheck 33 and 37 against #2247. Step 39 retains main’s weight index names.

|                                                                                          Diff | Change                                                                                  |       + / − | Files |
| --------------------------------------------------------------------------------------------: | --------------------------------------------------------------------------------------- | ----------: | ----: |
| [29](https://github.com/promptfoo/modelaudit/commit/72fec93e738399d166bc84833b6153a0da6189c1) | refactor: preserve supplemental findings when structural probes are inconclusive        | +196 / −316 |     4 |
| [30](https://github.com/promptfoo/modelaudit/commit/6811304b614a6c34ab776c6e50ada62ce3c4888a) | refactor!: share preferred scanner and Flax overlap selection across archives and files | +280 / −416 |     3 |
| [31](https://github.com/promptfoo/modelaudit/commit/d8542160e27fa61d495489cecc3546dbd2e3614f) | refactor: share bounded XML probes for PMML and OpenVINO                                | +151 / −281 |     5 |
| [32](https://github.com/promptfoo/modelaudit/commit/d7322c16d96186c961f50b5639de902dbe3a58c2) | refactor: share bounded media header probes and pickle tuple summaries                  | +195 / −389 |     2 |
| [33](https://github.com/promptfoo/modelaudit/commit/7c53b81b14239f90df0319fa5603e6c3a28e4521) | refactor: share tokenizer prefix checks                                                 | +160 / −330 |     2 |
| [34](https://github.com/promptfoo/modelaudit/commit/5777edfb40fc60bf193ea408782fb13dbfdfb5c1) | refactor: share ONNX field probes across routing depths                                 | +104 / −209 |     2 |
| [35](https://github.com/promptfoo/modelaudit/commit/0207e938e12584b0eca77833ee6c17de134383ef) | refactor: share trusted TensorFlow structure probes                                     |  +69 / −137 |     2 |
| [36](https://github.com/promptfoo/modelaudit/commit/6d608f87dbe3405858a610e40c1bcbdf1cf4f1e5) | refactor: reuse decoded candidate text and stop on invalid wire types                   |   +51 / −65 |     2 |
| [37](https://github.com/promptfoo/modelaudit/commit/bec717a162fd474956f5a3dd9223a031b0b25861) | refactor: bound tokenizer path state and stream JSON strings                            | +257 / −295 |     2 |
| [38](https://github.com/promptfoo/modelaudit/commit/5378b698732e8d0a29ca4c8f8c85a39adf957fda) | refactor: share bounded embedded payload and archive routing probes                     | +227 / −400 |     3 |
| [39](https://github.com/promptfoo/modelaudit/commit/ab731579cdca8ec2f116d7a194e8bfad1afa22b3) | refactor: simplify manifest inspection and retain weight index coverage                 | +166 / −377 |     1 |

</details>

<details>
<summary>40–47 · Remote sources</summary>

Keep 40–41 after #2258 and 42 after #2257. Take 45 after its provider callers and selection helpers. Check byte accounting, redirects, credential handling and source labels.

|                                                                                          Diff | Change                                                                     |       + / − | Files |
| --------------------------------------------------------------------------------------------: | -------------------------------------------------------------------------- | ----------: | ----: |
| [40](https://github.com/promptfoo/modelaudit/commit/38173ca025657368602476c0c50d53d0f692f900) | refactor: share MLflow listing budgets and recheck deferred parent entries | +246 / −352 |     2 |
| [41](https://github.com/promptfoo/modelaudit/commit/3ffabbbf0b277db3c73e65686fc8cb7cfdefbda7) | refactor: verify MLflow staging paths through the captured root            | +201 / −250 |     2 |
| [42](https://github.com/promptfoo/modelaudit/commit/20e8c521f7c99559b9e6e9b0aaea3ba3bb16c4b9) | refactor: share Hugging Face size, inventory and retention checks          | +119 / −254 |     1 |
| [43](https://github.com/promptfoo/modelaudit/commit/46989daaeb0511d37784251f61be7ffe5155d567) | refactor: centralize JFrog redirect and bounded download checks            | +228 / −427 |     2 |
| [44](https://github.com/promptfoo/modelaudit/commit/b985937359dacff6be2fb7864e17246ac024afa8) | refactor: bound cloud probes and charge each byte range once               | +282 / −429 |     2 |
| [45](https://github.com/promptfoo/modelaudit/commit/c5238103c710db60b15128779c857aba000df01c) | refactor: share remote source signature probes                             | +118 / −191 |     4 |
| [46](https://github.com/promptfoo/modelaudit/commit/06c146e73ca8e2fded32b869f9dec129698e80ad) | refactor: preserve cloud listing labels and defer fallback diagnostics     |   +83 / −20 |     2 |
| [47](https://github.com/promptfoo/modelaudit/commit/bee64e90153a29123aa522d1a53a494f6aeac3cb) | refactor: validate cloud endpoints through shared patterns                 |  +88 / −225 |     3 |

</details>

<details>
<summary>48–63 · Binary formats, metadata and embedded code</summary>

Review one format at a time. Preserve order within 53–54, 56–57, 58–60 and 61–63. Compare nesting depth and late evidence. Step 60 uses 14.

|                                                                                          Diff | Change                                                                            |           + / − | Files |
| --------------------------------------------------------------------------------------------: | --------------------------------------------------------------------------------- | --------------: | ----: |
| [48](https://github.com/promptfoo/modelaudit/commit/57660f3889a4489034c22eb85bf366925ae51430) | refactor: bound Torch7 evidence collection                                        |      +87 / −106 |     2 |
| [49](https://github.com/promptfoo/modelaudit/commit/6358a00bdfc6da922116117404535ad1960d2235) | refactor: inspect NumPy pickle payloads at the original call depth                |     +305 / −392 |     2 |
| [50](https://github.com/promptfoo/modelaudit/commit/fee8126a83acbb677c94fd95f1233dc988b53810) | refactor: collect bounded CNTK and RKNN evidence once                             |     +159 / −257 |     4 |
| [51](https://github.com/promptfoo/modelaudit/commit/7282b011c4fe1f0d544f966236d2218aba955891) | refactor: track CoreML findings by check family                                   |     +170 / −250 |     2 |
| [52](https://github.com/promptfoo/modelaudit/commit/ae93d7023d03788dcafbb312df13fc730d178781) | refactor: share SafeTensors injection checks and failure reporting                |     +419 / −581 |     2 |
| [53](https://github.com/promptfoo/modelaudit/commit/1f3745a6743ceea9bce106aa088003dd71544f91) | refactor: share GGUF coverage and tensor boundary checks                          |     +143 / −199 |     2 |
| [54](https://github.com/promptfoo/modelaudit/commit/4500f31d4c1be7606997951f36f3e6450ee29c15) | refactor: share streamed GGUF metadata evidence parsing                           |     +247 / −520 |     2 |
| [55](https://github.com/promptfoo/modelaudit/commit/24d5e4ef5a175eba60bd765e2c6997e4784b7538) | refactor: retain evidence across bounded Flax windows                             |     +344 / −502 |     3 |
| [56](https://github.com/promptfoo/modelaudit/commit/1449330874327b7dde3f197a63902766f9ea414b) | refactor: share text scanner coverage failure reporting                           |     +109 / −187 |     2 |
| [57](https://github.com/promptfoo/modelaudit/commit/e1f875f74a65c6740a359d26c13be98a1154dd49) | refactor: reuse line context when grouping network findings                       |     +262 / −476 |     2 |
| [58](https://github.com/promptfoo/modelaudit/commit/3231bdb8122b3964c49177cded7d1d9c87de6c71) | refactor: reuse bounded Llamafile shell option parsing                            |     +202 / −558 |     2 |
| [59](https://github.com/promptfoo/modelaudit/commit/85ddfbf188b9a6c2a603350dcb9bcb7db5ba7637) | refactor: reuse embedded model checks without losing independent Torch7 probes    |     +101 / −172 |     2 |
| [60](https://github.com/promptfoo/modelaudit/commit/0f6df755eb55745e89fd65b7953f8c4574fc436a) | refactor: collect Llamafile runtime overrides and embedded evidence once          |     +249 / −232 |     2 |
| [61](https://github.com/promptfoo/modelaudit/commit/080153b28b4fc7582324af3158150cb3d1631246) | refactor: validate legacy pickle storage tables and preserve repeated occurrences | **+436 / −781** |     2 |
| [62](https://github.com/promptfoo/modelaudit/commit/f92ed3922e07b41000c6fe6791a6c0a3fec91583) | refactor: bound encoded pickle token checks while preserving call depth           |     +266 / −425 |     2 |
| [63](https://github.com/promptfoo/modelaudit/commit/86980f36742d1bff06e930a2a8c22581a2d83687) | refactor: share pickle literal, extension and nested coverage checks              |      +109 / −94 |     2 |

</details>

<details>
<summary>64–77 · Framework formats and static XGBoost</summary>

Link 65 to 5 and 66 to 4. Take 67 before 68. Review JAX and Jinja separately. Hold static-only XGBoost for migration approval before sharing its JSON path with MXNet.

|                                                                                          Diff | Change                                                                            |           + / − | Files |
| --------------------------------------------------------------------------------------------: | --------------------------------------------------------------------------------- | --------------: | ----: |
| [64](https://github.com/promptfoo/modelaudit/commit/efa40aa38622c6cf4f99d45663f84c607efa9772) | refactor(tflite): reuse header probes and tensor inspection                       |     +148 / −178 |     2 |
| [65](https://github.com/promptfoo/modelaudit/commit/c1cb09f1f232ec376f021b10489dba5c7c1c69a3) | fix(r): bound lexical traversal and retain findings after grouped calls           |     +273 / −299 |     4 |
| [66](https://github.com/promptfoo/modelaudit/commit/fe401d24427f83f306b8347f182d047e868b833e) | refactor(weights)!: index candidate archive roots and reuse bounded tensor blocks | **+394 / −755** |     3 |
| [67](https://github.com/promptfoo/modelaudit/commit/ad787883c7bc5ad757f6c8281ca1f896a3015f8d) | refactor(tensorrt): extract bounded PE and ELF header reads                       |       +94 / −80 |     2 |
| [68](https://github.com/promptfoo/modelaudit/commit/ba42e4d7f3dc63433772229d55b11a3b412ac54d) | fix(pytorch): inspect overlapping binary windows and stream signature hits        |     +247 / −566 |     3 |
| [69](https://github.com/promptfoo/modelaudit/commit/22318d0b11e44500f0c484ee91c1477ed9049d90) | refactor(jax): consolidate static checkpoint opcode checks                        |      +73 / −117 |     2 |
| [70](https://github.com/promptfoo/modelaudit/commit/7a9deab9d5d04e846a20a0298dad40e076ce4895) | refactor(jax): parse bounded JSON prefixes with one separator state               |      +82 / −125 |     2 |
| [71](https://github.com/promptfoo/modelaudit/commit/c5e13688f8574b612732429044c445782df8dd7c) | refactor(jax): centralize memo eviction and oversized metadata handling           |     +150 / −203 |     2 |
| [72](https://github.com/promptfoo/modelaudit/commit/7b2753a4575d8a171759067542933b063a53dd1d) | refactor(jinja): share static lookups and preserve sandbox budgets                |     +277 / −566 |     2 |
| [73](https://github.com/promptfoo/modelaudit/commit/828c941851ac823bcbc0dfb47ea214511bec69ad) | refactor(jinja): share bounded arithmetic across template budgets                 |      +69 / −124 |     2 |
| [74](https://github.com/promptfoo/modelaudit/commit/fcbdcef2ebfce0773508f4483138b6918e9cdc73) | refactor(xgboost)!: keep model validation and metadata static                     |      +91 / −420 |     7 |
| [75](https://github.com/promptfoo/modelaudit/commit/8eec383e787e8e0052cea767f739c39d0cba292d) | refactor(xgboost): bound tree examples and resolve deferred fields                |     +127 / −204 |     2 |
| [76](https://github.com/promptfoo/modelaudit/commit/009a4a064cfdc1f4081d53aad7b85aebd7b1703c) | refactor: share MXNet and XGBoost overlapping JSON checks                         |      +90 / −143 |     3 |
| [77](https://github.com/promptfoo/modelaudit/commit/0689693e918fe37e041dcb78591449f7ef92ebaa) | refactor(mxnet): share parameter reads and inspect graph references in one pass   |     +273 / −308 |     2 |

</details>

<details>
<summary>78–92 · TensorFlow, ONNX and Keras</summary>

Within each framework, preserve order. Test partial graph evidence, undecodable links, sibling inspection and deep metadata. Steps 91–92 need 14 and 18.

|                                                                                          Diff | Change                                                                                    |           + / − | Files |
| --------------------------------------------------------------------------------------------: | ----------------------------------------------------------------------------------------- | --------------: | ----: |
| [78](https://github.com/promptfoo/modelaudit/commit/849149286806b8c0442ad9172695782dffc20a52) | refactor(tensorflow): stream MetaGraph attributes and bound collection checks             |     +339 / −400 |     3 |
| [79](https://github.com/promptfoo/modelaudit/commit/81f2fb41292d49984995ad2b34b79d9d9b82c562) | refactor(tensorflow)!: reuse MetaGraph checks in SavedModel and retire graph placeholders | **+510 / −931** |     3 |
| [80](https://github.com/promptfoo/modelaudit/commit/b7c9a34264d414b7063ff9676f1e130ab0e6c041) | refactor(tensorflow)!: simplify tensor decoding and remove unused checkpoint wrappers     |      +27 / −158 |     2 |
| [81](https://github.com/promptfoo/modelaudit/commit/ec7f88258412c3b437085f0a596cc7138042c93e) | refactor(onnx): share bounded protobuf descriptors and walk nested messages iteratively   | **+354 / −834** |     2 |
| [82](https://github.com/promptfoo/modelaudit/commit/8a50d8621906bd59c21c3156e9a585352e1de23a) | refactor(onnx): pair coverage diagnostics with inconclusive outcomes                      |     +142 / −245 |     1 |
| [83](https://github.com/promptfoo/modelaudit/commit/962959955cab9b1563345b565dd7d6a2846edbf6) | fix(onnx): guard graph traversal and preserve prior findings on exhaustion                |     +277 / −310 |     2 |
| [84](https://github.com/promptfoo/modelaudit/commit/3ec88d7277415738f64511fd312fbced53688381) | refactor(onnx): collect only network text and preserve partial findings                   |     +170 / −326 |     2 |
| [85](https://github.com/promptfoo/modelaudit/commit/99388aa60608a671be9e19035c97f81921742115) | refactor(keras): share Lambda and layer checks while retaining extension hooks            |     +378 / −580 |     5 |
| [86](https://github.com/promptfoo/modelaudit/commit/bf0233b7191515c305ac63b20f83fb0b4fc1f717) | refactor(keras): report HDF5 Lambda callbacks and references consistently                 |     +114 / −232 |     1 |
| [87](https://github.com/promptfoo/modelaudit/commit/47fedda5e4ccc43c509b074248c64c78f083bbfd) | refactor(keras): consolidate ZIP security assessments                                     |     +136 / −234 |     1 |
| [88](https://github.com/promptfoo/modelaudit/commit/d1d8bf875aabff7a54a918762c52ac134119b05d) | refactor(keras): share bounded HDF5 attribute reads with the isolated worker              |     +300 / −562 |     3 |
| [89](https://github.com/promptfoo/modelaudit/commit/04c272b10662c22a0aed2c203eea3969152e05ba) | refactor(keras): bound external reference evidence across H5 and embedded weights         |     +229 / −466 |     3 |
| [90](https://github.com/promptfoo/modelaudit/commit/5a5d526580eda0c8acda97c453e00d1414688b16) | refactor(keras): reuse module policy and version handling                                 |      +70 / −253 |     3 |
| [91](https://github.com/promptfoo/modelaudit/commit/d47f1bf93e5adfd82aa7d4af0219ba6f3d87002e) | fix(keras): annotate userblock findings after deferred checks finalize issues             |        +22 / −4 |     2 |
| [92](https://github.com/promptfoo/modelaudit/commit/dd30ef5f054e5c685dc21e9bef01c9ae5481444c) | refactor: share embedded scanner selection across overlapping formats                     |       +13 / −38 |     4 |

</details>

<details>
<summary>93–107 · Archives and nested locations</summary>

Step 96 migrates the Keras ZIP caller with the removed ZIP helper. ExecuTorch needs 18. Check MAR branch truthiness in 98 before 99. Verify paths, bounds and retained evidence through rewinds and truncation.

|                                                                                           Diff | Change                                                                                      |           + / − | Files |
| ---------------------------------------------------------------------------------------------: | ------------------------------------------------------------------------------------------- | --------------: | ----: |
|  [93](https://github.com/promptfoo/modelaudit/commit/5dc6707e0ecaf12f61405ab9964b25a662d3e9b4) | refactor(archive): derive executable evidence and coverage from one bounded probe           |     +199 / −287 |     2 |
|  [94](https://github.com/promptfoo/modelaudit/commit/1fd2bd28a5249e87d9d44b6f0de97d6d0eefebad) | refactor(archive): derive tracked loader hooks and share Python alias checks                |     +246 / −435 |     2 |
|  [95](https://github.com/promptfoo/modelaudit/commit/dcb7484cc57e92311c1f8ccc967c27d8ea8965ee) | refactor(archive): share Python namespace writes and bound sparse alias checks              |     +274 / −405 |     2 |
|  [96](https://github.com/promptfoo/modelaudit/commit/b2332aa4e103f70322c5c63a6dd56da0f00dcaff) | refactor(zip): share archive limits and nested locations while forwarding deferred policy   |     +337 / −297 |     5 |
|  [97](https://github.com/promptfoo/modelaudit/commit/d66c21a1e2480099e69526688988f1b080f2feda) | refactor(tar): use shared archive policies and unify compressed size accounting             |     +178 / −359 |     2 |
|  [98](https://github.com/promptfoo/modelaudit/commit/516499a2d02c85f1402afb083fb3d25cf9228567) | refactor(torchserve): share Python branch and loop exit analysis                            |     +117 / −222 |     2 |
|  [99](https://github.com/promptfoo/modelaudit/commit/dfe43083608b5c082cd1d2dda5106797b8ce5fc9) | refactor(torchserve): collect manifest references together and annotate late findings       |     +259 / −469 |     2 |
| [100](https://github.com/promptfoo/modelaudit/commit/311d9bc4f19650c3d09b056ee73a58d42399e366) | refactor(nemo): consolidate bounded archive and checkpoint scanning                         | **+397 / −688** |     2 |
| [101](https://github.com/promptfoo/modelaudit/commit/2ae7e11aa961d642a4d38ddbc601da4c53dfffdd) | fix(nemo): follow Hydra scalar references iteratively within the node budget                |     +145 / −198 |     3 |
| [102](https://github.com/promptfoo/modelaudit/commit/4c70f3cbd4b703c1b45959c8331e9b778f97abab) | refactor(skops): centralize loader and unreadable ZIP evidence                              |     +128 / −211 |     3 |
| [103](https://github.com/promptfoo/modelaudit/commit/cebe6fa52c2a6cd32f400ea5bf23915948f6b2a8) | refactor(joblib): share decompression bounds and failure handling                           |     +131 / −196 |     2 |
| [104](https://github.com/promptfoo/modelaudit/commit/53b2cd1b8a50482aaab971c95b14d7c8557f0bb3) | refactor(executorch): share ZIP preflight and reject ambiguous tails before directory reads |     +318 / −488 |     2 |
| [105](https://github.com/promptfoo/modelaudit/commit/0a6083233162f1fe4eff147794610f26ad6e9c63) | refactor(oci): centralize layer budgets and member dispatch                                 | **+463 / −611** |     2 |
| [106](https://github.com/promptfoo/modelaudit/commit/4f85dc30ffcd33a641bc526b838f74c153a1bc56) | fix(7z): snapshot member identities and enforce bounded extraction through rewinds          | **+783 / −479** |     4 |
| [107](https://github.com/promptfoo/modelaudit/commit/9c11ec8c746a6563be7b99dfc7b627138d972b63) | refactor(compressed): share bounded member readers and keep inputs open during codec setup  |     +273 / −321 |     2 |

</details>

<details>
<summary>108–116 · PyTorch ZIP and compressed staging</summary>

Check storage references and streamed blacklist evidence before the fallback rewrite. Step 116 follows 107. Original member names must survive profiling even when they resemble generated paths.

|                                                                                           Diff | Change                                                                                          |       + / − | Files |
| ---------------------------------------------------------------------------------------------: | ----------------------------------------------------------------------------------------------- | ----------: | ----: |
| [108](https://github.com/promptfoo/modelaudit/commit/6ae068b8d124b013b903d47b630108c342460d7c) | fix(pytorch): preserve streamed blacklist matches before deduplication                          |  +89 / −118 |     3 |
| [109](https://github.com/promptfoo/modelaudit/commit/ed46ec3aa60c77ac7f79ed17bf29859c09c51f0b) | refactor(pytorch): centralize ZIP runtime advisory metadata                                     | +107 / −292 |     1 |
| [110](https://github.com/promptfoo/modelaudit/commit/93489ceb4d37f3802a4373cf36f8f2508f5bd757) | refactor(pytorch): inspect tensor dimensions in a bounded opcode window                         |   +94 / −98 |     2 |
| [111](https://github.com/promptfoo/modelaudit/commit/9017118f7dbdea18fbc3e9d7a7a89f42c36a3db3) | refactor(pytorch): classify ZIP links once and keep nested locations                            |  +83 / −163 |     2 |
| [112](https://github.com/promptfoo/modelaudit/commit/25278a689c61ba4ee38f0ab323533c4822517101) | fix(pytorch): resolve the current ZIP reader and size on each bounded probe                     | +211 / −212 |     3 |
| [113](https://github.com/promptfoo/modelaudit/commit/6196572cb9dd8e934ff829a3fa23b30838a01165) | refactor(pytorch): validate storage IDs once while retaining rejected keys                      | +109 / −130 |     2 |
| [114](https://github.com/promptfoo/modelaudit/commit/9ce0ef87773bc7a85f670cd0c6409c17e32fc39e) | refactor(pytorch): reuse bounded opcode searches and literal widths                             | +126 / −237 |     3 |
| [115](https://github.com/promptfoo/modelaudit/commit/74be09c78f2d1a5205b2b518b62e9fecd84518f6) | refactor(pytorch): share raw and decoded nested pickle fallback checks                          | +229 / −456 |     2 |
| [116](https://github.com/promptfoo/modelaudit/commit/1ed2b87c4b0bb2978519937ea63e618c7e4cd65b) | fix(compressed): isolate temporary outputs and preserve original archive identities in profiles | +406 / −456 |     6 |

</details>

<details>
<summary>117–130 · Embedded Python and detector APIs</summary>

Take 117–119 in order after #2255. Check repeated aliases, callback order, work limits and the PyTorch ZIP regression. Review each direct-import or custom-scanner change separately.

|                                                                                           Diff | Change                                                                              |           + / − | Files |
| ---------------------------------------------------------------------------------------------: | ----------------------------------------------------------------------------------- | --------------: | ----: |
| [117](https://github.com/promptfoo/modelaudit/commit/043cdf47ee96d0c22a2ef372bac778470869213e) | fix(jit): share typed alias snapshots and preserve mixed assignments                |     +325 / −501 |     3 |
| [118](https://github.com/promptfoo/modelaudit/commit/67f7014aab1183d4106d6e70b16e4f04f296ef6f) | fix(jit): replay callbacks in argument order and bound nested calls                 |      +321 / −85 |     4 |
| [119](https://github.com/promptfoo/modelaudit/commit/395b3359bf82ea3a20b7db6c2511894d142d4c3d) | fix(jit): bound sequence expansion and charge for derived alias copies              |     +554 / −229 |     4 |
| [120](https://github.com/promptfoo/modelaudit/commit/53fb281f17ff9d5fbd40d985a70052fdb3482554) | refactor(jit): share framework findings while preserving sparse report fields       |     +206 / −376 |     2 |
| [121](https://github.com/promptfoo/modelaudit/commit/916880fdee67fd5c136248acf7a537172a3ef0e7) | refactor(jit): reuse ordered assignment analysis during typed member replay         |     +156 / −360 |     2 |
| [122](https://github.com/promptfoo/modelaudit/commit/c4612e000ac7e1bfa8cd2e992965c0188ba83414) | refactor(jit): share exact alias unpacking for module and reload assignments        |     +136 / −290 |     2 |
| [123](https://github.com/promptfoo/modelaudit/commit/42baa9e1f4af8bd24399a717c5a107db09a573c1) | refactor(jit): unify runpy namespace mutation and dependency tracking               | **+402 / −729** |     2 |
| [124](https://github.com/promptfoo/modelaudit/commit/197f7c1a11fb7bb5a94858271695c215ad0ea32c) | refactor(jit): bound and reuse embedded Python candidate selection                  |     +140 / −188 |     2 |
| [125](https://github.com/promptfoo/modelaudit/commit/1f6e5d4f1d21fa523dd2afce974be44f9fab2fc2) | refactor(jit): consolidate late typed member alias analysis                         |     +169 / −298 |     2 |
| [126](https://github.com/promptfoo/modelaudit/commit/469b48f718154c75b225e952d8a4d540b7722699) | refactor(jit): share ordered short-circuit checks without rescanning chain suffixes |       +76 / −71 |     2 |
| [127](https://github.com/promptfoo/modelaudit/commit/9b94ed51576cf22723d9306c571ffb31be25215e) | refactor: validate CVE patterns through the registry and simplify attribution       |      +53 / −180 |     4 |
| [128](https://github.com/promptfoo/modelaudit/commit/701822994ebd62d268c56190fe0b84e24dbbe280) | refactor: score static Python imports and calls by operation                        |      +59 / −102 |     2 |
| [129](https://github.com/promptfoo/modelaudit/commit/ed0590b8e14cffc2db7a98ef732f7c6dc88841fa) | refactor!: retire unused explanation helpers                                        |      +52 / −445 |     2 |
| [130](https://github.com/promptfoo/modelaudit/commit/69cf3801faf0495845ffe75253636be30bc4bc8a) | refactor!: replace detector summary hooks with individual checks                    |      +17 / −149 |     3 |

</details>

<details>
<summary>131–138 · Coverage, SARIF and SBOM</summary>

Hold 131–132 for compatibility. Keep the mapping safeguard, provider contract tests and traversal changes in order at 136–138. Preserve risk if a file becomes inaccessible.

|                                                                                           Diff | Change                                                                            |       + / − | Files |
| ---------------------------------------------------------------------------------------------: | --------------------------------------------------------------------------------- | ----------: | ----: |
| [131](https://github.com/promptfoo/modelaudit/commit/2f512df8f37ba5ce55f15f1700eee3035adc57a3) | refactor(results)!: consolidate location-aware coverage checks and grouped counts |  +46 / −152 |     4 |
| [132](https://github.com/promptfoo/modelaudit/commit/45f6933147560eb82155cdb765b95fdc0e1a9452) | refactor(models)!: retire four unused scanner and detector schemas                |    +1 / −52 |     2 |
| [133](https://github.com/promptfoo/modelaudit/commit/6a7896dd5b062be9f0ae0e7e7f5cc5751db87801) | refactor(licenses): share local license and dataset classification                | +210 / −384 |     2 |
| [134](https://github.com/promptfoo/modelaudit/commit/9ffb5a3b82df570763a965f6f24b146f8aff8916) | refactor(sarif): share URL and assignment parsing for finding identities          |  +83 / −225 |     2 |
| [135](https://github.com/promptfoo/modelaudit/commit/4f3391a95bd103512fd9f867e6b26e22def10916) | refactor(sarif): resolve provider fields before emitting rules and coverage       | +165 / −119 |     3 |
| [136](https://github.com/promptfoo/modelaudit/commit/288fd6f5a0d3e156e8ef6976d9012311d4404057) | fix(sbom): honor trusted producer identity in legacy mapping issues               |    +32 / −6 |     4 |
| [137](https://github.com/promptfoo/modelaudit/commit/10a2b5cda82147c45b1192084449ef1526c1846a) | test(sbom): pin typed and legacy provider ordering and risk calculation           |   +566 / −2 |     1 |
| [138](https://github.com/promptfoo/modelaudit/commit/5b8f07cb9a19824eef9e1c9caedea795f6850175) | fix(sbom): verify stream absence and bind component digests to a local root       | +425 / −356 |     4 |

</details>

<details>
<summary>139–150 · CLI and utility changes</summary>

Start with 7. Treat 139–146 as explicit product decisions. Scheduling in 144 must precede reporter removal in 145. Preserve bypass and no-egress controls, skipped-file display and import trust.

|                                                                                           Diff | Change                                                                                   |            + / − | Files |
| ---------------------------------------------------------------------------------------------: | ---------------------------------------------------------------------------------------- | ---------------: | ----: |
| [139](https://github.com/promptfoo/modelaudit/commit/c27fb73a78ca5e07c44e789f4d3aa0e3a3757a91) | refactor(cli)!: retire OpenAI documentation triage and keep --no-triage                  |       +29 / −859 |     7 |
| [140](https://github.com/promptfoo/modelaudit/commit/4aa4fa40671db8d90120636c7253b93d643f2d60) | refactor(sources)!: reject PyTorch Hub pages without fetching weights                    |  **+67 / −2857** |     7 |
| [141](https://github.com/promptfoo/modelaudit/commit/eacede3ff6ca5ee722f58e4454a9724a3a354c21) | refactor(cli)!: consolidate scanner diagnostics under doctor                             |       +20 / −532 |     5 |
| [142](https://github.com/promptfoo/modelaudit/commit/3a2ef426ad9f7b8b3f6a678f6ee0d7f84943e8f2) | refactor!: remove usage analytics and preserve deferred provider evidence                | **+126 / −2116** |    22 |
| [143](https://github.com/promptfoo/modelaudit/commit/2d93b4691b9fd5d991db4f61594c3bc0609e8af7) | refactor(cli)!: retire Promptfoo account commands and preserve delegation safeguards     |  **+32 / −1432** |     7 |
| [144](https://github.com/promptfoo/modelaudit/commit/f82541a36ea55815c2a6e958b0fb2242be11b003) | refactor(cli)!: report progress from the scheduled file list                             |       +94 / −294 |     5 |
| [145](https://github.com/promptfoo/modelaudit/commit/ea2dc0334512a32ad63e0e8ac8301b25fcc28e8e) | refactor(progress)!: replace BaseScanner reporters with core scan callbacks              |  **+48 / −3662** |    12 |
| [146](https://github.com/promptfoo/modelaudit/commit/c0d00c81665d3086761ef918965bb88cabf12c3a) | refactor(cli)!: use plain scan and transfer status on every terminal                     |       +39 / −161 |     7 |
| [147](https://github.com/promptfoo/modelaudit/commit/6bbbbea07bc3b99c0ef9152650e3fffcb32ebe8d) | refactor(cli): share text formatting while retaining deferred findings and file coverage |      +220 / −279 |     2 |
| [148](https://github.com/promptfoo/modelaudit/commit/18a09402b11e340747184ee7f222440d112858de) | refactor(cli): share Hugging Face setup while keeping direct-file scope                  |      +179 / −241 |     2 |
| [149](https://github.com/promptfoo/modelaudit/commit/bda4db7eae378048fb55baa9c4186fb90e3ff82d) | refactor(config): stop discovery when the nearest policies disagree                      |         +9 / −18 |     1 |
| [150](https://github.com/promptfoo/modelaudit/commit/d098fef080f8e2bf6392d396fe6049e81e2ab98e) | refactor!: retire unused disk and utility type declarations                              |        +7 / −191 |     3 |

</details>

<details>
<summary>151–162 · PickleScan native code</summary>

Rebuild the extension for each native revision. Check raw and structured matches, original offsets, memo numbering and exhausted coverage. Test Rust changes with cargo test, rustfmt and Clippy.

|                                                                                           Diff | Change                                                                              |       + / − | Files |
| ---------------------------------------------------------------------------------------------: | ----------------------------------------------------------------------------------- | ----------: | ----: |
| [151](https://github.com/promptfoo/modelaudit/commit/8185630ac00db2edc3789596c7c859da908b98b1) | refactor(picklescan): centralize bounded opcode operands and stack decoding         | +311 / −409 |     3 |
| [152](https://github.com/promptfoo/modelaudit/commit/78af5f5973c2c675b250ca7f793f8ca78fdf840e) | fix(picklescan): bound work and preserve evidence after the opcode limit            | +432 / −213 |     6 |
| [153](https://github.com/promptfoo/modelaudit/commit/87048fc36b1c6f3a12fa1ae61a010c6c86e67193) | refactor(picklescan): classify dangerous and dotted globals by module               | +406 / −454 |     2 |
| [154](https://github.com/promptfoo/modelaudit/commit/c50d8a7a6c74b74f3d7676954eea44a63b0394cb) | refactor(picklescan): match iterator consumers with their argument shapes           | +186 / −428 |     1 |
| [155](https://github.com/promptfoo/modelaudit/commit/061ed07d24c0f9a6352b059cef8c93f5f26f833f) | refactor(picklescan): share dictionary mutations and dispatch calls once            | +300 / −453 |     1 |
| [156](https://github.com/promptfoo/modelaudit/commit/338012adcd69f3e41046c688b4ce020f79aee559) | fix(picklescan): traverse mapping aliases iteratively on worker threads             | +285 / −492 |     2 |
| [157](https://github.com/promptfoo/modelaudit/commit/ae217f4e4c11c1f92a8560488c1efc0c135c0a3a) | refactor(picklescan): share invocation keys and native report conversion            | +136 / −215 |     3 |
| [158](https://github.com/promptfoo/modelaudit/commit/10b3b0c702810758521ffbe54ca4042b5f8015ad) | refactor(picklescan): isolate provisional warnings and growth windows               | +164 / −210 |     2 |
| [159](https://github.com/promptfoo/modelaudit/commit/ce1aef7534c9110018dbb4525c66a1ed4b17d53b) | refactor(picklescan): share bounded nested opcode probes                            | +317 / −483 |     1 |
| [160](https://github.com/promptfoo/modelaudit/commit/f8983d7bfde9675b3f9470cfbee7e66867cf3aaa) | refactor(picklescan): reuse nested payload completion and bounded Base64 candidates | +371 / −432 |     2 |
| [161](https://github.com/promptfoo/modelaudit/commit/5cae8c674b1acde519db6e2ed4f6a6595a46dc2d) | refactor(picklescan): share string match dispatch and bounded call prefixes         | +225 / −367 |     2 |
| [162](https://github.com/promptfoo/modelaudit/commit/b3782d9b5b2819545ee0219e4682da575d07ea10) | refactor(picklescan): consolidate lexer transitions and lowercase comparisons       | +124 / −212 |     1 |

</details>

<details>
<summary>163–173 · PickleScan Python</summary>

Exercise overlong reads, provider mutation, malformed storage, graph alias writes, import ownership and source cache refresh. Do not rely on an extension from a different checkout.

|                                                                                           Diff | Change                                                                                |       + / − | Files |
| ---------------------------------------------------------------------------------------------: | ------------------------------------------------------------------------------------- | ----------: | ----: |
| [163](https://github.com/promptfoo/modelaudit/commit/70fc1e012cbcef87949a0b922366880d0fb17f0d) | fix(picklescan): honor read policy before consuming streams                           | +220 / −214 |     4 |
| [164](https://github.com/promptfoo/modelaudit/commit/8f79035605a0a3533774e4176ce7480add884453) | refactor(picklescan): reuse report import proofs and archive fingerprints             | +293 / −413 |     2 |
| [165](https://github.com/promptfoo/modelaudit/commit/29fd008a9246b01a2f11769559e61215b7233090) | refactor(picklescan): prove reconstruction and direct calls per invocation            | +182 / −166 |     2 |
| [166](https://github.com/promptfoo/modelaudit/commit/783e73ee7335cd6ed3341aad70045e2b507e222a) | refactor(picklescan): validate checkpoint storage and fail closed on malformed writes | +220 / −294 |     4 |
| [167](https://github.com/promptfoo/modelaudit/commit/d29ecb3479ed542961d13f31546aaf3017d2da7b) | fix(picklescan): preserve ZIP evidence when storage providers change                  | +370 / −311 |     2 |
| [168](https://github.com/promptfoo/modelaudit/commit/cc070f84e6decd409e18b977d92daab7eb332bbe) | refactor(picklescan): share bounded ZIP and NumPy probes                              | +368 / −492 |     2 |
| [169](https://github.com/promptfoo/modelaudit/commit/e6b4350fc13255578e01685cc238c8e396a8819e) | refactor(picklescan): scan nested opcode markers in byte order                        | +157 / −179 |     4 |
| [170](https://github.com/promptfoo/modelaudit/commit/c87e6125b237d5cfc5afdabe3f7d2b46144dbce5) | refactor(picklescan): share source snapshots and runtime owner checks                 | +234 / −431 |     2 |
| [171](https://github.com/promptfoo/modelaudit/commit/003188f89093260341f872c6e333b62b2cf5fbd3) | refactor(picklescan): preserve partial call paths and sink precedence                 | +387 / −444 |     2 |
| [172](https://github.com/promptfoo/modelaudit/commit/71d96d97b1d5f37985344720f75dd7c9a9556d64) | refactor(picklescan): centralize importer cache revalidation                          | +161 / −176 |     2 |
| [173](https://github.com/promptfoo/modelaudit/commit/f61b549e9f745adf4dc6a3fc656e172e53605183) | refactor(picklescan): track assignment aliases and class constructor writes           | +356 / −513 |     5 |

</details>

<details>
<summary>174 · Paired release</summary>

Keep the producer, consumer, SARIF fingerprints, duplicate-member tests, locks, schema rotation and migration notes in the same review. Confirm both wheels and release sequencing.

|                                                                                           Diff | Change                                                                                  |      + / − | Files |
| ---------------------------------------------------------------------------------------------: | --------------------------------------------------------------------------------------- | ---------: | ----: |
| [174](https://github.com/promptfoo/modelaudit/commit/a46ce683f747ff21b178056e5bff10e1591ea87b) | fix!: retain distinct archive findings across both packages and rotate the cache schema | +269 / −24 |    27 |

</details>
