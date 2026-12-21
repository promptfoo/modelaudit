# Release compatibility for ModelAudit and PickleScan

With PickleScan 0.3.0, both [#2355 at `c7a3a103`](https://github.com/promptfoo/modelaudit/commit/c7a3a103ebec288cd452698e5941babdb705dc1c) and the [combined branch at `2dee0677`](https://github.com/promptfoo/modelaudit/commit/2dee067778a1645ec5eb0e1916ba76e7acc1aadf) preserved two distinct critical references at the same opcode offset. [Main at `e0d68521`](https://github.com/promptfoo/modelaudit/commit/e0d6852122f3060d81808cb4dba168ee1109f5d7) with PickleScan 0.2.1 lost one symbol despite reporting two critical findings. **Verify the symbols and coverage as well as the finding count.**

## Release order

1. Include [#2357](https://github.com/promptfoo/modelaudit/pull/2357) in the ModelAudit release to correct the callback detection errors described below. Preserve the breaking change in #2355 when merging. All three local ModelAudit wheels still identify themselves as 0.3.3. Release automation must assign ModelAudit a new version.
2. Publish and verify the PickleScan 0.3.0 wheels and source distribution before uploading ModelAudit with its `>=0.3.0,<0.4.0` requirement.
3. Upgrade ModelAudit with its dependencies, update conflicting PickleScan pins, run `python -m pip check` and rescan affected archives.

These checks used local wheels. Nothing was published.

## Installed wheel matrix

The two streams were `b"\x80\x04N0N0cos\nsystem\n)R."` and `b"\x80\x04N0N0cos\npopen\n)R."`. The ZIP fixture stored them as two PyTorch members named `data.pkl`. The nested fixture concatenated them and pickled their hex encoding using protocol 4. Each scan used `max_opcodes=5` with caching disabled. All returned exit code 1 and marked coverage incomplete in SARIF.

| ModelAudit build | PickleScan | Offline dependency check | Duplicate ZIP members       | Two decoded streams |
| ---------------- | ---------- | ------------------------ | --------------------------- | ------------------- |
| Main             | 0.2.1      | Pass                     | Only `os.system`            | Only `os.system`    |
| Main             | 0.3.0      | Reject                   | Both symbols                | Both symbols        |
| #2355            | 0.2.1      | Reject                   | Both symbols, four findings | Only `os.system`    |
| #2355            | 0.3.0      | Pass                     | Both symbols                | Both symbols        |
| Combined         | 0.2.1      | Reject                   | Both symbols, four findings | Only `os.system`    |
| Combined         | 0.3.0      | Pass                     | Both symbols                | Both symbols        |

Main requires PickleScan `>=0.2.1,<0.3.0`. We installed all six pairs with `uv pip install --offline --no-deps` and ran `uv pip check --offline` in each environment. Each rejection was solely for the PickleScan version. Those combinations remain unsupported. Each four-finding run produced four distinct fingerprints. All other runs produced two critical `POST_BUDGET_GLOBAL` findings and two distinct SARIF fingerprints.

## Additional checks

- With PickleScan 0.3.0, the installed CLIs for #2355 and the combined branch each reported two critical S201 findings and exit 1 for the alert fixture, then no issues and exit 0 for a benign dictionary. Fresh JSON reports from `--no-cache --no-triage` marked both scans complete.
- On both new pairs, the installed JIT detector flagged an `eval` callback selected inside `tuple([cb, (cb := other)])` before its name was rebound to `len`. Reversing the bindings produced no findings.
- Both JIT detectors tracked callback positions after list concatenation and reversal. They distinguished `eval` from `len` across equal-length branches and through aliases of a list returned by a helper. For an unknown `range(n)` length, both reported `jit_sequence_work_limit` and retained the known `eval` target at index 1.
- For each new supported pair, the public scan API analyzed 120 PyTorch archives with embedded Python. It correctly identified 58 calls to `eval` and cleared 58 calls to `len`, all with complete coverage. Four cases involving defaults in functions returned by a factory or `remove(len)` returned exit 2 and marked SARIF coverage incomplete. Two of these unresolved callbacks were dangerous.
- Eight additional PyTorch archives tested changes in #2357. These paired `eval` and `len` after reversing a list returned by a helper, mutating a list shared by a dictionary and its shallow copy, updating a nested dictionary copy, and overwriting a key before `popitem()`. The combined branch returned eight correct, complete verdicts. #2355 alone missed all four dangerous callbacks and falsely flagged two harmless ones while reporting complete coverage.
- Six more PyTorch archives tested dictionary `pop`, `get` and `setdefault` on the combined branch. They exercised changes to a callback, a key or a shared list during evaluation. All six returned correct, complete verdicts.
- With a test limit of 64 sequence entries, both PyTorch ZIP scanners reported incomplete coverage and retained a critical S510 finding after 12 earlier code members exhausted the shared allowance. A second archive scanned on the same instance had full coverage and retained its S510 finding.
- Both builds produced distinct bounded SARIF labels for two different 257-character identifiers.
- On all three supported pairs, duplicate PyTorch members containing `copyreg.extension.code_1` and `os.system` retained both critical symbols and two SARIF fingerprints for raw and hex-encoded streams.
- `uv lock --check --offline` passed for both packages on all three revisions.

## Build evidence and limits

The new wheels used exact Git archives on Linux x86-64 with Python 3.12.14, Hatchling 1.33.0 and Maturin 1.13.3. The native build used `--offline --locked --release`. The PickleScan directory on #2355 and the combined branch matched Git tree `b40831f7` from the previous build. Both used its 0.3.0 wheel. The combined ModelAudit wheel was rebuilt. The unchanged ModelAudit wheel from #2355 and the two main wheels were reused. For this revision we reinstalled and tested both combined-branch pairings and reused the results for the four unchanged pairings.

All packaged Python files matched their source archives byte for byte. ModelAudit contained 250 files on main, 251 on #2355 and 238 on the combined branch. Each PickleScan wheel contained six Python files and one ABI3 extension. In each of six disposable environments, installed Python and native files matched the wheels. Both packages and the extension imported from that environment outside the checkout.

The environments reused third-party files from the prepared environment. Its contents were unchanged. The checks did not exercise a public index, fresh dependency resolution, other platforms or the publication workflow.

| Build              | Wheel                                                              | SHA-256                                                            |
| ------------------ | ------------------------------------------------------------------ | ------------------------------------------------------------------ |
| Main               | `modelaudit-0.3.3-py3-none-any.whl`                                | `2b69f141aa91f5fa00ebe2e18c340ec7ae16287e54ea44120808acc952769ab8` |
| Main               | `modelaudit_picklescan-0.2.1-cp310-abi3-manylinux_2_34_x86_64.whl` | `56e457f9e20db0fe906f26d6a86eddeebca64853563979c5bc82d434754c1b6e` |
| #2355              | `modelaudit-0.3.3-py3-none-any.whl`                                | `89dabc8b48f5cc3c3bd27dddc61a2aed7aa4474232cf968b71d3f32d97c58702` |
| #2355 and combined | `modelaudit_picklescan-0.3.0-cp310-abi3-manylinux_2_34_x86_64.whl` | `a75ec91320c2bcc1f751279a9e6123bd3dea6bbe54516857a3ff102b0f909790` |
| Combined           | `modelaudit-0.3.3-py3-none-any.whl`                                | `374ad3e0069ede08ded16803ca74f9890943f4e93583854e11a17aca64796d21` |
