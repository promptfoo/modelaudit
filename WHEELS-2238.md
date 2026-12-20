# Release compatibility for ModelAudit and PickleScan

With PickleScan 0.3.0, both [#2355 at `519d55ee`](https://github.com/promptfoo/modelaudit/commit/519d55eed302b25ffb22f1192ce0d08b4b02b941) and the [combined branch at `50d53952`](https://github.com/promptfoo/modelaudit/commit/50d5395265d5b31ce4b0ebb1370e40885fec11eb) preserved two distinct critical references at the same opcode offset. [Main at `e0d68521`](https://github.com/promptfoo/modelaudit/commit/e0d6852122f3060d81808cb4dba168ee1109f5d7) with PickleScan 0.2.1 lost one symbol despite reporting two critical findings. **Verify the symbols and coverage as well as the finding count.**

## Release order

1. Preserve the breaking change in #2355 when merging. All three local ModelAudit wheels still identify themselves as 0.3.3. Release automation must assign ModelAudit a new version.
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
- Both builds produced distinct bounded SARIF labels for two different 257-character identifiers.
- On all three supported pairs, duplicate PyTorch members containing `copyreg.extension.code_1` and `os.system` retained both critical symbols and two SARIF fingerprints for raw and hex-encoded streams.
- `uv lock --check --offline` passed for both packages on all three revisions.

## Build evidence and limits

The new wheels used exact Git archives on Linux x86-64 with Python 3.12.14, Hatchling 1.33.0 and Maturin 1.13.3. The native build used `--offline --locked --release`. The PickleScan directory on #2355 and the combined branch matched Git tree `b40831f7` from the previous build. Both used its 0.3.0 wheel. The two main wheels were also reused.

All packaged Python files matched their source archives byte for byte. ModelAudit contained 250 files on main, 251 on #2355 and 238 on the combined branch. Each PickleScan wheel contained six Python files and one ABI3 extension. In each of six disposable environments, installed Python and native files matched the wheels. Both packages and the extension imported from that environment outside the checkout.

The environments reused third-party files from the prepared environment. Its contents were unchanged. The checks did not exercise a public index, fresh dependency resolution, other platforms or the publication workflow.

| Build              | Wheel                                                              | SHA-256                                                            |
| ------------------ | ------------------------------------------------------------------ | ------------------------------------------------------------------ |
| Main               | `modelaudit-0.3.3-py3-none-any.whl`                                | `2b69f141aa91f5fa00ebe2e18c340ec7ae16287e54ea44120808acc952769ab8` |
| Main               | `modelaudit_picklescan-0.2.1-cp310-abi3-manylinux_2_34_x86_64.whl` | `56e457f9e20db0fe906f26d6a86eddeebca64853563979c5bc82d434754c1b6e` |
| #2355              | `modelaudit-0.3.3-py3-none-any.whl`                                | `1a0fbe83c284504652f95b377dcc4dad01adb09d3c9376908697c936aad0b45f` |
| #2355 and combined | `modelaudit_picklescan-0.3.0-cp310-abi3-manylinux_2_34_x86_64.whl` | `a75ec91320c2bcc1f751279a9e6123bd3dea6bbe54516857a3ff102b0f909790` |
| Combined           | `modelaudit-0.3.3-py3-none-any.whl`                                | `a75897a107788d2729cc06ed338b930ec7fb80dcc74ce1c8bc9130c0c0dc1d6c` |
