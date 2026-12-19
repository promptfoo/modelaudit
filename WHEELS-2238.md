# Release compatibility for the ModelAudit and PickleScan split

The installed [release PR head](https://github.com/promptfoo/modelaudit/commit/c6206d1fc953af580ee2c9ac10feef7e49523a69) preserved both critical references when two pickle streams shared an opcode offset. [Main](https://github.com/promptfoo/modelaudit/commit/e0d6852122f3060d81808cb4dba168ee1109f5d7) lost one reference while still returning exit 1 and two critical findings. **Check the symbols and coverage as well as the number of findings.**

Both local ModelAudit wheels identify themselves as 0.3.3. Keep the revision and wheel digest with the evidence. Release automation must assign a new ModelAudit version and publish and verify PickleScan before uploading its dependent ModelAudit wheel. Nothing was published.

## Installed wheel matrix

The fixtures contain references to `os.system` and `os.popen`. One uses two ZIP members named `data.pkl`. The other has two streams in one hex-encoded literal. Both use a five-opcode budget and a fresh scan with caching disabled. They exercise partial analysis. Each scan exited 1.

| ModelAudit build | Declared PickleScan range | Installed PickleScan | Offline dependency check | Duplicate ZIP members       | Two decoded streams |
| ---------------- | ------------------------- | -------------------- | ------------------------ | --------------------------- | ------------------- |
| Main             | `>=0.2.1,<0.3.0`          | 0.2.1                | Pass                     | Only `os.system`            | Only `os.system`    |
| Main             | `>=0.2.1,<0.3.0`          | 0.3.0                | Reject                   | Both symbols                | Both symbols        |
| Release PR       | `>=0.3.0,<0.4.0`          | 0.2.1                | Reject                   | Both symbols, four findings | Only `os.system`    |
| Release PR       | `>=0.3.0,<0.4.0`          | 0.3.0                | Pass                     | Both symbols                | Both symbols        |

Except for the four-finding case, every cell had two critical findings and two SARIF fingerprints. The cross-version combinations were deliberately installed without dependency resolution for diagnosis. Each failed `uv pip check` solely on the ModelAudit dependency range. Both remain unsupported.

## Release pair controls

- The installed CLI scanned an alert fixture with two critical S201 findings and exit 1. A benign dictionary yielded no issues and exit 0. Both runs used `--no-cache --no-triage` and wrote new JSON reports.
- A duplicate-member PyTorch archive containing `copyreg.extension.code_1` and `os.system` retained both critical symbols with two distinct SARIF fingerprints and exit 1. The result held for both raw and hex-encoded streams. This fixture alone also passes on main, which is why the two-symbol comparison above matters.
- Offline `uv lock --check` passed for both packages on both revisions. The two matched wheel pairs each passed `uv pip check` with 175 distributions.

## Reproduction and scope

Built exact Git archives on Linux x86-64 with Python 3.12.14, Hatchling 1.33.0 and Maturin 1.13.3. Native builds used `--offline --locked --release`. All packaged Python files matched the respective source archives byte for byte, including all 251 ModelAudit and six PickleScan files on the release head. Each PickleScan wheel contained a single ABI3 native extension.

Four disposable virtual environments installed the local wheels and reused third-party dependency files from the prepared environment. The shared environment was unchanged. Runs started outside the repository and verified both Python packages and the native extension resolved inside the respective virtual environment. No public index, other platform, or publication workflow was tested.

| Release wheel                                                      | SHA-256                                                            |
| ------------------------------------------------------------------ | ------------------------------------------------------------------ |
| `modelaudit-0.3.3-py3-none-any.whl`                                | `1b5f04efd8712485e63d36b62cb054bfc71624dcd03e4f496578b3333248be9d` |
| `modelaudit_picklescan-0.3.0-cp310-abi3-manylinux_2_34_x86_64.whl` | `454096cd621641b66e2a345a0795320327381e664893276332960832e3b5fd27` |
