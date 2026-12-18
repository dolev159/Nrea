# Native checkout execution: Windows x64 and Intel macOS

**Proposal only. Native execution NOT MEASURED.** [Patch](native-checkout.patch) adds a
read-only PR matrix alongside the existing Apple Silicon job. The owner can review it with
`git apply --check docs/proposals/native-checkout.patch` and apply it in a separate workflow
change. No release download, publishing permission, repository signing key or uploaded workspace.

## What each job must show

Build `cargo build --locked --release -p nrea-cli` on the named runner. Run
`python scripts/native_checkout.py windows <release-dir>` or substitute `macos` on Intel.
Use a fresh, trusted build directory: **these commands execute the local build**.

| Runner | Install under test | Evidence boundary |
|---|---|---|
| `windows-2025` | CPython 3.13 x64, hash-pinned wheels, real ACL checks, local Ed25519 test statement, installed PE | Other platform files are inert. No production key, Authenticode or SmartScreen claim. |
| `macos-15-intel` | Native Intel build, local checksum, `install.sh` including its version check | Not signed CLI installation. Not the Apple Silicon cross-build, a notarization test or a published release. |

The [runner](../../scripts/native_checkout.py) compares installed and original SHA-256, checks
`doctor` OS, architecture and workspace version, then signs a staged JavaScript fixture with a
separate disposable key. It requires trusted verification of the full inventory and then exit
`1` **and** a modified `app.js` finding after changing only the staged copy. Setup errors are
not evidence. Record the exact tested commit, runner image, job URL and final JSON line for each
successful run. No matching runner or missing dependencies means **NOT MEASURED**, not pass.

## Inventory consistency

The development harness checks the [Rust verification report](../../crates/nrea-core/src/model.rs)
before and after changing the staged file. Both reports must show a present, valid manifest and
a present, valid, trusted signature. Inventory counts must be nonnegative JSON integers, not
booleans or floating-point values. The clean result must have no issues and verify every file
before the harness changes anything. The modified result must account for the same inventory,
with only `app.js` modified and all other files verified. Neither result may have missing or
unexpected files. If the reports conflict, keep the logs and rerun on a trusted build; never
edit the record. These consistency checks do not authenticate the host or its logs.

## Dependency and local controls

MEASURED on Linux: `python scripts/test_native_checkout.py` passed 8 tests. These include a
local ELF copied without execution, a shell version stub and simulated CLI reports. To exercise
an actual Linux checkout build, install the [Linux pins](../../scripts/signed-linux-requirements.txt)
with CPython 3.12 and run `python scripts/native_checkout.py linux <release-dir>`.

MEASURED wheel selection, not installation: CPython 3.13 `win_amd64` resolves all Windows pins,
`macosx_11_0_arm64` resolves the macOS pins, but `macosx_15_0_x86_64` fails the cffi hash check.
The pinned cryptography release also did not resolve for Intel. Reproduce on Linux in a temporary
directory, from the checkout root (pip evaluates platform markers on the **downloading** host):

```sh
work=$(mktemp -d)
sed "s/ ; sys_platform == 'win32'//" scripts/signed-desktop-requirements.txt > "$work/windows.txt"
python -m pip download --no-deps --only-binary=:all: --require-hashes --python-version 313 --platform win_amd64 -r "$work/windows.txt" -d "$work/windows"
python -m pip download --no-deps --only-binary=:all: --require-hashes --python-version 313 --platform macosx_11_0_arm64 -r scripts/signed-desktop-requirements.txt -d "$work/arm"
python -m pip download --no-deps --only-binary=:all: --require-hashes --python-version 313 --platform macosx_15_0_x86_64 -r scripts/signed-desktop-requirements.txt -d "$work/intel"
```

The last command is an expected failure. Do not remove the pins. Before claiming signed Intel
installation, independently review an Intel dependency set, test it on Intel hardware and rerun
the offline signed installer there with real file permissions and quarantine checks.
