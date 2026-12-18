# Native checkout execution: Windows x64 and Intel macOS

**Proposal only. Native execution NOT MEASURED.** [Patch](native-checkout.patch) adds a
read-only PR matrix alongside the existing Apple Silicon job. The owner can review it with
`git apply --check docs/proposals/native-checkout.patch` and apply it in a separate workflow
change. No release download, publishing permission, repository signing key or uploaded workspace.

## Original build checks

The development runner checks the **original** executable for Windows zone or macOS
quarantine marks before copying. A clean temporary copy alone cannot establish that the
source was unmarked. Refuse marked inputs or inspection errors. Rebuild from the reviewed
checkout on a trusted native host; do not clear marks or substitute a downloaded executable.

The runner requires a nonempty regular file within the release size limit. It checks opened
file identity and metadata while making a bounded private copy, hashes those same bytes,
and supplies that snapshot to the installer. The final installed digest must agree. Keep
the build and temporary directories private and stable: this is neither compiler provenance
nor protection against a hostile host. `python scripts/test_native_checkout.py` exercises
modeled mark failures and local staging, not native Windows or Intel Mac execution.

## What each job must show

Build `cargo build --locked --release -p nrea-cli` on the named runner. Run
`python scripts/native_checkout.py windows <release-dir>` or substitute `macos` on Intel.
Use a fresh, trusted build directory: **these commands execute the local build**.

Before installing, the development runner also checks `IsWow64Process2` on Windows and
`sysctl.proc_translated` on macOS. Use native x64 Python on Windows x64 or native Intel Python on
an Intel Mac. Stop on probe errors; an absent translation flag on Intel (`ENOENT`) is supported.
This rejects common emulation mistakes, not forged runner logs or a dishonest OS.
`python scripts/test_native_checkout.py` exercises modeled responses, not native host evidence.

| Runner | Install under test | Evidence boundary |
|---|---|---|
| `windows-2025` | CPython 3.13 x64, hash-pinned wheels, real ACL checks, local Ed25519 test statement, installed PE | Other platform files are inert. No production key, Authenticode or SmartScreen claim. |
| `macos-15-intel` | Native Intel build, local checksum, `install.sh` including its version check | Not signed CLI installation. Not the Apple Silicon cross-build, a notarization test or a published release. |

The [runner](../../scripts/native_checkout.py) compares installed and original SHA-256, checks
`doctor` OS, architecture and workspace version, then signs a staged JavaScript fixture with a
separate disposable key. It requires trusted verification of the full inventory and then exit
`1` **and** only a modified `app.js` finding after changing the staged copy. The signature must
remain trusted, the inventory size unchanged and all other files verified. Setup errors are
not evidence. Record the exact tested commit, runner image, job URL and JSON stdout for each
successful run. No matching runner or missing dependencies means **NOT MEASURED**, not pass.

## Publisher control before execution

Windows and Linux exercise the signed installer by default. On an Intel Mac with independently
reviewed dependencies, run `python scripts/native_checkout.py macos <release-dir> --require-publisher`.
This mode never falls back to the checksum installer, including when cryptography is unavailable.
The proposed Intel job still uses checksums. Its `wrong_publisher_rejected` field is `null`, not a pass.

For signed runs a different disposable key signs the **same** statement first. Only a signature
mismatch and an empty destination allow the trusted fixture signer to proceed. A successful JSON
receipt reports `wrong_publisher_rejected: true` after installation and the runtime checks. This tests
an explicit local pin, not OS code signing, actual publisher identity or production key custody.

## Inventory consistency

The development harness requires the doctor, protection and both verification reports
to identify `nrea`, the expected workspace version and report schema `1.0`. A dry run,
missing manifest, unsigned output or empty copy cannot qualify. The number of copied
fixture files must match the clean signed inventory before the tamper test starts.
These are consistency checks on local reports, not independent proof of a native run.

The development harness checks the [Rust verification report](../../crates/nrea-core/src/model.rs)
before and after changing the staged file. Both reports must show a present, valid manifest and
a present, valid, trusted signature. Inventory counts must be nonnegative JSON integers, not
booleans or floating-point values. The clean result must have no issues and verify every file
before the harness changes anything. The modified result must account for the same inventory,
with only `app.js` modified and all other files verified. Neither result may have missing or
unexpected files. If the reports conflict, keep the logs and rerun on a trusted build; never
edit the record. These consistency checks do not authenticate the host or its logs.

## Dependency and local controls

MEASURED on Linux: `python scripts/test_native_checkout.py` passed 13 tests. These include single-record stdout, mixed-failure controls, modeled PE and Mach-O selections, refusal of an unrelated error or leftover state, a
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

## Capture signed install evidence

Development checkout only. On each **native** host use a clean trusted local build of the
same revision, a fresh private `receipts` directory outside the build, and a reviewed,
hash-pinned Python environment. Do not run downloaded release binaries. Do not use an
emulator, translated process, or a cross-build. The existing Apple Silicon pins are not
Intel pins: **stop** if a reviewed Intel package set is unavailable.

Run only the matching line from the repository root, replacing the build path if needed:

```text
python scripts/native_checkout.py windows target/release --receipt-dir receipts
python3 scripts/native_checkout.py macos target/release --receipt-dir receipts
```

`--receipt-dir` forces the test-signed path even on Intel macOS. After the wrong-publisher,
installation, inventory and tamper checks, it rehashes the source and installed binaries,
then creates `windows.json` or `macos.json` without replacing a file. No redirection is
needed. On failure discard that attempt; preserve the original logs and job URLs separately.
Use stable, access-controlled directories throughout. Never edit a receipt or combine jobs
from different revisions. This is not host attestation or production code signing.

Transfer just the original files into `pair/` in the review workspace. Use the
[signed desktop pair checker](https://github.com/dolev159/Nrea/pull/95) on a checkout
containing that proposal with `--signed-desktop-pair`, the exact signed assets, both
independently trusted public keys, tag and minimum tag. Require a successful exit and both
host digests. If signing or packaging changed the executable, repeat native testing on the
final trusted build instead of changing the recorded hash.

**MEASURED** on Linux: `python scripts/test_native_checkout.py` passed 18 tests including
modeled capture, write conflicts, changed bytes and failed exercises. **NOT MEASURED**:
actual Windows and Intel Mac execution. AgentRun / OpenAI assistance, not a Nexus session.
