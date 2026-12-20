# Installing NREA

NREA is a single command-line binary. It has **no external runtime dependencies** — no .NET,
Node.js, Python, Docker, or background service is required to run it. Optional integrations
(gitleaks, syft, osv-scanner, trivy, cosign) are detected only if present on `PATH`; when they are
missing, NREA reports them as `UNKNOWN` or `SKIPPED` (never as clean) and does not treat them as errors.

## Supported release assets

Prebuilt binaries are published on the
[GitHub Releases page](https://github.com/dolev159/Nrea/releases):

| Platform | Asset | Checksum asset |
|---|---|---|
| Windows x86_64 | `nrea-windows-x86_64.exe` | `nrea-windows-x86_64.exe.sha256` |
| Linux x86_64 | `nrea-linux-x86_64` | `nrea-linux-x86_64.sha256` |
| Linux aarch64 | `nrea-linux-aarch64` | `nrea-linux-aarch64.sha256` |
| macOS x86_64 | `nrea-macos-x86_64` | `nrea-macos-x86_64.sha256` |
| macOS Apple Silicon | `nrea-macos-aarch64` | `nrea-macos-aarch64.sha256` |

`v2.1.0` publishes the Linux and macOS aarch64 assets listed above. Source install remains
available with `cargo install --git https://github.com/dolev159/Nrea --locked nrea-cli`.

Download URL pattern:

```
https://github.com/dolev159/Nrea/releases/download/<tag>/<asset>
```

The latest stable release is [v2.1.0](https://github.com/dolev159/Nrea/releases/tag/v2.1.0).
Installer defaults follow the workspace version `2.1.0`. The examples below that download
published assets pin `v2.1.0`.
Before installing, choose an approved published tag that meets your minimum version.
**Do not downgrade** to match an example. Checksum-only installers run the binary and do not
independently authenticate its publisher; use the opt-in signed metadata and rollback-floor
checks when an independent key and minimum version are available.

Windows x86_64 and Linux x86_64/aarch64 are verified. macOS
arm64 source builds pass the full `cargo test --workspace` suite and CLI smoke in CI, and the
release workflow cross-builds and architecture-asserts the x86_64 artifact; the published
macOS x86_64 binary has not been executed on an Intel Mac in this validation
(`docs/macos-verification.md`). `v2.1.0` publishes `nrea-linux-aarch64` and
`nrea-macos-aarch64`. `install.sh` selects the matching asset and verifies
its `.sha256` file. On an unsupported architecture, the installer stops before downloading
and you should build from source instead.

From a clone, `sh install.sh` and `powershell -File .\install.ps1` delegate to the verified
scripts under `scripts/`. The same wrappers can be downloaded from the repository; set
`NREA_INSTALL_REF` to an approved tag when you do not want the `main` installer script.

## Windows

Run the installer from a PowerShell 5+ prompt in the repository checkout:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1 -Version v2.1.0
```

This installer supports Windows x86_64 only. It downloads `nrea-windows-x86_64.exe` and its
`.sha256` over TLS 1.2, verifies that the checksum file is a single record for that asset,
installs `nrea.exe` to `%LOCALAPPDATA%\Nrea\bin`, runs `nrea --version`, and prints
instructions for adding the directory to `PATH`. It does **not** edit your `PATH` automatically.
A checksum mismatch aborts with an error and installs nothing.

Options:

| Parameter | Default | Meaning |
|---|---|---|
| `-Version` | `v2.1.0` | Release tag to download (with or without a leading `v`) |
| `-InstallDir` | `$env:LOCALAPPDATA\Nrea\bin` | Destination directory |
| `-Force` | off | Replace an existing `nrea.exe` in `-InstallDir` |
| `-LocalBinary` | none | Install a local `.exe` instead of downloading |
| `-LocalChecksum` | none | Explicit `.sha256` file for `-LocalBinary` (otherwise `<LocalBinary>.sha256` is used if present) |

Examples:

```powershell
# Specific version, custom directory, replace an existing install
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1 -Version v2.1.0 -InstallDir "$env:TEMP\nrea-bin" -Force

# Offline / from-source install: verifies nrea.exe.sha256 if it sits next to the binary
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1 -LocalBinary .\target\release\nrea.exe -InstallDir "$env:TEMP\nrea-bin"

# Explicit local checksum file
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1 -LocalBinary .\target\release\nrea.exe -LocalChecksum .\nrea.exe.sha256 -InstallDir "$env:TEMP\nrea-bin"
```

The downloaded binary is never executed unless its SHA-256 matches the release `.sha256` file. A
mismatch aborts with an error and installs nothing. In local mode, if no `.sha256` file is found
next to the local binary, the script warns and installs it unverified.

Add the install directory to your user `PATH` (the installer prints the exact commands for your
directory), then open a new terminal:

```powershell
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
[Environment]::SetEnvironmentVariable('Path', $userPath + ';' + (Join-Path $env:LOCALAPPDATA 'Nrea\bin'), 'User')
```

## Offline signed install on Linux

**Development checkout, Linux x86-64 only.** This separate installer does not run downloaded
code, edit PATH, fetch releases, or change `install.sh`. Use it only with a trusted checkout,
a stable local copy of the three named binaries, an independently trusted publisher public key,
a [detached signature](release-verification.md#publisher-signature-and-rollback-floor), and a
minimum acceptable version set independently of the download. No production signing key or
signed public release is implied. Do not switch to checksum-only installation on failure.

In an isolated CPython 3.12 environment on Linux x86-64, provision the hash-pinned wheels before
going offline. Use a dedicated private directory on a trusted local filesystem with locking,
atomic rename and directory sync. Create it once, **not** on every upgrade.

```bash
python3 -m pip install --require-hashes --only-binary=:all: -r scripts/signed-linux-requirements.txt
mkdir -m 700 "$HOME/nrea-signed"
```

For initial installation, repair or upgrade, point `ASSETS` at the local binary directory:

```bash
python3 -I scripts/install_signed.py "${ASSETS:?}" --install-dir "$HOME/nrea-signed" \
  --version "${TAG:?}" --minimum-tag "${TRUSTED_FLOOR:?}" \
  --publisher-key "${TRUSTED_PEM:?}" --signature release.sig
```

The installer hashes the staged Linux copy and the other two binaries against the signed
statement, not adjacent checksums. It checks the Linux ELF class, byte order, machine and type,
not loadability, ABI compatibility, program identity or behavior. A successful exit installs
`nrea` with user-only permissions. To exercise the synthetic tests: `python3 scripts/test_install_signed.py`.

The development signed installer rehashes the staged executable before activation, including
on explicit rollback. It rejects linked files and checks the staged identity again before
replacing the live binary. This adds one local read of the executable; it does not lock out
other writers. Keep the installation directory private. If the version record advanced but
replacement failed, retry the same approved release or a newer one; do not delete the record.

**Preserve `.nrea-accepted`** alongside the binary. This record pins the highest accepted tag,
the full statement hash, and (for records written by this version) the installed binary's
SHA-256. Legacy two-field records (`<tag> <statement-sha256>`) are still accepted. Reinstalling
that exact release is allowed. Older or relabeled sets, changed bytes at the same version, corrupt
records and untracked installations fail closed. Concurrent installers cannot hold the directory
lock together. The record is replaced and synced **before** replacing the binary. An interruption
can leave a newer floor with the old program; retry with the identical approved set or a newer
one. These are separate atomic replacements, not a transaction.

**Previous binary backup and explicit rollback.** When a genuine previously accepted binary is
replaced by a different accepted release, the installer writes one retained last-known-good copy
to `.nrea-previous` in the same private directory before changing the accepted record or binary.
The backup is a bounded regular file with restrictive permissions (0600 on POSIX; private
Windows ACL checked when pywin32 is available), fsynced and atomically renamed. It contains a
small `nrea-previous-v1` header with the previous tag, statement hash and binary SHA-256,
followed by the binary bytes (maximum 128 MiB plus the header). Rotation keeps only one previous
copy. Repairing a corrupted binary keeps an existing valid backup instead of backing up the
corrupt bytes; a corrupt or unsafe existing backup fails closed. Symlinks, reparse points,
multi-link files and oversized files are refused.

To restore the retained previous binary explicitly:

```bash
python3 -I scripts/install_signed.py --rollback --install-dir "$HOME/nrea-signed"
```

Rollback is a local recovery action, not a new signed install. It requires a valid private
directory and `.nrea-accepted`, verifies that `.nrea-previous` is a regular single-link
non-reparse file, parses its bounded header, checks that the backup tag is not newer than the
accepted floor, verifies the backup binary SHA-256 and platform executable header, then stages,
fsyncs and atomically replaces the binary with user-only permissions. It **does not change
`.nrea-accepted`**: the accepted floor stays at the highest accepted version, older signed sets
remain rejected, and a later identical or newer approved set can be installed. It does not
re-authenticate the publisher because no signature is retained with the backup; it restores
only local bytes whose digest matches the locally recorded header. Missing, corrupt, truncated,
tampered or unsafe backups, or a missing/corrupt record, fail closed without changing the binary
or record. Repeated rollback is idempotent. The installer never executes the binary and has no
automatic health check or automatic restore; an activation failure leaves the old binary in
place with the advanced floor and the retained backup, and recovery is either explicit
`--rollback` or retrying the identical/newer approved set.

These controls do not protect against a compromised signer, a malicious local administrator, a
writer who can restore or delete local state (including both the record and backup), writable
parent directories, or frozen update feeds. A local backup digest is not a publisher signature.
**Development replay:** `python scripts/test_signed_desktop.py -k rollover -v` exercises an
explicit publisher pin change under an independent signed revocation policy. It checks that a
retired publisher, stale pin, mismatched metadata and wrong revocation authority leave the
installation and freshness floor unchanged. Only the correctly pinned upgrade advances both.
This is manual trust replacement, not automatic key discovery. Windows and macOS cases on
Linux use inert fixtures with modeled host checks; no downloaded program runs.

Retain an external minimum and trusted backups. CI runs the Linux installer tests and simulated
desktop cases; see [release verification](release-verification.md#signed-installer-backup-and-rollback)
for platform limits.

## Desktop signed install (development checkout)

Backup creation checks the installed binary for Windows zone information or macOS quarantine
before and after copying. Rollback checks the retained backup the same way. A detected mark
or inspection failure stops that copy before activation. Do not clear the mark: keep the
private directory stable and obtain a fresh verified release in a separate private directory.
Keep the accepted minimum version from the original installation. These checks do not
re-authenticate the backup or prevent changes by a writer who controls the directory.

Windows x64 uses CPython 3.13 with `scripts/signed-desktop-requirements.txt`. The macOS hashes
resolve on Apple Silicon, not the Intel host required by the installer. Do not bypass hash checks.
The same `.nrea-previous` backup and explicit `--rollback` recovery semantics apply to the
simulated desktop paths; real Windows ACL behavior and Intel macOS runtime behavior are not
measured in this checkout. See the [native checkout proposal](proposals/native-checkout.md) for
wheel tests and execution limits.

### Offline desktop wheel selection

After [downloading reviewed wheels](proposals/native-checkout.md#dependency-and-local-controls),
place the wheels together in a trusted local directory. From the checkout, use Python 3.11 or
newer with pip. The script selects for CPython 3.13, not the interpreter running the check.

```sh
python -I scripts/desktop_wheels.py "$wheelhouse" win_amd64 macosx_11_0_arm64 macosx_15_0_x86_64
```

Request only the targets you need. The command runs pip offline, checks each selected wheel's
hash against the checkout pins and emits one JSON object. A failed target makes the command
exit nonzero without discarding the other results. The Windows check requires pywin32 even on
Linux. This tests selection of the explicit pins, **not** installation, transitive dependency
resolution, OS support or signed CLI execution. Never substitute an ARM result for Intel.

### Check an approved Intel wheelhouse (development only)

After [reviewing the Intel lock](#review-an-intel-mac-pin-file-before-installation), test
selection on a transfer machine before taking the files to the Intel host:

```sh
python3 -I -B scripts/desktop_wheels.py "${WHEELS:?}" macosx_15_0_x86_64 \
  --intel-lock "${CANDIDATE:?}" --approved-sha256 "${APPROVED_LOCK_SHA256:?}"
```

Supply the independently retained **lock** digest, not the wheel digest. The checker gives pip
only the policy-checked snapshot. Check `ok` and `lock_sha256` in the Intel result. A bad lock
fails the target without falling back to the desktop pins. Other targets still use their
checkout pins. This is filename/tag and hash selection, not proof that a native module loads.
No Intel wheel, lock approval or native receipt is provided by this command.

### Review an Intel Mac pin file before installation

Development checkout only. **No approved Intel lock is supplied here.** An owner must
independently review the source and digests of Intel-compatible wheels and the exact bytes
of a proposed lock. Do not select an older cryptography version just because it resolves.
Do not take a lock digest from the same untrusted download. Keep the wheelhouse and output
in private, stable directories. Do not mix this environment with the Windows job.

The candidate must contain exactly `cffi`, `cryptography` and `pycparser`, one per line,
with versions matching the desktop baseline. Use `package==version --hash=sha256:<digest>`
with lowercase hex. Additional approved hashes on the same line are allowed; no markers,
includes, URLs, comments or pip options. Run the policy check on the review host:

```sh
python3 scripts/check_intel_pins.py "${CANDIDATE:?}" \
  --approved-sha256 "${APPROVED_LOCK_SHA256:?}" --out "${WORK:?}/intel.txt"
```

Require exit zero and `policy_checked: true`. The new file preserves the approved bytes.
This checks the lock, **not** wheel architectures, availability, authenticity or native
execution. Separately on the native Intel Mac, using a fresh CPython 3.13 virtual environment
and a local directory containing only trusted wheels, check resolution without installing:

```sh
python3 -m pip --isolated install --dry-run --ignore-installed --no-index --no-cache-dir \
  --find-links "${WHEELS:?}" --only-binary=:all: --require-hashes -r "${WORK:?}/intel.txt"
```

Stop on any failure. Only after review, install in that environment with the same command
without `--dry-run`. Run `python3 -m pip check` before the [native checkout](proposals/native-checkout.md).
Policy, resolution and installation are distinct; none alone is a signed-install receipt.

## Linux and macOS

The development shell installer requires a downloaded checksum to contain exactly
one SHA-256 digest, two spaces and the selected asset name. It accepts LF, CRLF or
no final newline. A different platform name, extra record or trailing data stops
installation. Local checksum handling is unchanged. A same-channel checksum does
not establish who published a binary.

Run the shell installer from the repository checkout:

```sh
sh scripts/install.sh --version v2.1.0
```

It detects Linux or macOS and `x86_64`/`amd64` or `aarch64`/`arm64`, then selects
`nrea-linux-x86_64`, `nrea-linux-aarch64`, `nrea-macos-x86_64`, or `nrea-macos-aarch64`.
The installer prints the detected platform, downloads the binary and `.sha256` with `curl`
(falling back to `wget`), verifies with `sha256sum` on Linux or `shasum -a 256` on macOS, and
installs to `${NREA_INSTALL_DIR:-$HOME/.local/bin}/nrea`.
The development installer tests `--version` on a temporary file in the destination directory
and rechecks its bytes before replacing the previous executable. A failed smoke test leaves
the previous installation in place. Use a trusted directory; links and non-file destinations
are rejected. A checksum is not publisher authentication. Without a local checksum the
installer warns and compares the staged copy to the supplied build; use only trusted inputs.

Options:

| Option | Default | Meaning |
|---|---|---|
| `--version <tag>` | `v2.1.0` | Release tag to download (with or without a leading `v`) |
| `--install-dir <dir>` | `$NREA_INSTALL_DIR` or `$HOME/.local/bin` | Destination directory |
| `--local-binary <path>` | none | Install a local Linux/macOS binary instead of downloading |
| `--local-checksum <path>` | `<local-binary>.sha256` if present | Explicit `.sha256` file for `--local-binary` |
| `--offline` | off | Refuse network downloads; require a local archive or binary plus checksum |
| `--archive <path>` | none | Offline release binary, or a directory that contains the platform asset |
| `--checksum <path>` | none | SHA-256 file for `--archive` |
| `--metadata <file>` | none | Optional signed `nrea-release-metadata-v1` JSON |
| `--metadata-public-key <pem>` | none | Trust root for `--metadata` (required with `--metadata`) |
| `-h`, `--help` | | Show usage |

In the development shell installer, supply each option once, with a nonempty value.
Both `--option value` and `--option=value` work. Omit an unused option entirely:
an empty `--local-binary` must not start a download, and an empty `--local-checksum`
must not silently fall back to automatic checksum discovery.

Examples:

```sh
# Specific version and directory
sh scripts/install.sh --version v2.1.0 --install-dir /tmp/nrea-install-test

# Default directory via environment variable
NREA_INSTALL_DIR="$HOME/.local/bin" sh scripts/install.sh --version v2.1.0

# Offline / from-source install (verifies <binary>.sha256 if present)
sh scripts/install.sh --local-binary ./target/release/nrea --install-dir "$HOME/.local/bin"

# Explicit local checksum file
sh scripts/install.sh --local-binary ./target/release/nrea --local-checksum ./nrea.sha256 --install-dir "$HOME/.local/bin"
```

The shell installer replaces an existing `nrea` binary in the destination directory using a staged
copy and `mv`. Unsupported operating systems fail with a clear error before downloading.
Linux and macOS `x86_64` and `aarch64`/`arm64` select the matching published asset.

Add the install directory to `PATH` if it is not already there (the installer prints the exact
line):

```sh
export PATH="$HOME/.local/bin:$PATH"
```

Put that line in your shell profile (for example `~/.bashrc` or `~/.zshrc`) to make it persistent.

### Stage native job artifacts for review

For the [manual receipt proposal](https://github.com/dolev159/Nrea/pull/105), confirm both native jobs ran successfully on the same reviewed revision, run and attempt. Save the job logs and original artifact ZIPs. Obtain each artifact SHA-256 from its trusted upload record, **not** by hashing an untrusted download. These are archive digests, not executable or JSON digests.

From a trusted development checkout, use a private, stable parent and a new output directory.
Run Python in isolated mode so the artifact directory and `PYTHONPATH` cannot supply helper modules.
For a complete set of API exports, [receipt intake](receipt-intake.md) also checks the jobs and attempt before staging:

```sh
python3 -I scripts/stage_receipt_pair.py --windows windows.zip --windows-sha256 "${WIN_DIGEST:?}" \
  --macos macos.zip --macos-sha256 "${MAC_DIGEST:?}" --out "${WORK:?}/pair"
```

Both pins are checked before parsing either ZIP. The helper copies the original JSON bytes without extraction by member path. It accepts only one host-named record per archive, with a 64 KiB archive and 4 KiB JSON limit. Require exit zero and `staged: true`. On a failed write the helper tries to remove only unchanged files it staged in the original directory. This is not atomic: keep the parent private and stable. On failure inspect leftovers, retain the original artifacts and retry with a fresh output path.

Staging checks transport and host labels only. It does **not** qualify the JSON as a receipt, verify a publisher, or attest to a runner. Use the [signed pair checker](https://github.com/dolev159/Nrea/pull/95) with the [approved release build pins](https://github.com/dolev159/Nrea/pull/99) on that directory. Keep the release run ID distinct from the collection run ID. The workflow and review commands are separate proposals.

## From source

Use stable Rust and Cargo, as in CI. The core CLI runs standalone; adapters may need other tools.

```sh
git clone https://github.com/dolev159/Nrea.git
cd Nrea
cargo build --locked --release -p nrea-cli
```

The binary is written to:

- Windows: `target\release\nrea.exe`
- Linux/macOS: `target/release/nrea`

Run it directly:

```sh
# Linux/macOS
./target/release/nrea --version
./target/release/nrea doctor

# Windows PowerShell
.\target\release\nrea.exe --version
.\target\release\nrea.exe doctor
```

To put the source build on `PATH`, install it with the local-binary mode of the installer above
(`-LocalBinary` / `--local-binary`). Source builds do not have a release `.sha256` file unless you
generate one; local mode verifies one if present and otherwise warns that it is installing an
unverified local binary.

Optional checks from a source checkout:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Verify checksums manually

Every release asset has a matching `.sha256` file containing the lowercase SHA-256 hex digest
followed by the asset filename. The install scripts enforce this automatically; to verify a manual
download:

Linux x86_64 (use `nrea-linux-aarch64` on aarch64):

```sh
curl -fLO https://github.com/dolev159/Nrea/releases/download/v2.1.0/nrea-linux-x86_64
curl -fLO https://github.com/dolev159/Nrea/releases/download/v2.1.0/nrea-linux-x86_64.sha256
sha256sum -c nrea-linux-x86_64.sha256
install -m 0755 nrea-linux-x86_64 "$HOME/.local/bin/nrea"
```

macOS Intel (use `nrea-macos-aarch64` on Apple Silicon):

```sh
curl -fLO https://github.com/dolev159/Nrea/releases/download/v2.1.0/nrea-macos-x86_64
curl -fLO https://github.com/dolev159/Nrea/releases/download/v2.1.0/nrea-macos-x86_64.sha256
shasum -a 256 -c nrea-macos-x86_64.sha256
install -m 0755 nrea-macos-x86_64 "$HOME/.local/bin/nrea"
```

Windows PowerShell:

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$base = "https://github.com/dolev159/Nrea/releases/download/v2.1.0"
$asset = "nrea-windows-x86_64.exe"
Invoke-WebRequest -UseBasicParsing "$base/$asset" -OutFile $asset
Invoke-WebRequest -UseBasicParsing "$base/$asset.sha256" -OutFile "$asset.sha256"
$expected = ((Get-Content "$asset.sha256" -Raw).Trim() -split '\s+')[0].ToLower()
$actual = (Get-FileHash $asset -Algorithm SHA256).Hash.ToLower()
if ($actual -ne $expected) { throw "SHA-256 mismatch: expected $expected, got $actual" }
"OK $actual"
```

If the checksum does not match, do not run the file. Delete it and download again from the
official release URL, or build from source.

## Verify the installation

```sh
nrea --version   # compare with the approved version
nrea doctor      # environment and optional-tool report
```

Exit codes for NREA commands: `0` ok, `1` policy or verification gate failed, `2` usage or I/O
error. For example, `nrea scan` exits `1` when findings meet the policy gate; that is an expected
result, not a crash. Use `nrea scan <dir> --json scan.json` to inspect findings.

## Uninstall

Windows (default install directory):

```powershell
$bin = Join-Path $env:LOCALAPPDATA "Nrea\bin"
Remove-Item (Join-Path $bin "nrea.exe") -Force
# Optional: remove the now-empty directory
if ((Test-Path $bin) -and -not (Get-ChildItem $bin)) { Remove-Item $bin -Force }
# Optional: remove the directory from your user PATH if you added it
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
$newPath = (($userPath -split ';') | Where-Object { $_ -and ($_.TrimEnd('\') -ne $bin.TrimEnd('\')) }) -join ';'
[Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
```

Linux/macOS (default install directory):

```sh
rm -f "${NREA_INSTALL_DIR:-$HOME/.local/bin}/nrea"
# Optional: remove the export PATH line you added to your shell profile
```

If you installed to a custom directory, remove `<install-dir>/nrea` (or `<install-dir>\nrea.exe`)
and any `PATH` entry you added for it. Policies, signing keys, reports, and protected output
created by NREA live wherever you wrote them and are not removed by uninstalling the binary.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `unsupported architecture: ...` | The installers support Linux and macOS `x86_64` and `aarch64`/`arm64`, and Windows `x86_64`. Use a supported host or build from source. |
| `SHA-256 mismatch ... Nothing was installed` | The download or local binary does not match the checksum file. Delete the download and retry from the official release, or point `-LocalChecksum`/`--local-checksum` at the checksum for the trusted build. Do not bypass verification. |
| `nrea.exe already exists ... Re-run with -Force` | Windows installer refuses to overwrite by default. Add `-Force`. The shell installer replaces an existing `nrea` atomically. |
| `Download failed` / TLS errors on Windows PowerShell 5 | The script enables TLS 1.2, but a proxy or firewall may still block GitHub. Check connectivity/proxy settings or install offline with `-LocalBinary`. |
| `curl or wget is required` / `sha256sum` / `shasum` missing | Install a standard download tool and checksum utility, or use local-binary mode with an existing binary. |
| `nrea: command not found` after install | The installers print `PATH` instructions but do not edit your profile. Add the directory to `PATH` and open a new terminal. |
| PowerShell refuses to run the script (`ExecutionPolicy`) | Run it for this process only: `powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1` (or `Set-ExecutionPolicy -Scope Process Bypass`). |
| `nrea scan` exits with code `1` | Policy findings met the gate (`fail_on`). This is expected for exposed releases; inspect the JSON report. Exit code `2` means a usage or I/O error. |
| `nrea doctor` or reports show optional tools as `MISSING` / `UNKNOWN` / `SKIPPED` | Optional external adapters (gitleaks, syft, osv-scanner, trivy, cosign) are not installed. This is not an error and NREA works without them; missing tools are never reported as clean. |
| `node` missing when benchmarking the JavaScript fixture | Node.js is only needed to execute the fixture's `app.js` as a benchmark command. NREA itself does not require Node.js. |
| macOS x86_64 binary / arm64 host | `v2.1.0` publishes both `nrea-macos-x86_64` and `nrea-macos-aarch64`. Intel Mac runtime remains NOT MEASURED in this validation. macOS arm64 source builds pass CI tests/smoke. |

### Optional signed release metadata gate

In the development checkout, supply each installer value option only once. Repeating a
publisher key, minimum version, destination or policy input is a usage error, even if the
values match. Fix wrapper arguments instead of appending an override. For `--rollback`,
omit release inputs entirely; an empty string still counts as a supplied value.

The signed offline installer accepts `--metadata <nrea-release-metadata.json>` (and optional `--metadata-keyring <nrea-release-keyring-v1.json>` to trust one of several metadata signing keys, `--metadata-now <UTC>`, `--revocation-list` with `--revocation-public-key` or `--revocation-keyring` for signed `nrea-revocation-list-v2`, and `--metadata-floor <nrea-metadata-floor-v1.json>`, plus optional `--metadata-ledger <ledger.jsonl>` with `--metadata-ledger-public-key` or `--metadata-ledger-keyring` and `--metadata-ledger-require-latest` to require ledger membership) to verify an offline `nrea-release-metadata-v1` document with `--publisher-key` or `--metadata-keyring` before activation; wrong tag, expiry, revocation, freshness-floor regression, tampering or key mismatch fail closed. Supplying metadata/revocation/floor options without `--metadata`, `--revocation-public-key`/`--revocation-keyring` without `--revocation-list`, or both revocation trust anchors fails closed before activation. When a metadata floor is supplied the installer checks it before activation and records the accepted metadata after activation. This is optional and does not mean published releases are signed today.

Development checkout: add `--metadata-ledger-expected-head "${APPROVED_HEAD:?}"` to a
signed offline install with ledger membership to require the exact [approved ledger
snapshot](release-ledger.md#check-an-independently-approved-snapshot). Obtain the full
lowercase digest independently. `--metadata-ledger-require-latest` alone selects the last
entry in the supplied file, even if the entire ledger is an older valid copy. Use both
options when the metadata must be latest in that exact snapshot. A mismatch stops before
activation; do not remove the pin or copy a new digest from the rejected ledger.

Supply the detached `--signature` as usual: metadata is an additional check, not a replacement. Reserve the time override for reproducible offline tests.
