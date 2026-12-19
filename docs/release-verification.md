# Release asset verification

Reproducible checks for the binaries published on the public GitHub releases page:
<https://github.com/dolev159/Nrea/releases>.

The scripts share core checks. These defaults describe the **development checkout**. The scripts in the published `v1.0.0` source still default to `v0.9.0`; specify `-Version v1.0.0` or `--version v1.0.0` explicitly there:

- `scripts/verify-release.ps1` - Windows PowerShell 5+ (uses `gh` when available, falls back to the GitHub REST API and HTTPS downloads).
- `scripts/verify-release.sh` - Bash with curl and Python 3 (standard library for checksum/smoke mode, including the adjacent `release_checks.py`; optional signed-metadata mode additionally requires Python `cryptography`). `--work-dir` selects an empty parent; only a fresh private subdirectory is cleaned up.

Neither script modifies the repository. All downloads and JSON reports go to a temporary work directory that is removed on exit unless `-KeepDownloads` / `--keep-downloads` is passed.

## What the scripts verify

1. **Release metadata** - fetches the release for the requested tag (default `v1.0.0`), checks that the tag matches the request (unless `latest` is requested) and that the release is not a draft.
   In the development Bash verifier, `--version latest` also requires the API to return
   `prerelease: false` and a canonical stable tag before downloading any assets. For a
   deliberate preview checksum check, name the exact tag instead. This channel check
   does not authenticate the publisher or establish a rollback floor.
2. **Asset set** - requires all ten expected assets to be present with nonzero metadata size:
   - `nrea-windows-x86_64.exe` and `nrea-windows-x86_64.exe.sha256`
   - `nrea-linux-x86_64` and `nrea-linux-x86_64.sha256`
   - `nrea-linux-aarch64` and `nrea-linux-aarch64.sha256`
   - `nrea-macos-x86_64` and `nrea-macos-x86_64.sha256`
   - `nrea-macos-aarch64` and `nrea-macos-aarch64.sha256`

   Published `v1.1.0` still contains the original six checksum assets. The development verifier
   expects the ten-asset set produced by the current release workflow.

   An optional `nrea-release-metadata.json` asset (produced only when the owner configures release
   signing secrets) is ignored with a warning by the default checksum-only path. The Bash verifier
   can additionally verify a local signed metadata file with `--metadata`/`--metadata-public-key`
   (plus optional signed revocation list and persisted freshness floor; see below); the PowerShell
   verifier supports the corresponding opt-in metadata policy described below.
3. **Downloaded bytes** - downloads each expected asset and checks that the downloaded binary size matches the release metadata size.
4. **Checksum format** - each `.sha256` file must contain exactly one non-empty line in the format produced by `.github/workflows/release.yml`:

   ```text
   <64 hex characters><two spaces><asset filename>
   ```

   Example (Windows asset): `4f92...a7b7  nrea-windows-x86_64.exe`. Hash comparison is case-insensitive; the listed filename must exactly match the asset name. CRLF and LF line endings are both accepted.
5. **SHA-256 integrity** - computes the SHA-256 of each downloaded binary and compares it to the `.sha256` file. When the GitHub API exposes an asset `digest` (`sha256:...`), both scripts compare it to the computed binary hash. The development Bash verifier also checks digests on sidecars and refuses malformed digests. Missing or null digests are allowed.
6. **Smoke checks** (when the matching host is available):
   - **Windows** (PowerShell script on Windows): runs the downloaded `nrea-windows-x86_64.exe`:
     - `--version` must exit 0 and print `nrea <version>` (for example `nrea 0.2.0`).
     - `doctor --json <temp file>` must exit 0 and write JSON whose `tool.name` is `nrea` and `tool.version` matches the release version.
     - `scan fixtures/generic-release --json <temp file> --fail-on critical` (read-only against the repo fixture) must exit 0, report the matching tool version, scan at least one file, and contain no absolute local paths (temporary work directory, fixture path, or user profile path). The default policy gate on this fixture exits 1 because it contains 3 high findings; `--fail-on none` is not supported by the CLI (exit 2, unknown severity), so the smoke check uses `--fail-on critical` (0 critical findings) and still validates the parsed report.
   - **Linux** (bash script on Linux/WSL): the same three checks against the downloaded Linux binary for the host architecture (`nrea-linux-x86_64` or `nrea-linux-aarch64`). Before running scan, the development Bash verifier requires the doctor report to identify `schema_version: "1.0"`, `os: "linux"` and `arch` of `x86_64` or `aarch64`. This checks the reported target, not binary authenticity. The scan must report complete coverage (`completeness.complete: true`, `completeness.skipped: []`). It expects at least the [fixture's 11 files](fixtures-generic-release.md#contents) and high-severity findings for `app.js.map` (`NREA-MAP-001`), `src/main.c` (`NREA-SRC-001`) and `config/settings.Development.json` (`NREA-CFG-001`). It rejects critical findings despite a successful exit, malformed finding identities and missing controls. Each severity count and the total in `summary` must be JSON integers matching the findings. This checks selected detections, not the entire report schema. An older CLI without these fields cannot pass this smoke check. `--skip-smoke` checks downloads only, not scan coverage.


   - On any other host the smoke checks are skipped with a clear message and only checksums are verified.

### Pass/fail rules

- **Fail** (exit 1): release not found, draft release, tag mismatch, missing expected asset, zero-size asset, download failure, size mismatch, malformed `.sha256` format, filename mismatch in `.sha256`, SHA-256 mismatch, API digest mismatch, signed metadata/revocation/floor/keyring failure, or any smoke check failure.
- **Warning only** (still exit 0): unexpected extra assets in the release. Bash reports a count; these assets are not downloaded.
- **Skip** (still exit 0 if checksums pass): smoke checks when `-SkipSmoke` / `--skip-smoke` is used or the host cannot execute the target binary.

On success the scripts show the verified assets, sizes, hashes and smoke status. Treat any nonzero exit as failure.

## Isolated policy checks

In a development checkout, Bash and PowerShell launch the metadata and ledger
checks with Python `-I`. This ignores `PYTHONPATH` and user site packages, including
startup hooks there. Use a trusted virtual environment, not a user-only install.
Before downloading, run `python3 -I -c "import cryptography"` (PowerShell: `python`
if available, otherwise `python3`). If that fails, install the reviewed dependency
in the active environment; do not drop the signature policy to make the check pass.
The interpreter selected on `PATH`, its installed packages and the adjacent scripts
must still be trusted. This is not a sandbox for the downloaded executable.

## Usage

### Windows (PowerShell 5+)

```powershell
powershell -ExecutionPolicy Bypass -File scripts\verify-release.ps1
powershell -ExecutionPolicy Bypass -File scripts\verify-release.ps1 -Version v1.0.0
powershell -ExecutionPolicy Bypass -File scripts\verify-release.ps1 -SkipSmoke
powershell -ExecutionPolicy Bypass -File scripts\verify-release.ps1 -KeepDownloads
powershell -ExecutionPolicy Bypass -File scripts\verify-release.ps1 -WorkDir "$env:TEMP\nrea-release-check"
```

Optional signed metadata, revocation, keyring and freshness-floor checks on Windows (requires
Python 3 with `cryptography` and runs before smoke execution):

```powershell
powershell -ExecutionPolicy Bypass -File scripts\verify-release.ps1 -SkipSmoke `
  -Metadata .\nrea-release-metadata.json -MetadataKeyring .\release-keyring.json `
  -MetadataNow 2026-12-15T00:00:00Z -RevocationList .\revocations-v2.json `
  -RevocationPublicKey .\revocation-public.pem -MetadataFloor .\metadata-floor.json `
  -UpdateMetadataFloor
```

Parameters: `-Version` (default `v1.0.0`; `latest` resolves the latest published release), `-WorkDir` (optional; must be empty or not exist), `-KeepDownloads`, `-SkipSmoke`, `-Repo` (default `dolev159/Nrea`), and optional `-Metadata`, `-MetadataPublicKey` or `-MetadataKeyring` (exactly one), `-MetadataNow`, `-RevocationList`, `-RevocationPublicKey` or `-RevocationKeyring` (not both), `-MetadataFloor`, `-UpdateMetadataFloor`, and optional `-MetadataLedger` with `-MetadataLedgerPublicKey` or `-MetadataLedgerKeyring` plus `-MetadataLedgerRequireLatest`. Incomplete metadata option combinations fail before any network request, and metadata/revocation verification runs before smoke.

### Linux / macOS / WSL (bash)

```bash
bash scripts/verify-release.sh
bash scripts/verify-release.sh --version v1.0.0
bash scripts/verify-release.sh --skip-smoke
bash scripts/verify-release.sh --keep-downloads
bash scripts/verify-release.sh --work-dir /tmp/nrea-release-check
```

Optional signed metadata, revocation and freshness-floor checks (Bash verifier; requires Python
`cryptography` and runs before smoke execution):

```bash
bash scripts/verify-release.sh --skip-smoke \
  --metadata ./nrea-release-metadata.json \
  --metadata-public-key ./release-metadata-public.pem \
  --metadata-now 2026-12-15T00:00:00Z \
  --revocation-list ./revocations-v2.json \
  --revocation-public-key ./revocation-public.pem \
  --metadata-floor ./metadata-floor.json --update-metadata-floor
```

Without a publisher policy, `--metadata` requires exactly one of `--metadata-public-key` or `--metadata-keyring` (local
`nrea-release-keyring-v1` JSON for metadata signing key rotation) and verifies the metadata tag
exactly matches the downloaded release tag; `--revocation-list` accepts unsigned v1 or signed v2
lists (v2 requires `--revocation-public-key` or `--revocation-keyring` and freshness checks); optional `--metadata-ledger` with `--metadata-ledger-public-key` or `--metadata-ledger-keyring` requires the metadata artifact to be recorded in a local signed ledger (`--metadata-ledger-require-latest` requires head membership); `--metadata-floor` requires an
existing strict `nrea-metadata-floor-v1` file and rejects metadata below it, while
`--update-metadata-floor` advances it only after successful metadata verification. In the
development checkout, Bash and PowerShell check any required ledger first and use the exact
recorded bytes for the metadata check. A rejected ledger cannot initialize or advance the
floor. Use a private work directory; keeping downloads also retains the recorded metadata.
A later smoke failure does not roll back an accepted metadata floor. Incomplete
option combinations fail before any network request.

Use a trusted checkout. Without `--skip-smoke`, a Linux x86_64 host runs the downloaded CLI **after** checking all artifacts. Use `--skip-smoke` unless you trust the release. To require exact Linux bytes, get the expected digest independently from a trusted source for the selected version and platform, then run:

```bash
bash scripts/verify-release.sh --version v1.0.0 --linux-sha256 "${TRUSTED_LINUX_SHA256:?supply an independent digest}"
```

The pin must be exactly 64 hex characters and cannot accompany `latest`. It applies even with `--skip-smoke`. It does not authenticate other platforms, prevent rollback to an old pin, or change the installer. Do not take the pin from the download being checked. The default tag is fixed, not an automatic update channel.

Bash accepts version tags of the form `vMAJOR.MINOR.PATCH` with optional suffix, validates the top-level non-draft release and unique expected names in `assets`, and requires positive integer sizes. Limits: 4 MiB JSON, 128 MiB per binary, 256 bytes per checksum. Both LF and CRLF are accepted, as is a single record without a final newline. Use `--keep-downloads` to inspect the private directory after the run.

On the development Bash verifier, `--version latest` requires `prerelease: false` (a JSON boolean) and a canonical stable tag before any asset download. Missing flags, leading zeros, preview tags and build suffixes fail closed. To inspect a preview, name its exact tag and use `--skip-smoke` without a stable-only signature policy. Neither a stable tag nor the API flags prove freshness or publisher identity.

Syntax check without running: `bash -n scripts/verify-release.sh`.

## Publisher signature and rollback floor

**Development Bash verifier only.** This is an opt-in verification path, not a claim that
published releases include signatures. It does not change the installers or PowerShell.
Use a trusted checkout, private workspace and Python environment with `cryptography`
available to `python3 -I`. Provision an Ed25519 public key in PEM format and the minimum
acceptable stable tag through an independent trusted channel. A key from the same download
is not a trust anchor. The detached signature can travel with the binaries.

On the development checkout, the shared Python verifier requires regular files for
both `--publisher-key` and `--signature`. Provision the trusted PEM directly (not a
symlink or a pipe). It rejects link-like final entries and checks file identity after
opening. Keep parent directories trusted and files stable: this is not a directory
lock or protection against in-place writes. The same rules apply to the signed
installer. Test locally with `python scripts/test_install_signed.py` on Linux x86-64.

```bash
bash scripts/verify-release.sh --version latest --skip-smoke --keep-downloads \
  --publisher-key "${TRUSTED_PEM:?}" --signature release.sig --minimum-tag "${TRUSTED_FLOOR:?}"
```

The publisher key and minimum tag require a detached signature, signed metadata or both.
They cover `dolev159/Nrea` only. A missing requested signature,
wrong signer, renamed or substituted binary, tag mismatch, or version below the floor stops
verification **before** smoke, even if the same channel supplies new checksums and metadata.
The Linux pin, when given with an explicit version, is an additional requirement. Without the
signed options, the old checksum policy still applies; do not fall back on verification failure.

### Verify workflow metadata before smoke

If the owner provides [signed metadata](release-metadata.md), save the JSON separately
from the download directory. It can come from the release, but **not** the trusted key,
minimum version or revocation policy. Use a trusted local clock and checkout:

```bash
bash scripts/verify-release.sh --version latest --skip-smoke \
  --publisher-key "${TRUSTED_PEM:?}" --minimum-tag "${TRUSTED_FLOOR:?}" \
  --metadata ./nrea-release-metadata.json --revocation-list "${LOCAL_REVOCATIONS:?}"
```

`--metadata` binds the resolved release tag (including `latest`), exact binary and checksum
bytes, issue time and any expiry. `--revocation-list` is optional, local and valid only
with metadata. Without it no revocation check runs. If both `--signature` and `--metadata`
are requested, both must verify against the minimum tag. Metadata defaults to the publisher key; supply `--metadata-public-key` or `--metadata-keyring` with the detached signature for a distinct signer. All requested checks apply
even with `--skip-smoke`. There is no automatic fallback.

For signed v2 lists add `--revocation-public-key <trusted-revocation.pem>` alongside
`--revocation-list`; pin that key independently. An unsigned v1 list cannot satisfy
this requirement. To check an existing [freshness floor](release-metadata.md), add
`--metadata-floor <file>` with `--metadata`. A missing floor fails verification.
The floor is read-only unless you explicitly pass `--update-metadata-floor`, which also permits initialization. Verification alone is not installation.

Replay without network access: `python3 scripts/test_verify_release.py` in the same environment.

Compare numeric `(major, minor, patch)` tuples inclusively. Each part is one to nine ASCII
digits without leading zeros except `0`; prerelease and build suffixes are not accepted.
Persist the highest successfully installed version outside the download and raise the floor
on the next run. The script does **not** store it, detect freezes or prevent replay at the
floor. Prefer an explicit trusted version where possible. Key rotation, revocation, build
provenance, the truth of platform labels and local concurrent modification are separate concerns.

**Publisher:** on a controlled machine, validate the actual platform, build provenance and
release approval first. Use the final trusted binaries, not files fetched from the distribution
channel. Keep signing material outside the repository and asset directory. Example with OpenSSL:

```bash
set -eu
python3 -I scripts/release_checks.py statement "${APPROVED_DIR:?}" "${APPROVED_TAG:?}" > statement.txt
openssl pkeyutl -sign -rawin -inkey "${SIGNING_KEY_FILE:?}" -in statement.txt -out release.sig
```

The signed bytes are ASCII lines: `nrea-release-v1`, `dolev159/Nrea`, exact tag, then one
lowercase SHA-256, two spaces and exact filename per binary in ascending filename order.
Every line ends in LF. The consumer reconstructs these bytes from the verified downloads;
only the raw 64-byte signature is needed, not `statement.txt`. Sidecars are checked separately.

**MEASURED** on synthetic inputs, `python3 scripts/test_verify_release.py` with `cryptography`:
17 tests passed, including signing, substitution, relabeling, wrong-key, floor and metadata keyring controls.
No production key, live signed download or installer update was tested.

## Signed installer backup and rollback

The opt-in offline installer (`scripts/install_signed.py`) keeps one retained last-known-good
binary at `.nrea-previous` in the private installation directory before replacing a genuine
previously accepted binary. The backup has a bounded `nrea-previous-v1` header containing the
previous tag, statement hash and binary SHA-256 plus the binary bytes, is written with restrictive
permissions, fsynced and atomically renamed, and is rotated so only one previous copy remains.
The accepted record `.nrea-accepted` pins the monotonic floor and the accepted binary hash; legacy
two-field records remain readable. Repairing a corrupt binary preserves an existing valid backup.
Existing backup files are checked for symlinks/reparse points, multiple hard links, size bounds
and matching digest; unsafe or corrupt backups fail closed.

Explicit recovery is `python3 -I scripts/install_signed.py --rollback --install-dir <dir>`.
Rollback verifies the private directory, accepted record,
backup file type, bounded header, backup tag not above the accepted floor, backup binary SHA-256
and host executable header, then atomically replaces the binary. It **does not lower or rewrite
`.nrea-accepted`** and does not re-verify a publisher signature (no signature is retained): it
restores only local bytes matching the locally recorded digest. Older signed sets remain rejected
by the floor; reinstalling the accepted or a newer signed set still works. Missing, corrupt,
truncated, tampered or unsafe backups fail closed without modifying the binary or record. The
installer never executes binaries, so there is no automatic health check or automatic rollback;
activation failure leaves the old binary and advanced floor with the backup retained.

Limits: this is recovery of a local artifact, not absolute protection. It does not defend against
a compromised signer, malicious local administrator, writable parent directories, an attacker who
can modify or delete both the record and backup, or frozen update feeds. Local backup metadata is
not signed or externally timestamped. Linux x86-64 tests exercise real locking and permissions;
Windows/macOS paths (including Windows ACL and macOS quarantine checks) are simulated in tests, so
real Windows ACL behavior and Intel macOS runtime behavior are **NOT MEASURED** here.

## Pin the download ledger snapshot (development checkout)

With signed metadata, a [local ledger](release-ledger.md) and its trusted key or keyring,
add `--metadata-ledger-expected-head "${APPROVED_HEAD:?}"` to `verify-release.sh`, or
`-MetadataLedgerExpectedHead $ApprovedHead` to `verify-release.ps1`. Obtain the full
lowercase SHA-256 head hash independently, not from the download. Both older and extended
chains fail the pin, even when the same metadata appears in each. Downloads may already
have happened; rejection precedes freshness updates and smoke execution.

Pinning a snapshot still permits historical membership. Add `--metadata-ledger-require-latest`
(or `-MetadataLedgerRequireLatest`) to require the head entry itself to record the artifact.
Neither check replaces publisher authentication. Reapprove the pin after a reviewed append.

During ledger staging the development verifier also rechecks the metadata path, size and
modification time immediately after reading. If the input changes, retry from a stable
private copy. Once captured, the ledger check and staged output use the same bytes;
later changes to the original do not update that snapshot.

## Stable inputs during hashing

The development Python release verifier compares the opened file with the inspected regular
file before hashing, then checks its identity, size and modification time on the descriptor
and path before returning a digest. If a check fails, stop the writer and verify a fresh,
private copy. Run `python scripts/test_install_signed.py AssetDigestTests` for local controls.

The development Python reader also checks release API JSON, smoke reports, detached keys,
signatures and checksum sidecars before and after reading. Supply regular files directly,
not symlinks, reparse points or pipes. A size or modification-time change during the read
requires a fresh copy, even if a parse would otherwise succeed.

This detects common file swaps, not every in-place write or a replacement after the final
check. It is not a lock or an authenticated snapshot. Keep the directory private through use
and verify the publisher independently.

## Offline regression

**MEASURED**, earlier Linux development checkout, `python3 scripts/test_verify_release.py`: 9 tests passed. The earlier suite contained 18 tests, adding signed metadata/revocation/freshness-floor/keyring/ledger integration controls (CI runs it on Linux with Python cryptography; it was not re-run on the Windows host because the local WSL Bash RPC failed). Windows PowerShell parity is covered by three Windows-only tests in `scripts/test_signed_desktop.py` (fake `gh` release double; metadata/revocation keyring and PEM success, ledger membership success/failure, revoked-tag rejection before smoke, incomplete-option fail-closed before network). A local curl double serves synthetic assets and an inert test CLI that records smoke calls. For each of the six expected assets, vary just one metadata field: boolean size, zero size, incorrect positive size, malformed digest, or incorrect SHA-256. The former script accepted 30/30 invalid sets; the development verifier accepts 0/30 and executes none. These are deterministic controls, not independent trials. A valid pinned set runs version, doctor and scan.

To replay the negative baseline, copy the test next to the old verifier in a disposable tree with an empty fixture directory. The final command is **expected to fail**:

```bash
old=$(mktemp -d)
mkdir -p "$old/scripts" "$old/fixtures/generic-release"
git show 13a1c62:scripts/verify-release.sh > "$old/scripts/verify-release.sh"
cp scripts/test_verify_release.py "$old/scripts/"
python3 "$old/scripts/test_verify_release.py" ReleaseChecks.test_metadata_sizes_and_hashes_gate_the_whole_set
```

Live downloads with the new script, macOS, Windows and real published signed metadata are **NOT MEASURED** here (signed metadata remains owner-key-gated and unpublished). The following historical results predate this change.

## Historical verification: v0.9.0

**MEASURED 2026-12-17 UTC** on the Windows host (Windows PowerShell 5.1 script run against the live release, and the bash script run under Linux/WSL on the same host).

Verified release: **v0.9.0** (`https://github.com/dolev159/Nrea/releases/tag/v0.9.0`), tag commit `ffe178a`, not draft, exactly 6 assets, no extra assets. Release workflow run 50057537514 succeeded (preflight green-CI gate, Windows/Linux/macOS builds, publish); CI run 50053869816 and secret-scan 50053869847 were green for the tagged commit.

| Asset | Bytes | SHA-256 (computed = `.sha256` file) | Smoke |
| --- | ---: | --- | --- |
| `nrea-windows-x86_64.exe` | 6,215,168 | `37d2d8c34618f8f165c742f7c2c6f74e2ff691642c49a4b60832e9863751aac2` | PASS (Windows: `--version`, `doctor --json`, `scan`) |
| `nrea-windows-x86_64.exe.sha256` | 91 | checksum file, format checked | - |
| `nrea-linux-x86_64` | 7,842,224 | `44fb20b99668ba94668f5339415ec057cd9fce74e759a67ffeb7d84f199ee734` | not executed in this run (Git Bash/MINGW host); checksum only |
| `nrea-linux-x86_64.sha256` | 84 | checksum file, format checked | - |
| `nrea-macos-x86_64` | 6,820,256 | `682c242538be37b5c370532bfa0896ede3f1ddd5cb8ff85b208fa5845180a604` | not executable on this host; checksum only |
| `nrea-macos-x86_64.sha256` | 84 | checksum file, format checked | - |

Smoke details measured for v0.9.0:

- Windows binary: `--version` printed `nrea 0.9.0`; `doctor --json` reported `tool nrea 0.9.0, os windows/x86_64`; scan of `fixtures/generic-release` with `--fail-on critical` exited 0 with 11 files and 7 findings and no local paths in the JSON report.
- Previous verified releases: v0.8.0 (run 49888689753; Windows 5,957,632 `9f5ca4ef...da73`, Linux 7,553,480 `b4d0b25f...a65da`, macOS 6,101,440 `0393ffe8...e026`), v0.7.0 (run 49883501720; Windows 5,852,672 `b30e50ff...b0b0`, Linux 7,447,456 `4313ed44...93f8`, macOS 5,990,960 `f692bc03...a229`), v0.6.0 (run 49877182599), v0.5.0 (run 49873825180), v0.4.0 (run 49871298506), v0.3.0 (run 49841739667).

## Limitations

- Only the Windows binary is executed on Windows; the bash script executes the Linux binary only on a Linux host (including WSL) and skips it on Git Bash/MINGW. The macOS binary is not executed by these scripts; only its checksum and transport are checked here. Separately, CI `macos-smoke` verifies macOS arm64 full tests + CLI smoke and asserts the x86_64 cross-build architecture (`docs/macos-verification.md`); the published v0.9.0 macOS x86_64 Mach-O architecture was not re-inspected offline and has not been executed on an Intel Mac.
- Smoke tests run on a minimal synthetic fixture (`fixtures/generic-release`) and check CLI startup, doctor JSON and scan JSON; they are not a full functional test suite.
- SHA-256 checksums verify integrity and transport of the downloaded bytes; they do **not** prove publisher identity. Signed metadata is opt-in in the Bash verifier and requires a caller-supplied trusted key; revocations and a persisted floor are optional; PowerShell does not yet support these flags. The `.sha256` files are uploaded to the same GitHub release by the release workflow, so trust relies on GitHub release access control and the workflow run history. There is no GPG or minisign signing of assets yet.
- `gh`-based metadata requires an authenticated or working `gh` CLI; the PowerShell script falls back to the unauthenticated GitHub REST API, which is rate-limited.
- The API and release downloads share a trust boundary. The optional local digest pin is separate; the pinned hash is not an independent verification of how those bytes were built.

## Related files

- Release workflow and green-CI preflight job: [`.github/workflows/release.yml`](../.github/workflows/release.yml) (`preflight` job requires a successful `ci.yml` run for the tagged commit before building; `build` jobs are read-only with `--locked`; `publish` has `contents: write`, runs in `environment: release-signing`, verifies the explicit asset allowlist with `scripts/prepare_release_assets.py`, optionally signs metadata with `scripts/release_workflow_sign.py` when owner secrets exist, and uploads without `--clobber`).
- Installer with SHA-256 verification: [`scripts/install.ps1`](../scripts/install.ps1) and [`scripts/install.sh`](../scripts/install.sh).
- Verification scripts: [`scripts/verify-release.ps1`](../scripts/verify-release.ps1) and [`scripts/verify-release.sh`](../scripts/verify-release.sh).
