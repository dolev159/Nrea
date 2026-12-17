# Release asset verification

Reproducible checks for the binaries published on the public GitHub releases page:
<https://github.com/dolev159/Nrea/releases>.

Two scripts implement the same contract:

- `scripts/verify-release.ps1` - Windows PowerShell 5+ (uses `gh` when available, falls back to the GitHub REST API and HTTPS downloads).
- `scripts/verify-release.sh` - bash with `curl`, `sha256sum`, `awk`, `sed` and `grep` (Linux/macOS and WSL).

Neither script modifies the repository. All downloads and JSON reports go to a temporary work directory that is removed on exit unless `-KeepDownloads` / `--keep-downloads` is passed.

## What the scripts verify

1. **Release metadata** - fetches the release for the requested tag (default `v0.8.0`), checks that the tag matches the request (unless `latest` is requested) and that the release is not a draft.
2. **Asset set** - requires all six expected assets to be present with nonzero metadata size:
   - `nrea-windows-x86_64.exe` and `nrea-windows-x86_64.exe.sha256`
   - `nrea-linux-x86_64` and `nrea-linux-x86_64.sha256`
   - `nrea-macos-x86_64` and `nrea-macos-x86_64.sha256`
3. **Downloaded bytes** - downloads each expected asset and checks that the downloaded binary size matches the release metadata size.
4. **Checksum format** - each `.sha256` file must contain exactly one non-empty line in the format produced by `.github/workflows/release.yml`:

   ```text
   <64 hex characters><two spaces><asset filename>
   ```

   Example (Windows asset): `4f92...a7b7  nrea-windows-x86_64.exe`. Hash comparison is case-insensitive; the listed filename must exactly match the asset name. CRLF and LF line endings are both accepted.
5. **SHA-256 integrity** - computes the SHA-256 of each downloaded binary and compares it to the `.sha256` file. When the GitHub API exposes an asset `digest` (`sha256:...`), the PowerShell script also compares that digest with the computed hash.
6. **Smoke checks** (when the matching host is available):
   - **Windows** (PowerShell script on Windows): runs the downloaded `nrea-windows-x86_64.exe`:
     - `--version` must exit 0 and print `nrea <version>` (for example `nrea 0.2.0`).
     - `doctor --json <temp file>` must exit 0 and write JSON whose `tool.name` is `nrea` and `tool.version` matches the release version.
     - `scan fixtures/generic-release --json <temp file> --fail-on critical` (read-only against the repo fixture) must exit 0, report the matching tool version, scan at least one file, and contain no absolute local paths (temporary work directory, fixture path, or user profile path). The default policy gate on this fixture exits 1 because it contains 3 high findings; `--fail-on none` is not supported by the CLI (exit 2, unknown severity), so the smoke check uses `--fail-on critical` (0 critical findings) and still validates the parsed report.
   - **Linux** (bash script on Linux/WSL): the same three checks against the downloaded `nrea-linux-x86_64` binary.
   - On any other host the smoke checks are skipped with a clear message and only checksums are verified.

### Pass/fail rules

- **Fail** (exit 1): release not found, draft release, tag mismatch, missing expected asset, zero-size asset, download failure, size mismatch, malformed `.sha256` format, filename mismatch in `.sha256`, SHA-256 mismatch, API digest mismatch, or any smoke check failure.
- **Warning only** (still exit 0): unexpected extra assets in the release. They are reported by name and not downloaded.
- **Skip** (still exit 0 if checksums pass): smoke checks when `-SkipSmoke` / `--skip-smoke` is used or the host cannot execute the target binary.

The script prints a summary table (asset, bytes, SHA-256 status, smoke status), the computed SHA-256 values, and a final `RESULT: PASS` or `RESULT: FAIL` line.

## Usage

### Windows (PowerShell 5+)

```powershell
powershell -ExecutionPolicy Bypass -File scripts\verify-release.ps1
powershell -ExecutionPolicy Bypass -File scripts\verify-release.ps1 -Version v0.8.0
powershell -ExecutionPolicy Bypass -File scripts\verify-release.ps1 -SkipSmoke
powershell -ExecutionPolicy Bypass -File scripts\verify-release.ps1 -KeepDownloads
powershell -ExecutionPolicy Bypass -File scripts\verify-release.ps1 -WorkDir "$env:TEMP\nrea-release-check"
```

Parameters: `-Version` (default `v0.8.0`; `latest` resolves the latest published release), `-WorkDir` (optional; must be empty or not exist), `-KeepDownloads`, `-SkipSmoke`, `-Repo` (default `dolev159/Nrea`).

### Linux / macOS / WSL (bash)

```bash
bash scripts/verify-release.sh
bash scripts/verify-release.sh --version v0.8.0
bash scripts/verify-release.sh --skip-smoke
bash scripts/verify-release.sh --keep-downloads
bash scripts/verify-release.sh --work-dir /tmp/nrea-release-check
```

Options mirror the PowerShell script: `--version`, `--work-dir`, `--keep-downloads`, `--skip-smoke`, `--repo`.

Syntax check without running: `bash -n scripts/verify-release.sh`.

## Current verified release

**MEASURED 2026-12-16 UTC** on the Windows host (Windows PowerShell 5.1 script run against the live release, and the bash script run under Linux/WSL on the same host).

Verified release: **v0.8.0** (`https://github.com/dolev159/Nrea/releases/tag/v0.8.0`), tag commit `31ec4b2`, not draft, exactly 6 assets, no extra assets. Release workflow run 49888689753 succeeded (preflight green-CI gate, Windows/Linux/macOS builds, publish); CI run 49888217361 and secret-scan 49888217179 were green for the tagged commit.

| Asset | Bytes | SHA-256 (computed = `.sha256` file) | Smoke |
| --- | ---: | --- | --- |
| `nrea-windows-x86_64.exe` | 5,957,632 | `9f5ca4ef8740fe797afceb0f9bfbcd4038ffd986d379e7be3fdbe911ac64da73` | PASS (Windows: `--version`, `doctor --json`, `scan`) |
| `nrea-windows-x86_64.exe.sha256` | 91 | checksum file, format checked | - |
| `nrea-linux-x86_64` | 7,553,480 | `b4d0b25f85122caac0c6b0e4458210002e7ca77894f8b3da5be870d20a8a65da` | not executed in this run (Git Bash/MINGW host); checksum only |
| `nrea-linux-x86_64.sha256` | 84 | checksum file, format checked | - |
| `nrea-macos-x86_64` | 6,101,440 | `0393ffe8ecb55d5f49e849e584d5a050111253dfe0bf43aa2007871bebf4e026` | not executable on this host; checksum only |
| `nrea-macos-x86_64.sha256` | 84 | checksum file, format checked | - |

Smoke details measured for v0.8.0:

- Windows binary: `--version` printed `nrea 0.8.0`; `doctor --json` reported `tool nrea 0.8.0, os windows/x86_64`; scan of `fixtures/generic-release` with `--fail-on critical` exited 0 with 11 files and 7 findings and no local paths in the JSON report.
- Both scripts refuse to execute a downloaded binary unless its SHA-256/size verification succeeded (security review round 7 fix).
- Previous verified releases: v0.7.0 (run 49883501720; Windows 5,852,672 `b30e50ff...b0b0`, Linux 7,447,456 `4313ed44...93f8`, macOS 5,990,960 `f692bc03...a229`), v0.6.0 (run 49877182599; Windows 5,847,040 `1a2e1635...67a7`, Linux 7,443,680 `63e5bd07...360d`, macOS 5,990,128 `bc0af17d...e7b9a`), v0.5.0 (run 49873825180; Windows 5,805,568 `f9f31cbc...5911`, Linux 7,400,000 `77a8fc5b...ed68`, macOS 5,954,496 `ed0c946b...5c14`), v0.4.0 (run 49871298506; Windows 5,703,680 `8d25371b...0a48`, Linux 7,297,960 `2fc6e18e...2852`, macOS 5,862,736 `6bd000b7...0443`), v0.3.0 (run 49841739667).

## Limitations

- Only the Windows binary is executed on Windows; the bash script executes the Linux binary only on a Linux host (including WSL) and skips it on Git Bash/MINGW. The macOS binary is not executed by these scripts; only its checksum and transport are checked here. Separately, CI `macos-smoke` verifies macOS arm64 full tests + CLI smoke and asserts the x86_64 cross-build architecture (`docs/macos-verification.md`); the published v0.8.0 macOS x86_64 Mach-O architecture was not re-inspected offline and has not been executed on an Intel Mac.
- Smoke tests run on a minimal synthetic fixture (`fixtures/generic-release`) and check CLI startup, doctor JSON and scan JSON; they are not a full functional test suite.
- SHA-256 checksums verify integrity and transport of the downloaded bytes; they do **not** prove publisher identity. The `.sha256` files are uploaded to the same GitHub release by the release workflow, so trust relies on GitHub release access control and the workflow run history. There is no GPG or minisign signing of assets yet.
- `gh`-based metadata requires an authenticated or working `gh` CLI; the PowerShell script falls back to the unauthenticated GitHub REST API, which is rate-limited.
- `scripts/verify-release.sh` downloads assets directly from the GitHub release download URLs after validating tag, draft status and asset names from the REST API; it does not cross-check the API `digest` field (the PowerShell script does when present).

## Related files

- Release workflow and green-CI preflight job: [`.github/workflows/release.yml`](../.github/workflows/release.yml) (`preflight` job requires a successful `ci.yml` run for the tagged commit before building; `build` jobs are read-only, `publish` has `contents: write`).
- Installer with SHA-256 verification: [`scripts/install.ps1`](../scripts/install.ps1) and [`scripts/install.sh`](../scripts/install.sh).
- Verification scripts: [`scripts/verify-release.ps1`](../scripts/verify-release.ps1) and [`scripts/verify-release.sh`](../scripts/verify-release.sh).
