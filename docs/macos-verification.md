# macOS runtime verification

Status: **MEASURED (CI smoke, arm64)**. This document records the local-verification gap
closure for macOS runtime execution. It is not a full macOS test-suite claim.

## Measured run

- Workflow: `.github/workflows/ci.yml`, job `macos-smoke`
- Run: GitHub Actions `ci` run `49986917131`, job `macos-smoke` (`154081060482`), commit
  `3307e4c593d93bff5c20431b0004573d727ad4f4` (2026-12-17 05:50-05:51 UTC)
- Runner: GitHub-hosted `macos-26-arm64`, macOS `26.7.3` (25G342), `macos/aarch64`
- Toolchain: Rust `1.100.1` (`cargo 1.100.1`, `rustc 1.100.1`), Python `3.15.2`
- Result: `success`; steps `Build release` and `CLI smoke test` passed.

## Commands executed and observed output

The job builds `nrea 0.8.0` from source and runs the CLI in a canonical temporary directory
(`os.path.realpath(tempfile.mkdtemp(...))`, because NREA intentionally rejects symlinked
ancestor components):

```sh
./target/release/nrea --version
./target/release/nrea doctor
./target/release/nrea scan fixtures/generic-release --json "$tmp/scan.json"   # expected exit 1
./target/release/nrea keygen --out "$tmp/key.json" --public-out "$tmp/pub.json"
./target/release/nrea protect fixtures/javascript-demo --output "$tmp/out" --sign-key "$tmp/key.json"
./target/release/nrea verify "$tmp/out" --public-key "$tmp/pub.json" --require-signature
```

Observed (MEASURED, CI log):

- `nrea 0.8.0`; `nrea 0.8.0 on macos/aarch64`
- `doctor`: `cargo 1.100.1`, `rustc 1.100.1`, `dotnet 11.0.100`, `node v24.23.0`, `python 3.15.2`;
  optional external tools `gitleaks`/`syft`/`osv-scanner`/`trivy`/`cosign` `MISSING`
- `scan fixtures/generic-release`: 11 files (2,605 bytes), 7 findings (3 high, 3 medium, 1 low),
  policy gate exit `1` expected; JSON schema `1.0` and findings checked
- `protect fixtures/javascript-demo`: copied 3 files (1,234 bytes), removed 3, archived 1, manifest
  written and signed; findings `5 -> 0`
- `verify --require-signature`: `OK (expected 3, verified 3, missing 0, modified 0, unexpected 0,
  signature: valid)`; provenance absent note reported honestly

## Scope and limitations

- **Measured:** release build from source and a real scan/keygen/protect/signed-verify pipeline on
  macOS arm64.
- **Not measured:** the full `cargo test --workspace` suite on macOS (Linux CI and Windows local
  runs cover it); the published macOS `x86_64` release binary (the CI smoke builds arm64 from
  source); macOS GUI or code-signing/notarization; Intel runner behavior.
- The smoke job uses a canonical temporary path so the intentional symlink/reparse-point ancestor
  rejection does not reject `/var/folders/...` aliases; this is documented platform behavior, not
  a bug.
