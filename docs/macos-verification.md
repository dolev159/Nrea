# macOS runtime verification

Status: **MEASURED (CI, macOS arm64)** for full Rust tests, CLI smoke and x86_64 cross-build
architecture assertion. Published macOS `x86_64` binary runtime on an Intel Mac remains
**NOT MEASURED**.

## Measured runs

- Workflow: `.github/workflows/ci.yml`, job `macos-smoke` (`runs-on: macos-latest`)
- Latest run: GitHub Actions `ci` run `49988798017`, commit
  `149b41c3c3345896dc2d3c9dfdfbf9e50517abc0` (2026-12-17 06:04-06:08 UTC), result `success`
- Earlier smoke run: `ci` run `49986917131`, commit `3307e4c` (2026-12-17 05:50-05:51 UTC),
  result `success`
- Runner: GitHub-hosted `macos-26-arm64`, macOS `26.7.3` (25G342), `macos/aarch64`
- Toolchain: Rust `1.100.1` (`cargo 1.100.1`, `rustc 1.100.1`), Python `3.15.2`/`3.15.3`
- Latest job steps: `Tests` PASS, `Build release` PASS, `Cross-compile macOS x86_64 release binary`
  PASS, `CLI smoke test` PASS.

## Commands executed and observed output

The job runs the full Rust test suite with `TMPDIR` set to the runner's canonical temporary
directory (`TMPDIR: ${{ runner.temp }}`), builds the arm64 release binary, cross-compiles the
x86_64 release binary, and runs the CLI smoke test in a canonical temporary directory
(`os.path.realpath(tempfile.mkdtemp(...))`, because NREA intentionally rejects symlinked ancestor
components):

```sh
TMPDIR="${{ runner.temp }}" cargo test --workspace
cargo build --release -p nrea-cli
rustup target add x86_64-apple-darwin
cargo build --release --target x86_64-apple-darwin -p nrea-cli
lipo -archs target/x86_64-apple-darwin/release/nrea     # asserted == x86_64
./target/release/nrea --version
./target/release/nrea doctor
./target/release/nrea scan fixtures/generic-release --json "$tmp/scan.json"   # expected exit 1
./target/release/nrea keygen --out "$tmp/key.json" --public-out "$tmp/pub.json"
./target/release/nrea protect fixtures/javascript-demo --output "$tmp/out" --sign-key "$tmp/key.json"
./target/release/nrea verify "$tmp/out" --public-key "$tmp/pub.json" --require-signature
```

Observed (MEASURED, CI logs):

- `Tests`: `cargo test --workspace` passed on macOS arm64 with canonical `TMPDIR` (all workspace
  unit/integration/doc test binaries; job `success`).
- Cross-compile: `lipo -archs` reported `x86_64` for
  `target/x86_64-apple-darwin/release/nrea` (architecture assertion passed).
- CLI smoke: `nrea 0.8.0`; `nrea 0.8.0 on macos/aarch64`; `doctor` reported `cargo 1.100.1`,
  `rustc 1.100.1`, `dotnet 11.0.101`, `node v24.24.0`, `python 3.15.3`, optional external tools
  `MISSING`; `scan fixtures/generic-release` scanned 11 files (2,605 bytes) with 7 findings (3 high,
  3 medium, 1 low), expected exit `1`, JSON schema `1.0` and findings checked; `protect
  fixtures/javascript-demo` copied 3 files (1,234 bytes), removed 3, archived 1, manifest written
  and signed, findings `5 -> 0`; `verify --require-signature` reported `OK (expected 3, verified 3,
  missing 0, modified 0, unexpected 0, signature: valid)` and honestly reported provenance absent.

## Release workflow alignment

`.github/workflows/release.yml` now builds the macOS asset by cross-compiling
`x86_64-apple-darwin` on the macOS runner, asserts `lipo -archs` is exactly `x86_64` before and
after packaging, and writes the checksum with `shasum -a 256`. The release workflow has not been
run on a new tag since this change (no new release was published); the published `v0.8.0` macOS
asset's Mach-O architecture was not re-inspected offline.

## Scope and limitations

- **Measured:** full `cargo test --workspace` on macOS arm64; arm64 release build and real
  scan/keygen/protect/signed-verify pipeline; x86_64 cross-compile with `lipo -archs == x86_64`
  assertion.
- **Not measured:** executing the cross-built x86_64 binary on an Intel Mac; runtime of the
  published `v0.8.0` macOS x86_64 asset; macOS GUI or code-signing/notarization; release workflow
  execution on a new tag.
- The test/smoke jobs use canonical temporary paths so the intentional symlink/reparse-point
  ancestor rejection does not reject `/var/folders/...` aliases; this is documented platform
  behavior, not a bug.
