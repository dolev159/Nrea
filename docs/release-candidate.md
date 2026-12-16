# Release candidate — verification record (2026-12-16 UTC)

## Current status (verified live)

- **Latest verified published release: v0.3.0.**
  https://github.com/dolev159/Nrea/releases/tag/v0.3.0 — published 2026-12-16T16:07:29Z, tag
  commit `ce950a2` (workspace version bumped to `0.3.0`); `ci` run 49841361603, `secret-scan`
  run 49841361630 and `dogfood` green; release workflow run 49841739667 succeeded (preflight
  green-CI gate, Windows/Linux/macOS builds, publish). Assets: `nrea-windows-x86_64.exe`,
  `nrea-linux-x86_64`, `nrea-macos-x86_64` and a `.sha256` for each; verified with
  `scripts/verify-release.ps1` and `scripts/verify-release.sh` (hashes in
  `docs/release-verification.md`). Windows and Linux binaries smoke-tested (`nrea 0.3.0`).
- **Previous releases:** **v0.2.0** (`0ea158e`, release workflow run 49838076975) and **v0.1.0**
  (`d9c475c`, release workflow run 49819283575), each with the same three binaries + checksums.
- **Development branch after v0.3.0:** `feat/protection-cycle7` (cycle 6 merged to `main` at
  `18a1b5b`: native PE/ELF metadata auditing, Android/iOS/Python/Web adapters, chunked asset
  encryption, AI failure classification, QA/release verification tooling; CI green on `18a1b5b`).
  Cycle 7 is in progress (Mach-O, planner, architecture analyzer, regression benchmarks, security
  review round 7); not yet tagged.

## Build and local verification

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python tools/secret_scan.py --all
python scripts/validate-schemas.py
cargo build --release -p nrea-cli
```

Binary path: `target/release/nrea` (`target\release\nrea.exe` on Windows). Build machines recorded
for the v0.1.0/v0.2.0 verification: Windows 11 x86_64 (rustc 1.100.0, .NET SDK 10.0.300, Node
v24.14.1, Python 3.12.10, Unity 6000.7.0f1 / 6000.6.11f1, gitleaks 8.30.1) and Linux WSL2 Ubuntu
24.04 x86_64 (rustc 1.100.0). External tools other than gitleaks (syft, osv-scanner, trivy, cosign)
were not installed and are reported UNKNOWN/SKIPPED.

Verification performed on the release line (see `RELEASE-GATES.md`, `docs/benchmark-results.md`,
`docs/release-candidate-linux.md`): fmt/clippy/tests, schema validation, secret scan, real .NET 10
publish demo (`scripts/demo.ps1`), JavaScript/generic fixtures, Unity 6000.7.0f1 and 6000.6.11f1
batchmode builds, Unity hardened + IL2CPP builds, Java/JAR + `javac -g:none`, Electron/ASAR
adapter, WASM benchmark, native GCC hardening recipe, signed asset encryption metadata, Godot PCK
and Unreal `.pak` synthetic fixtures, server-isolation demo, and clean-PATH standalone runs on
Windows and WSL Ubuntu 24.04.

## Release assets and checksum verification

Every GitHub release provides x86_64 assets:

| Platform | Asset | Checksum asset |
|---|---|---|
| Windows x86_64 | `nrea-windows-x86_64.exe` | `nrea-windows-x86_64.exe.sha256` |
| Linux x86_64 | `nrea-linux-x86_64` | `nrea-linux-x86_64.sha256` |
| macOS x86_64 | `nrea-macos-x86_64` | `nrea-macos-x86_64.sha256` |

Download URL pattern:
`https://github.com/dolev159/Nrea/releases/download/<tag>/<asset>` (use the verified tag, e.g.
`v0.3.0`).

1. Download the binary and its `.sha256` from the GitHub release page (or `scripts/install.ps1` /
   `scripts/install.sh`, which verify the checksum before installing).
2. Verify the checksum:
   - Windows PowerShell:
     `Get-FileHash .\nrea-windows-x86_64.exe -Algorithm SHA256`
     and compare (case-insensitive) with the hash in `nrea-windows-x86_64.exe.sha256`.
   - Linux: `sha256sum -c nrea-linux-x86_64.sha256` (or compare `sha256sum nrea-linux-x86_64`
     with the `.sha256` file).
   - macOS: `shasum -a 256 -c nrea-macos-x86_64.sha256` (or compare
     `shasum -a 256 nrea-macos-x86_64` with the `.sha256` file).
3. Run the binary:
   ```sh
   ./nrea --version
   ./nrea doctor
   ```
   Expected for v0.3.0: `nrea 0.3.0`; `doctor` reports the platform and external tool status
   (missing tools as UNKNOWN/SKIPPED).
4. Quick smoke scan (from a checkout with `fixtures/generic-release`, or any release directory):
   ```sh
   ./nrea scan fixtures/generic-release --json scan.json
   ```
   The fixture intentionally contains exposures, so exit code `1` (policy gate) is expected;
   inspect `scan.json` for `schema_version` `1.0` and findings. On a clean release directory the
   same command returns exit code `0`.

## Compatibility and platform coverage

Status labels match `docs/support-matrix.md`:

- **Windows x86_64 — Supported** (file-level verification on Windows 11, rustc 1.100; no PE
  rewriting).
- **Linux x86_64 (WSL2 Ubuntu 24.04) — Supported** (full Rust test suite in CI/WSL, standalone
  clean-PATH pipeline `scripts/linux-e2e.sh`, `docs/release-candidate-linux.md`).
- **macOS x86_64 — Experimental**: binary is built and published by the release workflow, but has
  not been runtime-verified on a macOS machine.
- **arm64/aarch64 — not published**: install scripts reject unsupported architectures; build from
  source instead.
- **Auditing coverage** (details and evidence in `docs/support-matrix.md`): generic release
  directories, .NET releases/MSBuild, JavaScript/TypeScript, Unity package/build hook (verified
  Unity 6000.7.0f1 batchmode, GUI not clicked interactively), Java/JAR + `javac -g:none`,
  Electron/ASAR adapter (Experimental, synthetic ASAR, Electron runtime not installed), Unreal
  `.pak` adapter (Experimental, synthetic pak v8, no real Unreal project tested), Godot PCK
  (Supported for auditing, synthetic PCK v2 fixture, no real Godot export tested), native PE/ELF
  metadata auditing (Supported on fixture binaries; Mach-O added on the cycle-7 development branch),
  Android APK / iOS IPA / Python / Web Shield adapters (Experimental, synthetic fixtures),
  chunked AES-256-GCM asset encryption at rest, and signed asset distribution metadata.
- **Not implemented:** binary rewriting/virtualization, packers, anti-debug/anti-VM, prompt
  injection, DRM bypass, kernel components, Sigstore transparency-log integration, and real
  editor/toolchain validation for the experimental platform adapters.

## Known limitations (honest list)

- **Human software-understanding benchmark: NOT MEASURED.** Harness, protocol and task pack exist
  (`scripts/human-benchmark.py`, `docs/human-benchmark.md`, `benchmarks/tasks/human-tasks.md`);
  no participant sessions recorded.
- **macOS runtime:** binary published but not runtime-verified on macOS.
- **Clean environment scope:** verified via standalone empty-PATH runs on Windows 11 and WSL2
  Ubuntu 24.04 (`docs/release-candidate-linux.md`); this is not a freshly provisioned physical
  machine or cloud VM.
- **External tools:** only gitleaks was live-tested; syft/osv-scanner/trivy/cosign are detection
  only or UNKNOWN/SKIPPED when absent.
- **LLM benchmarks:** measured with Nexus Auto only, on first-party synthetic fixtures, 4096
  max-tokens exposure runs (3 runs; baseline 22/22, protected 19/22, 0/17 removed sensitive items
  recovered, 5/5 residual runtime items recovered, reported cost $0.14214) and 32768-token budget
  research (7 runs, reported cost $0.82763174; 65536 not tested). Not a guarantee for other models
  or arbitrary software.
- **Obfuscation/hardening:** JS minification/obfuscation and .NET Obfuscar did not prevent
  functional reconstruction of the small synthetic tasks by Nexus Auto; build hardening (Unity
  stripping/IL2CPP, .NET AOT/trimming, Java `-g:none`, GCC flags) reduces exposure/size but is not
  absolute protection.
- **Adapters on synthetic fixtures:** Unreal, Electron and Godot evidence comes from first-party
  synthetic fixtures; no real Unreal editor/runtime, Electron runtime, or Godot export was used.
- **Unity:** GUI window compiled but not clicked interactively; other Unity versions (including
  declared minimum 2022.3) not independently verified; IL2CPP verified only on 6000.6.11f1
  because the module was absent on 6000.7.0f1.
- **Provenance:** local signed in-toto/SLSA-style JSON with Ed25519; no transparency-log service
  or Cosign interoperability yet.
- **Security assurance:** self-review + tests across rounds 1–6; not an external third-party audit.
  Residual risks are documented in `docs/security-review-round6.md`.
- **Peak memory:** MEASURED via `sysinfo` sampling when a command is provided; NOT MEASURED for
  non-executable fixtures such as `generic-release`.
- **Install scripts default tag:** `scripts/install.ps1` and `scripts/install.sh` default to
  `v0.3.0` (current release); pass `-Version` / `--version` explicitly to install another tag.

## Gate status

`RELEASE-GATES.md` records G01–G27 PASS with evidence for the release line (scope notes above)
and executable-protection gates G1–G10. Do not mark any gate PASS for a new tag without evidence
on that exact commit. v0.3.0 is verified live (green CI on `ce950a2`, release workflow
49841739667 green, assets + checksums verified); cycle 6 (`18a1b5b`) and cycle 7 changes remain
untagged until their own verification and release gates pass.
