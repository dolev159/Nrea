# Release candidate — verification record

Current workspace version: **2.1.0**. Latest stable release target: `v2.1.0`. Historical sections below record earlier candidates and releases.

## Stable release: v1.0.0

The [first stable release](https://github.com/dolev159/Nrea/releases/tag/v1.0.0)
comes from [0854758](https://github.com/dolev159/Nrea/commit/085475877578e98e01dc496b112a301582eb078b).
It includes Windows path handling fixes, signed desktop installation tools and
offline provenance verification. See the [change history](../CHANGELOG.md) for
implementation details. Support for signatures does not mean the downloads are signed.

**Check the intended version before running a download.** In the tagged source,
the installers default to `v1.0.0`, but both release verification scripts still
default to `v0.9.0`. From a trusted checkout, choose one explicit check:

```sh
bash scripts/verify-release.sh --version v1.0.0 --skip-smoke
```

```powershell
.\scripts\verify-release.ps1 -Version v1.0.0 -SkipSmoke
```

These commands download and check the Windows, Linux and macOS assets without
running the binaries. Stop on a mismatch. A pass checks consistency with the release,
not publisher identity. If a signature is required, stop until you have independently
trusted signing material and the [signed verification inputs](release-verification.md).
Do not substitute the commit's GitHub signature or checksums from an earlier tag.

| Evidence | What it establishes |
|---|---|
| [CI](https://github.com/dolev159/Nrea/actions/runs/50296989992) and [publication](https://github.com/dolev159/Nrea/actions/runs/50296989901) | MEASURED: both workflows succeeded for the tagged commit. |
| [Maintainer record](archive/STATUS.md) | MEASURED by the maintainer: `scripts/verify-release.ps1 -Version v1.0.0` verified checksums and ran Windows version, doctor and scan smoke checks. |
| [Native validation](macos-verification.md) | NOT MEASURED: execution of this download on an Intel Mac and signed-install receipts for Windows x64 and Intel macOS. A cross-build is not a native run. |

## Historical status (2026-12-17 UTC)

The remaining candidate results, hashes and examples describe earlier builds, not the stable release.

- **Verified published release: v0.9.0.**
  https://github.com/dolev159/Nrea/releases/tag/v0.9.0 - tag commit `ffe178a` (workspace version
  `0.9.0`, cycles 13-55 plus AgentRun PR #2-#35 integration batch); `ci` run 50053869816 and
  `secret-scan` run 50053869847 green; release workflow run 50057537514 succeeded (preflight
  green-CI gate, Windows/Linux/macOS builds, publish). Assets: three binaries + `.sha256`,
  verified with `scripts/verify-release.ps1` (Windows smoke `nrea 0.9.0`); hashes in
  `docs/release-verification.md`.
- **Previous verified release: v0.8.0.**
  https://github.com/dolev159/Nrea/releases/tag/v0.8.0 - tag commit `31ec4b2` (cycles 11-12);
  `ci` run 49888217361 and `secret-scan` 49888217179 green; release workflow run 49888689753
  succeeded; hashes in `docs/release-verification.md`.
- **Previous verified releases:** v0.7.0 (`3c465f9`, run 49883501720), v0.6.0 (`3448081`,
  run 49877182599), v0.5.0 (`da58ca3`, run 49873825180), v0.4.0 (`856ecdd`, run 49871298506),
  v0.3.0 (`ce950a2`, run 49841739667), v0.2.0 (`0ea158e`), v0.1.0 (`d9c475c`).
- **Previous releases:** **v0.2.0** (`0ea158e`, release workflow run 49838076975) and **v0.1.0**
  (`d9c475c`, release workflow run 49819283575), each with the same three binaries + checksums.
- **Cycles 11-12 released in v0.8.0:** Web Shield SRI/CSP/crossorigin/large-bundle advisories,
  Android DEX Kotlin metadata marker, planner Tauri/IL2CPP integration, regression expansion to 13
  scenarios/36 variants/325 runs, security review round 10 fixes, CLI shell completions,
  Docker/pre-commit/SARIF packaging, docs/SUBMISSION write-up, offline/tool-assisted evaluation
  mode and large-build benchmark; merged to `main` at `918e40e` (release bump `31ec4b2`).
  Post-release cycle 13 development branch expands the regression suite to 15 scenarios/41
  variants/375 runs (Web Shield + Secure Architecture), adds CLI init presets, Java artifact
  hygiene, security review round 11 fixes, real Unity IL2CPP fail-closed validation and an
  offline-eval demo; untagged. Cycle 14 (also untagged) adds security review round 12 fixes,
  the real Unity IL2CPP adapter validation evidence and the synthetic offline-eval demo evidence.
  Cycle 15 (also untagged) adds bounded deterministic parallel per-file scanning, real Unity
  6000.6.11f1 AssetBundle header-fact validation and security review round 13 fixes. Cycle 16
  (also untagged) adds optional project CLI config (`nrea.config.json` / `--config`) and security
  review round 14 fixes. Cycle 17 (also untagged) adds bounded LZ4/LZ4HC blocks-info decompression
  in the UnityFS adapter and complete-metadata parsing of the real Unity 6000.6.11f1 bundles.
  Cycle 18 (also untagged) adds an automated local docs link/anchor checker in both verify-all
  harnesses and docs index updates. Cycle 19 (also untagged) adds a global `--no-config` opt-out
  for auto-discovered CLI config and security review round 17 link-checker hardening fixes.
  Cycle 20 (also untagged) adds the `unity-assetbundle` regression scenario (suite now 16
  scenarios/44 variants/405 runs) and security review round 18 fixes. Cycle 21 (also untagged)
  adds docs-link-checker unit tests, verify-all integration and security review round 19 fixes.
  Cycle 22 (also untagged) adds incremental scan baselines (`nrea scan --baseline`) with GitHub
  Action/pre-commit wiring and security review round 20 fixes.
  Cycle 23 (also untagged) wires the docs link checker and baseline smoke test into CI and adds
  security review round 21 fixes.
  Cycle 24 (also untagged) extends incremental baselines to `nrea ai scan --baseline` and adds
  security review round 22 fixes.
  Cycle 25 (also untagged) refreshes the public roadmap and adds security review round 23 fixes.
  Cycle 26 (also untagged) refines baseline capability counts, adds an AI baseline CI smoke and
  security review round 24 fixes.
  Cycle 27 (also untagged) hardens docs-link listed-file checks, adds FAQ baseline guidance and
  security review round 25 fixes.
  Cycle 28 (also untagged) adds strict fail-closed policy unknown-field validation, a tightened
  policy schema and security review round 26 (no findings).
  Cycle 29 (also untagged) adds ignore-globs/baseline integration coverage, gitleaks contained
  branch unit coverage and security review round 27 fixes.
  Cycle 30 (also untagged) adds strict UTF-8 JSON loading for policy/CLI/AI task inputs and
  security review round 28 fixes.
  Cycle 31 (also untagged) adds an automated policy schema/loader drift test and security review
  round 29 fixes.
  Cycle 32 (also untagged) rejects symlink/reparse-point config and policy files, duplicate JSON
  keys, and adds security review round 30 fixes.
  Cycle 33 (also untagged) extends strict UTF-8/duplicate-key JSON loading to manifest, signature,
  provenance and key files, and adds security review round 31 fixes.
  Cycle 34 (also untagged) extends strict UTF-8/duplicate-key JSON loading to asset/scanner JSON
  surfaces and adds security review round 32 fixes.
  Cycle 35 (also untagged) hardens Godot PCK/source-map duplicate-key detection, asset ancestor
  link checks and adds security review round 33 fixes.
  Cycle 36 (also untagged) rejects duplicate manifest file paths, documents provenance CLI options
  and adds security review round 34 fixes.
  Cycle 37 (also untagged) validates manifest metadata/duplicate paths before `nrea attest` and
  adds security review round 35 fixes.
  Cycle 38 (also untagged) shares manifest semantic validation between verify and attest with
  file_count/total_bytes checks and adds security review round 36 fixes.
  Cycle 39 (also untagged) detects normalized-path alias duplicates in manifests, uses checked
  manifest/asset totals, aligns SDK verifiers with count/total rejection, and adds security review
  round 37 fixes. Cycle 40 (also untagged) rejects unsafe/non-canonical manifest paths consistently
  in verify and attest, closes test-precision residuals, and adds security review round 38 fixes.
  Cycle 41 (untagged) adds macOS arm64 CI smoke; cycle 42 adds full macOS cargo tests + x86_64
  release cross-build assertion and SDK C1 path parity; cycle 43 adds strict Syft CycloneDX
  validation and round-40 fixes; cycle 44 adds canonical asset paths and round-41 fixes; cycle 45
  adds optional `external_sbom` report summary and round-42 fixes; cycle 46 hardens reserved-name
  schema paths with spaces before extensions, expands the validate-schemas self-check, aligns
  `external_sbom` summary docs and adds round-43 fixes; cycle 47 adds a Syft output-to-summary unit
  test and round-44 fixes; cycle 48 records security review round 45 (no new findings); cycle 49
  corrects protect dry-run CLI wording to zero output/archive writes with the optional external
  temp-file caveat and adds round-46 fixes.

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

The release workflow builds these assets:

| Platform | Asset | Checksum asset |
|---|---|---|
| Windows x86_64 | `nrea-windows-x86_64.exe` | `nrea-windows-x86_64.exe.sha256` |
| Linux x86_64 | `nrea-linux-x86_64` | `nrea-linux-x86_64.sha256` |
| Linux aarch64 | `nrea-linux-aarch64` | `nrea-linux-aarch64.sha256` |
| macOS x86_64 | `nrea-macos-x86_64` | `nrea-macos-x86_64.sha256` |
| macOS Apple Silicon | `nrea-macos-aarch64` | `nrea-macos-aarch64.sha256` |

Download URL pattern:
`https://github.com/dolev159/Nrea/releases/download/<tag>/<asset>` (use the verified tag, e.g.
`v0.8.0`).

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
   Expected for v0.9.0: `nrea 0.9.0`; `doctor` reports the platform and external tool status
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
- **macOS x86_64 - Supported build path (Intel runtime NOT MEASURED)**: the release workflow now
  cross-builds x86_64 on `macos-latest` and asserts `lipo -archs == x86_64` before packaging; arm64
  source builds pass full `cargo test --workspace` and CLI smoke on `macos-26-arm64`
  (`docs/macos-verification.md`). The published v0.9.0 x86_64 artifact has not been executed on an
  Intel Mac and was not re-inspected offline.
- **arm64/aarch64 — not published**: install scripts reject unsupported architectures; build from
  source instead.
- **Auditing coverage** (details and evidence in `docs/support-matrix.md`): generic release
  directories, .NET releases/MSBuild, JavaScript/TypeScript, Unity package/build hook (verified
  Unity 6000.7.0f1 batchmode, GUI not clicked interactively), Java/JAR + `javac -g:none`,
  Electron/ASAR adapter (Experimental, synthetic ASAR, Electron runtime not installed), Unreal
  `.pak` adapter (Experimental, synthetic pak v8, no real Unreal project tested), Godot PCK
  (Supported for auditing, synthetic PCK v2 fixture, no real Godot export tested), native PE/ELF
  metadata auditing (Supported on fixture binaries; Mach-O on synthetic thin/fat fixtures),
  Android APK / iOS IPA / Python / Web Shield / Tauri v2 / Unity IL2CPP metadata adapters
  (Experimental, synthetic fixtures), chunked AES-256-GCM asset encryption at rest, and signed
  asset distribution metadata.
- **Not implemented:** binary rewriting/virtualization, packers, anti-debug/anti-VM, prompt
  injection, DRM bypass, kernel components, Sigstore transparency-log integration, and real
  editor/toolchain validation for the experimental platform adapters.

## Known limitations (honest list)

- **Human software-understanding benchmark: NOT MEASURED.** Harness, protocol and task pack exist
  (`scripts/human-benchmark.py`, `docs/human-benchmark.md`, `benchmarks/tasks/human-tasks.md`);
  no participant sessions recorded.
- **macOS runtime:** arm64 source build + full test suite + CLI smoke verified in CI; x86_64
  cross-build architecture asserted; published x86_64 binary runtime on Intel not measured.
- **Clean environment scope:** verified via standalone empty-PATH runs on Windows 11 and WSL2
  Ubuntu 24.04 (`docs/release-candidate-linux.md`); this is not a freshly provisioned physical
  machine or cloud VM.
- **External tools:** only gitleaks was live-tested. Syft runs CycloneDX JSON generation with
  strict validation and bounded component-count/spec summary in capability detail and optional
  `external_sbom` report field (SBOM not embedded; invalid => UNKNOWN); osv-scanner/trivy/cosign
  are availability/version detection only; absent tools are UNKNOWN/SKIPPED.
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
  Residual risks are documented in `docs/security-review-round9.md` (and earlier rounds).
- **Peak memory:** MEASURED via `sysinfo` sampling when a command is provided; NOT MEASURED for
  non-executable fixtures such as `generic-release`.
- **Install scripts default tag:** `scripts/install.ps1` and `scripts/install.sh` default to
  `v0.9.0` (current release); pass `-Version` / `--version` explicitly to install another tag.

## Gate status

`RELEASE-GATES.md` records G01–G27 PASS with evidence for the release line (scope notes above)
and executable-protection gates G1–G10. Do not mark any gate PASS for a new tag without evidence
on that exact commit. v0.9.0 is verified live (green CI on `ffe178a`, release workflow 50057537514
green, assets + checksums verified); previous v0.8.0 remains verified live at `31ec4b2`
(release workflow 49888689753).
