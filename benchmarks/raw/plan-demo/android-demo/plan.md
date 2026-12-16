# NREA protection plan

- Plan ID: `dc8c53fba2e8b2fa38788f9936f82a587e184150f0fdd811bafa9c614504acb0`
- Source artifact: `release` (scan report profile `unknown`, schema `1.0`)
- Planning policy: `standard` — Balanced: staged removal/archival with nrea protect, hardening guidance, server-side isolation, manifest verification, and functional benchmark.
- Platform: `android` (detected `android`, source `auto`; signals: `rule:NREA-APK-001`, `rule:NREA-APK-002`, `rule:NREA-APK-003`, `rule:NREA-APK-004`, `rule:NREA-APK-005`, `rule:NREA-APK-006`, `rule:NREA-APK-007`, `rule:NREA-APK-008`, `rule:NREA-APK-010`, `rule:NREA-APK-013`, `rule:NREA-APK-014`, `rule:NREA-APK-015`)
- Risk level: **high**
- Planner: `nrea-plan 0.3.0` (advisory only; nothing is executed or modified)

## Summary

Findings: 15 (critical 0, high 6, medium 5, low 0, info 4)
Actions: 20 (P0 6, P1 8, P2 2, P3 4; automated by NREA: 2)

### Findings by rule

| Rule | Count |
| --- | ---: |
| `NREA-APK-001` | 1 |
| `NREA-APK-002` | 1 |
| `NREA-APK-003` | 1 |
| `NREA-APK-004` | 1 |
| `NREA-APK-005` | 1 |
| `NREA-APK-006` | 1 |
| `NREA-APK-007` | 1 |
| `NREA-APK-008` | 1 |
| `NREA-APK-010` | 3 |
| `NREA-APK-013` | 1 |
| `NREA-APK-014` | 1 |
| `NREA-APK-015` | 1 |
| `NREA-APK-017` | 1 |

### Actions by category

| Category | Count |
| --- | ---: |
| `remove` | 4 |
| `archive` | 1 |
| `strip-debug` | 2 |
| `build-config` | 5 |
| `server-isolation` | 1 |
| `verify` | 1 |
| `benchmark` | 1 |
| `manual-review` | 5 |

## Actions

### P0 — remove — Rebuild the archive without development configuration (`ACT-313f05132ebb`)

- Targets: `nrea-android-demo.apk!assets/config/local.env`
- Rules: `NREA-APK-004`
- Reversible: yes; automated by NREA: no
- Rationale: Ship only production configuration with no secrets or internal endpoints; rebuild the archive without development configuration entries. NREA does not rewrite archives.

### P0 — remove — Rebuild the archive without shipped source files (`ACT-e50cf1c5fc4a`)

- Targets: `nrea-android-demo.apk!assets/src/PricingEngine.java`
- Rules: `NREA-APK-001`
- Reversible: yes; automated by NREA: no
- Rationale: Keep source in the private repository and rebuild the archive without source entries; NREA does not rewrite archives.

### P0 — archive — Exclude source maps from the archive and rebuild (`ACT-5759e0d5530e`)

- Targets: `nrea-android-demo.apk!assets/web/app.js.map`
- Rules: `NREA-APK-002`
- Reversible: yes; automated by NREA: no
- Rationale: Rebuild the archive without source maps; NREA does not rewrite archives. Keep source maps private for crash symbolication or upload them to an access-controlled error-reporting service.

### P0 — strip-debug — Rebuild the archive without debug symbols or mappings (`ACT-e181e54c7de6`)

- Targets: `nrea-android-demo.apk!proguard/mapping.txt`
- Rules: `NREA-APK-003`
- Reversible: yes; automated by NREA: no
- Rationale: Rebuild the archive without debug symbol files, mapping files, or debug attributes; NREA does not rewrite archives. Keep mapping files private for symbolication.

### P0 — build-config — Disable Android debug settings in release builds (`ACT-4e0796933b3e`)

- Targets: `nrea-android-demo.apk!AndroidManifest.xml`
- Rules: `NREA-APK-008`
- Reversible: yes; automated by NREA: no
- Rationale: Build release variants with android:debuggable="false" (or no debuggable flag) and verify the merged release manifest.
- Snippet:

```text
android:debuggable="false"
```

### P0 — manual-review — Rotate exposed secret material and remove it from the release (`ACT-f7ef47600e46`)

- Targets: `nrea-android-demo.apk!assets/config/local.env`
- Rules: `NREA-APK-007`
- Reversible: no; automated by NREA: no
- Rationale: Treat this value as compromised: rotate/revoke it immediately, remove the file or value from the release, and load secrets server-side at runtime. nrea protect can remove the file from a staged copy but cannot revoke a leaked credential.

### P1 — remove — Rebuild the archive without development configuration (`ACT-c7e37c69c378`)

- Targets: `nrea-android-demo.apk!assets/config/dev.json`
- Rules: `NREA-APK-005`
- Reversible: yes; automated by NREA: no
- Rationale: Ship only production configuration with no secrets or internal endpoints; rebuild the archive without development configuration entries. NREA does not rewrite archives.

### P1 — remove — Rebuild the archive without internal documentation (`ACT-3b7805666ef4`)

- Targets: `nrea-android-demo.apk!assets/docs/internal-notes.md`
- Rules: `NREA-APK-006`
- Reversible: yes; automated by NREA: no
- Rationale: Internal design/developer notes reveal business rules to human and AI analysts; rebuild the archive without documentation entries. NREA does not rewrite archives.

### P1 — build-config — Choose the Android backup policy deliberately (`ACT-6b18906d7875`)

- Targets: `nrea-android-demo.apk!AndroidManifest.xml`
- Rules: `NREA-APK-014`
- Reversible: yes; automated by NREA: no
- Rationale: Set android:allowBackup="false" unless backups are an intentional, reviewed feature, and exclude sensitive data from backup rules.
- Snippet:

```text
android:allowBackup="false"
```

### P1 — build-config — Disable cleartext HTTP traffic in release builds (`ACT-865c939beafe`)

- Targets: `nrea-android-demo.apk!AndroidManifest.xml`
- Rules: `NREA-APK-013`
- Reversible: yes; automated by NREA: no
- Rationale: Disable cleartext traffic (android:usesCleartextTraffic="false" or a network security config) and use HTTPS/TLS for all endpoints.
- Snippet:

```text
android:usesCleartextTraffic="false"
```

### P1 — build-config — Harden Android release builds (manifest, R8/ProGuard, native stripping) (`ACT-f88536cd2dfc`)

- Targets: `.`, `nrea-android-demo.apk`, `nrea-android-demo.apk!AndroidManifest.xml`, `nrea-android-demo.apk!assets/config/dev.json`, `nrea-android-demo.apk!assets/config/local.env`, `nrea-android-demo.apk!assets/docs/internal-notes.md`, `nrea-android-demo.apk!assets/src/PricingEngine.java`, `nrea-android-demo.apk!assets/web/app.js.map`, `nrea-android-demo.apk!proguard/mapping.txt`
- Rules: `NREA-APK-001`, `NREA-APK-002`, `NREA-APK-003`, `NREA-APK-004`, `NREA-APK-005`, `NREA-APK-006`, `NREA-APK-007`, `NREA-APK-008`, `NREA-APK-010`, `NREA-APK-013`, `NREA-APK-014`, `NREA-APK-015`, `NREA-APK-017`
- Reversible: yes; automated by NREA: no
- Rationale: Build release variants with debuggable disabled, cleartext traffic disabled, R8/ProGuard shrinking and obfuscation enabled, native .so libraries stripped, and never ship proguard/mapping.txt. NREA reports exposures only; it does not rewrite APKs or inspect DEX debug info.
- Snippet:

```text
android:debuggable="false"
android:usesCleartextTraffic="false"
minifyEnabled true
shrinkResources true
-g:none   # proguard-rules.pro debug-info hygiene
strip --strip-unneeded <lib.so>   # or link native code with -s
```

### P1 — build-config — Restrict exported Android components (`ACT-632d0b578c17`)

- Targets: `.`
- Rules: `NREA-APK-015`
- Reversible: yes; automated by NREA: no
- Rationale: Set android:exported="false" on components that do not need external access and enforce permissions and input validation on exported components.

### P1 — server-isolation — Move secrets out of the client and rotate exposed values (`ACT-58067c6b1415`)

- Targets: `NREA-APK-007`
- Rules: `NREA-APK-007`
- Reversible: no; automated by NREA: no
- Rationale: Remove secret values from client artifacts, inject secrets server-side at runtime, and rotate every exposed credential. nrea protect can remove files from a staged copy but cannot revoke a leaked secret.

### P1 — verify — Verify staged release manifest and signatures (`ACT-2415f36dff4a`)

- Targets: `nrea-manifest.json`
- Rules: (none)
- Reversible: yes; automated by NREA: yes
- Rationale: Verify file hashes, missing/unexpected files, and signature trust on the staged output after protection. Supply a trusted --public-key to establish signature trust; validity alone is not trust.
- Command: `nrea verify <staged-dir>`

### P2 — benchmark — Measure functional compatibility and timing on the staged release (`ACT-0643f0760cac`)

- Targets: `<staged-dir>`
- Rules: (none)
- Reversible: yes; automated by NREA: yes
- Rationale: Run a functional smoke test (for example a --self-test entry point) and measure size and timing on the staged output before shipping. Hardening and obfuscation can break runtime behavior.
- Command: `nrea benchmark <staged-dir> --command "<self-test-command>" --json <benchmark.json>`

### P2 — manual-review — Scan the APK with the Android adapter after each build (`ACT-8abdc01097d6`)

- Targets: `.`, `nrea-android-demo.apk`, `nrea-android-demo.apk!AndroidManifest.xml`, `nrea-android-demo.apk!assets/config/dev.json`, `nrea-android-demo.apk!assets/config/local.env`, `nrea-android-demo.apk!assets/docs/internal-notes.md`, `nrea-android-demo.apk!assets/src/PricingEngine.java`, `nrea-android-demo.apk!assets/web/app.js.map`, `nrea-android-demo.apk!proguard/mapping.txt`
- Rules: `NREA-APK-001`, `NREA-APK-002`, `NREA-APK-003`, `NREA-APK-004`, `NREA-APK-005`, `NREA-APK-006`, `NREA-APK-007`, `NREA-APK-008`, `NREA-APK-010`, `NREA-APK-013`, `NREA-APK-014`, `NREA-APK-015`, `NREA-APK-017`
- Reversible: yes; automated by NREA: no
- Rationale: The Android adapter (experimental) inspects APK/AAB archives and binary AndroidManifest read-only; NREA does not rewrite APKs or analyze DEX. Re-run the adapter after every build.
- Command: `node integrations/android/scan-apk.mjs <release-dir> --json <apk-scan.json>`

### P3 — strip-debug — Strip native libraries before packaging (`ACT-a6ac68f4a0ba`)

- Targets: `nrea-android-demo.apk`
- Rules: `NREA-APK-017`
- Reversible: yes; automated by NREA: no
- Rationale: Do not ship unstripped native .so libraries; strip debug symbols before packaging and keep native logic non-authoritative.
- Snippet:

```text
strip --strip-unneeded <lib.so>   # or link native code with -s
```

### P3 — manual-review — Remove synthetic fixture markers before production release (`ACT-45b02ceef815`)

- Targets: `nrea-android-demo.apk!assets/config/dev.json`
- Rules: `NREA-APK-010`
- Reversible: yes; automated by NREA: no
- Rationale: This marker identifies a synthetic fixture or test placeholder; exclude it from real production artifacts.

### P3 — manual-review — Remove synthetic fixture markers before production release (`ACT-c874b85a4d50`)

- Targets: `nrea-android-demo.apk!assets/config/local.env`
- Rules: `NREA-APK-010`
- Reversible: yes; automated by NREA: no
- Rationale: This marker identifies a synthetic fixture or test placeholder; exclude it from real production artifacts.

### P3 — manual-review — Remove synthetic fixture markers before production release (`ACT-9758fb772e7c`)

- Targets: `nrea-android-demo.apk!assets/docs/internal-notes.md`
- Rules: `NREA-APK-010`
- Reversible: yes; automated by NREA: no
- Rationale: This marker identifies a synthetic fixture or test placeholder; exclude it from real production artifacts.

## Capabilities

- **Built-in exposure scanner (nrea scan)** (`supported`): Produced the input findings. The planner only reads the scan report.
- **Staged protection (nrea protect)** (`supported`): Copies runtime files to a new output, removes/archives exposure files, writes a deterministic SHA-256 manifest, and never modifies the source artifact.
- **JavaScript hardening (nrea harden js-terser / js-obfuscator)** (`supported`): Transforms JS runtime bundles in a staged copy using external Terser or javascript-obfuscator; requires the tool on PATH or --tool-dir. Raises reconstruction effort only.
- **.NET hardening (nrea harden dotnet-obfuscar)** (`supported`): Transforms managed assemblies in a staged copy using external Obfuscar; requires Obfuscar on PATH or --tool-dir. Incompatible with single-file publish.
- **Deterministic manifest, Ed25519 signing, and verification** (`supported`): nrea protect writes and optionally signs nrea-manifest.json; nrea verify checks file hashes and signature validity, with trust only when a trusted public key is supplied.
- **Functional compatibility and benchmark (nrea benchmark)** (`supported`): Runs a caller-provided smoke-test command and measures size, timing, and peak memory on the staged output.
- **Server-side isolation guidance** (`supported`): Reference demo and docs in fixtures/server-isolation-demo/ and docs/server-isolation.md; moving logic or secrets to a server is a product/architecture change not automated by NREA.
- **Android APK release auditing** (`experimental`): APK auditing adapter integrations/android/scan-apk.mjs; synthetic APK fixture, read-only, no DEX analysis or APK rewriting.
- **Native binary and archive rewriting** (`unsupported`): NREA never rewrites native binaries or packaged archives (JAR/WAR/APK/IPA/ASAR/PAK/PCK); rebuild them with the platform toolchain.
- **Runtime anti-debug, anti-tamper, or absolute client protection** (`unsupported`): NREA provides exposure reduction and tamper evidence only; client-side protection cannot make software impossible to analyze.

## Limitations

- This plan is advisory: nrea plan reads a scan report and never modifies, executes, or protects artifacts.
- Actions marked automated_by_nrea require you to run the listed command; nrea plan executes no commands automatically.
- Client-side protection cannot make software impossible to analyze. A determined analyst with the artifact can always observe its behavior; keep secrets and authoritative business decisions server-side.
- NREA does not rewrite native binaries, add packers, or virtualize code; stripping native debug symbols requires rebuilding with your compiler/linker.
- External hardening adapters require the corresponding tool on PATH or --tool-dir; missing tools fail explicitly and are never reported as clean.
- Server-side isolation is an architecture/product change; the plan only points to docs/server-isolation.md and the reference demo.
- NREA reports exposure and tamper evidence; it does not prove that a client is trustworthy.
- Android APK auditing is experimental (synthetic fixture); no DEX/bytecode analysis, signing verification, or APK rewriting.

## Next commands

1. `node integrations/android/scan-apk.mjs <release-dir> --json <apk-scan.json>`
2. `nrea verify <staged-dir>`
3. `nrea benchmark <staged-dir> --command "<self-test-command>" --json <benchmark.json>`
