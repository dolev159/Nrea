# NREA protection plan

- Plan ID: `40692dd64d0cd3bccce2c511e7c1826d123d027de57aaee62bd113fa93a220fa`
- Source artifact: `release` (scan report profile `unknown`, schema `1.0`)
- Planning policy: `standard` — Balanced: staged removal/archival with nrea protect, hardening guidance, server-side isolation, manifest verification, and functional benchmark.
- Platform: `android` (detected `android`, source `auto`; signals: `rule:NREA-APK-001`, `rule:NREA-APK-002`, `rule:NREA-APK-003`, `rule:NREA-APK-004`, `rule:NREA-APK-005`, `rule:NREA-APK-006`, `rule:NREA-APK-007`, `rule:NREA-APK-008`, `rule:NREA-APK-010`, `rule:NREA-APK-013`, `rule:NREA-APK-014`, `rule:NREA-APK-015`)
- Risk level: **high**
- Planner: `nrea-plan 0.5.0` (advisory only; nothing is executed or modified)

## Summary

Findings: 18 (critical 0, high 7, medium 7, low 0, info 4)
Actions: 24 (P0 7, P1 11, P2 2, P3 4; automated by NREA: 2)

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
| `NREA-DEX-001` | 1 |
| `NREA-DEX-002` | 1 |
| `NREA-DEX-003` | 1 |

### Actions by category

| Category | Count |
| --- | ---: |
| `remove` | 4 |
| `archive` | 1 |
| `strip-debug` | 4 |
| `build-config` | 6 |
| `server-isolation` | 2 |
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

### P0 — build-config — Remove absolute source/build paths from Android release DEX (`ACT-a3c8e29ab07a`)

- Targets: `nrea-android-demo.apk!classes.dex`
- Rules: `NREA-DEX-003`
- Reversible: yes; automated by NREA: no
- Rationale: DEX string-table entries contain absolute source/build path patterns. Remove path constants from source and CI, normalize build paths, strip debug metadata with R8/ProGuard -g:none, and verify the release DEX; keep authoritative logic and secrets server-side. NREA audits DEX metadata read-only and does not rewrite APKs or DEX.
- Snippet:

```text
# R8/ProGuard release config
-g:none
# Normalize CI build paths and avoid embedding absolute source paths in strings/constants.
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

### P1 — strip-debug — Strip DEX debug info with R8/ProGuard release settings (`ACT-39c7430673bd`)

- Targets: `nrea-android-demo.apk!classes.dex`
- Rules: `NREA-DEX-001`
- Reversible: yes; automated by NREA: no
- Rationale: DEX retains debug_info_item pointers for methods with code. Rebuild the release with R8/ProGuard (minifyEnabled true) and debug stripping (-g:none; avoid keeping SourceFile/LineNumberTable/LocalVariable* unless required for crash retracing), keep mapping.txt private, and verify the release DEX with the Android adapter. NREA audits APK/DEX read-only and does not rewrite APKs or DEX.
- Snippet:

```text
android {
  buildTypes {
    release {
      minifyEnabled true
      shrinkResources true
      proguardFiles getDefaultProguardFile('proguard-android-optimize.txt'), 'proguard-rules.pro'
    }
  }
}
# proguard-rules.pro: -g:none (omit SourceFile/LineNumberTable/LocalVariable* from -keepattributes unless required for retracing)
```

### P1 — strip-debug — Strip DEX source-file metadata with R8/ProGuard release settings (`ACT-de660bd1d72e`)

- Targets: `nrea-android-demo.apk!classes.dex`
- Rules: `NREA-DEX-002`
- Reversible: yes; automated by NREA: no
- Rationale: DEX class definitions retain source_file_idx metadata. Rebuild the release with R8/ProGuard debug stripping (-g:none or omit SourceFile from -keepattributes unless crash retracing requires it), upload mapping files privately, and verify the release DEX with the Android adapter. NREA does not rewrite APKs or DEX.
- Snippet:

```text
# proguard-rules.pro / R8 release config
-g:none
# Do not keep SourceFile unless crash retracing requires it; upload mapping.txt privately.
```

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

### P1 — build-config — Harden Android release builds (manifest, R8/ProGuard, DEX metadata, native stripping) (`ACT-1314d2af15d9`)

- Targets: `.`, `nrea-android-demo.apk`, `nrea-android-demo.apk!AndroidManifest.xml`, `nrea-android-demo.apk!assets/config/dev.json`, `nrea-android-demo.apk!assets/config/local.env`, `nrea-android-demo.apk!assets/docs/internal-notes.md`, `nrea-android-demo.apk!assets/src/PricingEngine.java`, `nrea-android-demo.apk!assets/web/app.js.map`, `nrea-android-demo.apk!classes.dex`, `nrea-android-demo.apk!proguard/mapping.txt`
- Rules: `NREA-APK-001`, `NREA-APK-002`, `NREA-APK-003`, `NREA-APK-004`, `NREA-APK-005`, `NREA-APK-006`, `NREA-APK-007`, `NREA-APK-008`, `NREA-APK-010`, `NREA-APK-013`, `NREA-APK-014`, `NREA-APK-015`, `NREA-APK-017`, `NREA-DEX-001`, `NREA-DEX-002`, `NREA-DEX-003`
- Reversible: yes; automated by NREA: no
- Rationale: Build release variants with debuggable disabled, cleartext traffic disabled, R8/ProGuard shrinking and obfuscation enabled with debug/source metadata stripped (-g:none; avoid keeping SourceFile/LineNumberTable/LocalVariable* unless required for crash retracing), native .so libraries stripped, and never ship proguard/mapping.txt. NREA reports exposures only; it does not rewrite APKs or DEX and does not decompile bytecode.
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

### P1 — server-isolation — Keep authoritative logic and secrets server-side (DEX metadata is inspectable) (`ACT-79abcc17246e`)

- Targets: `nrea-android-demo.apk`, `nrea-android-demo.apk!AndroidManifest.xml`, `nrea-android-demo.apk!assets/config/dev.json`, `nrea-android-demo.apk!assets/config/local.env`, `nrea-android-demo.apk!assets/docs/internal-notes.md`, `nrea-android-demo.apk!assets/src/PricingEngine.java`, `nrea-android-demo.apk!assets/web/app.js.map`, `nrea-android-demo.apk!classes.dex`, `nrea-android-demo.apk!proguard/mapping.txt`
- Rules: `NREA-DEX-001`, `NREA-DEX-002`, `NREA-DEX-003`
- Reversible: yes; automated by NREA: no
- Rationale: DEX debug/source/path metadata can be inspected by the Android adapter and bytecode remains disassemblable/decompilable. Stripping metadata raises effort only; keep licensing, pricing, entitlement, and secrets on a server you control and treat client checks as tamper evidence only. See docs/server-isolation.md.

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

### P2 — manual-review — Scan the APK with the Android adapter after each build (`ACT-759325a64e9e`)

- Targets: `.`, `nrea-android-demo.apk`, `nrea-android-demo.apk!AndroidManifest.xml`, `nrea-android-demo.apk!assets/config/dev.json`, `nrea-android-demo.apk!assets/config/local.env`, `nrea-android-demo.apk!assets/docs/internal-notes.md`, `nrea-android-demo.apk!assets/src/PricingEngine.java`, `nrea-android-demo.apk!assets/web/app.js.map`, `nrea-android-demo.apk!classes.dex`, `nrea-android-demo.apk!proguard/mapping.txt`
- Rules: `NREA-APK-001`, `NREA-APK-002`, `NREA-APK-003`, `NREA-APK-004`, `NREA-APK-005`, `NREA-APK-006`, `NREA-APK-007`, `NREA-APK-008`, `NREA-APK-010`, `NREA-APK-013`, `NREA-APK-014`, `NREA-APK-015`, `NREA-APK-017`, `NREA-DEX-001`, `NREA-DEX-002`, `NREA-DEX-003`
- Reversible: yes; automated by NREA: no
- Rationale: The Android adapter (experimental) inspects APK/AAB archives, binary AndroidManifest, and classes*.dex metadata read-only (NREA-DEX-001..004); NREA does not disassemble/decompile bytecode, verify signing, or rewrite APKs or DEX. Re-run the adapter after every build.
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
- **Asset encryption at rest and key rotation (nrea assets)** (`supported`): nrea assets keygen/encrypt/decrypt/rotate use AES-256-GCM chunked streaming, keyring decryption (--keyring, up to 64 keys), and copy-then-swap re-encryption without a plaintext temporary file; nrea assets manifest/verify cover asset integrity and optional Ed25519 signatures. At-rest protection only: decrypted client assets remain extractable at runtime, and rotation does not revoke the old key.
- **Server-side isolation guidance** (`supported`): Reference demo and docs in fixtures/server-isolation-demo/ and docs/server-isolation.md; moving logic or secrets to a server is a product/architecture change not automated by NREA.
- **Android APK/DEX release auditing** (`experimental`): APK and DEX metadata adapter integrations/android/scan-apk.mjs (NREA-DEX-001..004); synthetic APK fixture, read-only, no bytecode disassembly/decompilation, signing verification, or APK/DEX rewriting.
- **Native binary, fuse, DEX, and archive rewriting** (`unsupported`): NREA never rewrites native binaries, Electron fuse flags, DEX bytecode, or packaged archives (JAR/WAR/APK/IPA/ASAR/PAK/PCK/IoStore); rebuild/repackage them with the platform toolchain.
- **Runtime anti-debug, anti-tamper, or absolute client protection** (`unsupported`): NREA provides exposure reduction and tamper evidence only; client-side protection cannot make software impossible to analyze.

## Limitations

- This plan is advisory: nrea plan reads a scan report and never modifies, executes, or protects artifacts.
- Actions marked automated_by_nrea require you to run the listed command; nrea plan executes no commands automatically.
- Client-side protection cannot make software impossible to analyze. A determined analyst with the artifact can always observe its behavior; keep secrets and authoritative business decisions server-side.
- NREA does not rewrite native binaries, add packers, or virtualize code; stripping native debug symbols requires rebuilding with your compiler/linker.
- External hardening adapters require the corresponding tool on PATH or --tool-dir; missing tools fail explicitly and are never reported as clean.
- Server-side isolation is an architecture/product change; the plan only points to docs/server-isolation.md and the reference demo.
- NREA reports exposure and tamper evidence; it does not prove that a client is trustworthy.
- Android APK/DEX metadata auditing is experimental (synthetic fixture); no bytecode disassembly/decompilation, signing verification, or APK/DEX rewriting. DEX metadata removal requires an R8/ProGuard release rebuild.

## Next commands

1. `node integrations/android/scan-apk.mjs <release-dir> --json <apk-scan.json>`
2. `nrea verify <staged-dir>`
3. `nrea benchmark <staged-dir> --command "<self-test-command>" --json <benchmark.json>`
