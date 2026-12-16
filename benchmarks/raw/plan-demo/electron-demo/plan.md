# NREA protection plan

- Plan ID: `0dc0e6efc89149ed3b8f54aa58ea85830595825bc83f07ab45f484980e7c13a8`
- Source artifact: `electron-demo` (scan report profile `unknown`, schema `1.0`)
- Planning policy: `standard` — Balanced: staged removal/archival with nrea protect, hardening guidance, server-side isolation, manifest verification, and functional benchmark.
- Platform: `electron` (detected `electron`, source `auto`; signals: `rule:NREA-EFUSE-001`, `rule:NREA-EFUSE-002`, `rule:NREA-EFUSE-003`, `rule:NREA-EFUSE-004`, `rule:NREA-EFUSE-005`, `rule:NREA-EFUSE-006`, `rule:NREA-EFUSE-007`, `rule:NREA-EFUSE-008`, `path:marker:electron`, `root:electron`)
- Risk level: **high**
- Planner: `nrea-plan 0.5.0` (advisory only; nothing is executed or modified)

## Summary

Findings: 8 (critical 0, high 3, medium 3, low 2, info 0)
Actions: 12 (P0 3, P1 4, P2 5, P3 0; automated by NREA: 2)

### Findings by rule

| Rule | Count |
| --- | ---: |
| `NREA-EFUSE-001` | 1 |
| `NREA-EFUSE-002` | 1 |
| `NREA-EFUSE-003` | 1 |
| `NREA-EFUSE-004` | 1 |
| `NREA-EFUSE-005` | 1 |
| `NREA-EFUSE-006` | 1 |
| `NREA-EFUSE-007` | 1 |
| `NREA-EFUSE-008` | 1 |

### Actions by category

| Category | Count |
| --- | ---: |
| `build-config` | 8 |
| `verify` | 1 |
| `benchmark` | 1 |
| `manual-review` | 2 |

## Actions

### P0 — build-config — Apply hardened Electron fuses at package time and re-sign/notarize the app (`ACT-f6669f5d4188`)

- Targets: `resources/electron.exe`
- Rules: `NREA-EFUSE-001`
- Reversible: yes; automated by NREA: no
- Rationale: Electron fuse states are package-time flags embedded in the Electron binary, not encryption, signing, or DRM. Apply the recommended states with @electron/fuses before OS-level code signing/notarization (for example Gatekeeper/notarization on macOS or Authenticode on Windows); fuses flipped after signing invalidate the signature, and an unsigned binary can be flipped back. NREA does not rewrite Electron binaries or verify code signatures. See docs/electron-auditing.md.
- Snippet:

```text
// @electron/fuses package-time fuse states (apply before OS code signing/notarization)
FuseV1Options.RunAsNode = false
FuseV1Options.EnableCookieEncryption = true
FuseV1Options.EnableNodeOptionsEnvironmentVariable = false
FuseV1Options.EnableNodeCliInspectArguments = false
FuseV1Options.EnableEmbeddedAsarIntegrityValidation = true
FuseV1Options.OnlyLoadAppFromAsar = true
FuseV1Options.LoadBrowserProcessSpecificV8Snapshot = true
FuseV1Options.GrantFileProtocolExtraPrivileges = false
// Review conditional states before shipping; then OS code sign/notarize.
```

### P0 — build-config — Apply hardened Electron fuses at package time and re-sign/notarize the app (`ACT-72c7956d99e8`)

- Targets: `resources/electron.exe`
- Rules: `NREA-EFUSE-003`
- Reversible: yes; automated by NREA: no
- Rationale: Electron fuse states are package-time flags embedded in the Electron binary, not encryption, signing, or DRM. Apply the recommended states with @electron/fuses before OS-level code signing/notarization (for example Gatekeeper/notarization on macOS or Authenticode on Windows); fuses flipped after signing invalidate the signature, and an unsigned binary can be flipped back. NREA does not rewrite Electron binaries or verify code signatures. See docs/electron-auditing.md.
- Snippet:

```text
// @electron/fuses package-time fuse states (apply before OS code signing/notarization)
FuseV1Options.RunAsNode = false
FuseV1Options.EnableCookieEncryption = true
FuseV1Options.EnableNodeOptionsEnvironmentVariable = false
FuseV1Options.EnableNodeCliInspectArguments = false
FuseV1Options.EnableEmbeddedAsarIntegrityValidation = true
FuseV1Options.OnlyLoadAppFromAsar = true
FuseV1Options.LoadBrowserProcessSpecificV8Snapshot = true
FuseV1Options.GrantFileProtocolExtraPrivileges = false
// Review conditional states before shipping; then OS code sign/notarize.
```

### P0 — build-config — Apply hardened Electron fuses at package time and re-sign/notarize the app (`ACT-7917fb001731`)

- Targets: `resources/electron.exe`
- Rules: `NREA-EFUSE-004`
- Reversible: yes; automated by NREA: no
- Rationale: Electron fuse states are package-time flags embedded in the Electron binary, not encryption, signing, or DRM. Apply the recommended states with @electron/fuses before OS-level code signing/notarization (for example Gatekeeper/notarization on macOS or Authenticode on Windows); fuses flipped after signing invalidate the signature, and an unsigned binary can be flipped back. NREA does not rewrite Electron binaries or verify code signatures. See docs/electron-auditing.md.
- Snippet:

```text
// @electron/fuses package-time fuse states (apply before OS code signing/notarization)
FuseV1Options.RunAsNode = false
FuseV1Options.EnableCookieEncryption = true
FuseV1Options.EnableNodeOptionsEnvironmentVariable = false
FuseV1Options.EnableNodeCliInspectArguments = false
FuseV1Options.EnableEmbeddedAsarIntegrityValidation = true
FuseV1Options.OnlyLoadAppFromAsar = true
FuseV1Options.LoadBrowserProcessSpecificV8Snapshot = true
FuseV1Options.GrantFileProtocolExtraPrivileges = false
// Review conditional states before shipping; then OS code sign/notarize.
```

### P1 — build-config — Apply hardened Electron fuses at package time and re-sign/notarize the app (`ACT-5fbb557c4285`)

- Targets: `resources/electron.exe`
- Rules: `NREA-EFUSE-002`
- Reversible: yes; automated by NREA: no
- Rationale: Electron fuse states are package-time flags embedded in the Electron binary, not encryption, signing, or DRM. Apply the recommended states with @electron/fuses before OS-level code signing/notarization (for example Gatekeeper/notarization on macOS or Authenticode on Windows); fuses flipped after signing invalidate the signature, and an unsigned binary can be flipped back. NREA does not rewrite Electron binaries or verify code signatures. See docs/electron-auditing.md.
- Snippet:

```text
// @electron/fuses package-time fuse states (apply before OS code signing/notarization)
FuseV1Options.RunAsNode = false
FuseV1Options.EnableCookieEncryption = true
FuseV1Options.EnableNodeOptionsEnvironmentVariable = false
FuseV1Options.EnableNodeCliInspectArguments = false
FuseV1Options.EnableEmbeddedAsarIntegrityValidation = true
FuseV1Options.OnlyLoadAppFromAsar = true
FuseV1Options.LoadBrowserProcessSpecificV8Snapshot = true
FuseV1Options.GrantFileProtocolExtraPrivileges = false
// Review conditional states before shipping; then OS code sign/notarize.
```

### P1 — build-config — Apply hardened Electron fuses at package time and re-sign/notarize the app (`ACT-c5a05e210cab`)

- Targets: `resources/electron.exe`
- Rules: `NREA-EFUSE-005`
- Reversible: yes; automated by NREA: no
- Rationale: Electron fuse states are package-time flags embedded in the Electron binary, not encryption, signing, or DRM. Apply the recommended states with @electron/fuses before OS-level code signing/notarization (for example Gatekeeper/notarization on macOS or Authenticode on Windows); fuses flipped after signing invalidate the signature, and an unsigned binary can be flipped back. NREA does not rewrite Electron binaries or verify code signatures. See docs/electron-auditing.md.
- Snippet:

```text
// @electron/fuses package-time fuse states (apply before OS code signing/notarization)
FuseV1Options.RunAsNode = false
FuseV1Options.EnableCookieEncryption = true
FuseV1Options.EnableNodeOptionsEnvironmentVariable = false
FuseV1Options.EnableNodeCliInspectArguments = false
FuseV1Options.EnableEmbeddedAsarIntegrityValidation = true
FuseV1Options.OnlyLoadAppFromAsar = true
FuseV1Options.LoadBrowserProcessSpecificV8Snapshot = true
FuseV1Options.GrantFileProtocolExtraPrivileges = false
// Review conditional states before shipping; then OS code sign/notarize.
```

### P1 — build-config — Apply hardened Electron fuses at package time and re-sign/notarize the app (`ACT-4c340b2fe086`)

- Targets: `resources/electron.exe`
- Rules: `NREA-EFUSE-006`
- Reversible: yes; automated by NREA: no
- Rationale: Electron fuse states are package-time flags embedded in the Electron binary, not encryption, signing, or DRM. Apply the recommended states with @electron/fuses before OS-level code signing/notarization (for example Gatekeeper/notarization on macOS or Authenticode on Windows); fuses flipped after signing invalidate the signature, and an unsigned binary can be flipped back. NREA does not rewrite Electron binaries or verify code signatures. See docs/electron-auditing.md.
- Snippet:

```text
// @electron/fuses package-time fuse states (apply before OS code signing/notarization)
FuseV1Options.RunAsNode = false
FuseV1Options.EnableCookieEncryption = true
FuseV1Options.EnableNodeOptionsEnvironmentVariable = false
FuseV1Options.EnableNodeCliInspectArguments = false
FuseV1Options.EnableEmbeddedAsarIntegrityValidation = true
FuseV1Options.OnlyLoadAppFromAsar = true
FuseV1Options.LoadBrowserProcessSpecificV8Snapshot = true
FuseV1Options.GrantFileProtocolExtraPrivileges = false
// Review conditional states before shipping; then OS code sign/notarize.
```

### P1 — verify — Verify staged release manifest and signatures (`ACT-2415f36dff4a`)

- Targets: `nrea-manifest.json`
- Rules: (none)
- Reversible: yes; automated by NREA: yes
- Rationale: Verify file hashes, missing/unexpected files, and signature trust on the staged output after protection. Supply a trusted --public-key to establish signature trust; validity alone is not trust.
- Command: `nrea verify <staged-dir>`

### P2 — build-config — Apply hardened Electron fuses at package time and re-sign/notarize the app (`ACT-258ab009e2ab`)

- Targets: `resources/electron.exe`
- Rules: `NREA-EFUSE-007`
- Reversible: yes; automated by NREA: no
- Rationale: Electron fuse states are package-time flags embedded in the Electron binary, not encryption, signing, or DRM. Apply the recommended states with @electron/fuses before OS-level code signing/notarization (for example Gatekeeper/notarization on macOS or Authenticode on Windows); fuses flipped after signing invalidate the signature, and an unsigned binary can be flipped back. NREA does not rewrite Electron binaries or verify code signatures. See docs/electron-auditing.md.
- Snippet:

```text
// @electron/fuses package-time fuse states (apply before OS code signing/notarization)
FuseV1Options.RunAsNode = false
FuseV1Options.EnableCookieEncryption = true
FuseV1Options.EnableNodeOptionsEnvironmentVariable = false
FuseV1Options.EnableNodeCliInspectArguments = false
FuseV1Options.EnableEmbeddedAsarIntegrityValidation = true
FuseV1Options.OnlyLoadAppFromAsar = true
FuseV1Options.LoadBrowserProcessSpecificV8Snapshot = true
FuseV1Options.GrantFileProtocolExtraPrivileges = false
// Review conditional states before shipping; then OS code sign/notarize.
```

### P2 — build-config — Apply hardened Electron fuses at package time and re-sign/notarize the app (`ACT-2d6882568c1e`)

- Targets: `resources/electron.exe`
- Rules: `NREA-EFUSE-008`
- Reversible: yes; automated by NREA: no
- Rationale: Electron fuse states are package-time flags embedded in the Electron binary, not encryption, signing, or DRM. Apply the recommended states with @electron/fuses before OS-level code signing/notarization (for example Gatekeeper/notarization on macOS or Authenticode on Windows); fuses flipped after signing invalidate the signature, and an unsigned binary can be flipped back. NREA does not rewrite Electron binaries or verify code signatures. See docs/electron-auditing.md.
- Snippet:

```text
// @electron/fuses package-time fuse states (apply before OS code signing/notarization)
FuseV1Options.RunAsNode = false
FuseV1Options.EnableCookieEncryption = true
FuseV1Options.EnableNodeOptionsEnvironmentVariable = false
FuseV1Options.EnableNodeCliInspectArguments = false
FuseV1Options.EnableEmbeddedAsarIntegrityValidation = true
FuseV1Options.OnlyLoadAppFromAsar = true
FuseV1Options.LoadBrowserProcessSpecificV8Snapshot = true
FuseV1Options.GrantFileProtocolExtraPrivileges = false
// Review conditional states before shipping; then OS code sign/notarize.
```

### P2 — benchmark — Measure functional compatibility and timing on the staged release (`ACT-0643f0760cac`)

- Targets: `<staged-dir>`
- Rules: (none)
- Reversible: yes; automated by NREA: yes
- Rationale: Run a functional smoke test (for example a --self-test entry point) and measure size and timing on the staged output before shipping. Hardening and obfuscation can break runtime behavior.
- Command: `nrea benchmark <staged-dir> --command "<self-test-command>" --json <benchmark.json>`

### P2 — manual-review — Re-scan Electron fuse states with the fuse adapter after each package/sign (`ACT-ea4ea2409307`)

- Targets: `resources/electron.exe`
- Rules: `NREA-EFUSE-001`, `NREA-EFUSE-002`, `NREA-EFUSE-003`, `NREA-EFUSE-004`, `NREA-EFUSE-005`, `NREA-EFUSE-006`, `NREA-EFUSE-007`, `NREA-EFUSE-008`
- Reversible: yes; automated by NREA: no
- Rationale: The Electron fuse adapter (experimental) parses Electron binary fuse sentinel/wire states read-only (NREA-EFUSE-001..014). Fuses are package-time flags, not encryption or signing; OS-level code signing/notarization is what protects them from being flipped back. Apply fuse changes before signing and re-run the adapter after each package/sign. NREA does not rewrite Electron binaries, verify code signatures, or inspect V8 bytecode.
- Command: `node integrations/electron/scan-fuses.mjs <release-dir> --json <fuse-scan.json>`

### P2 — manual-review — Re-scan the Electron ASAR archive and rebuild without exposed entries (`ACT-635f743ac4a2`)

- Targets: `NREA-EFUSE-001`, `NREA-EFUSE-002`, `NREA-EFUSE-003`, `NREA-EFUSE-004`, `NREA-EFUSE-005`, `NREA-EFUSE-006`, `NREA-EFUSE-007`, `NREA-EFUSE-008`
- Rules: `NREA-EFUSE-001`, `NREA-EFUSE-002`, `NREA-EFUSE-003`, `NREA-EFUSE-004`, `NREA-EFUSE-005`, `NREA-EFUSE-006`, `NREA-EFUSE-007`, `NREA-EFUSE-008`
- Reversible: yes; automated by NREA: no
- Rationale: The Electron ASAR adapter (experimental) inspects archive entries read-only. NREA does not rewrite ASAR archives, Electron binaries, or fuse flags, and does not inspect Electron/V8 bytecode; rebuild the archive without source maps, dev configs, docs, or sources, then re-scan.
- Command: `node integrations/electron/scan-asar.mjs <app.asar> --json <asar-scan.json>`

## Capabilities

- **Built-in exposure scanner (nrea scan)** (`supported`): Produced the input findings. The planner only reads the scan report.
- **Staged protection (nrea protect)** (`supported`): Copies runtime files to a new output, removes/archives exposure files, writes a deterministic SHA-256 manifest, and never modifies the source artifact.
- **JavaScript hardening (nrea harden js-terser / js-obfuscator)** (`supported`): Transforms JS runtime bundles in a staged copy using external Terser or javascript-obfuscator; requires the tool on PATH or --tool-dir. Raises reconstruction effort only.
- **.NET hardening (nrea harden dotnet-obfuscar)** (`supported`): Transforms managed assemblies in a staged copy using external Obfuscar; requires Obfuscar on PATH or --tool-dir. Incompatible with single-file publish.
- **Deterministic manifest, Ed25519 signing, and verification** (`supported`): nrea protect writes and optionally signs nrea-manifest.json; nrea verify checks file hashes and signature validity, with trust only when a trusted public key is supplied.
- **Functional compatibility and benchmark (nrea benchmark)** (`supported`): Runs a caller-provided smoke-test command and measures size, timing, and peak memory on the staged output.
- **Asset encryption at rest and key rotation (nrea assets)** (`supported`): nrea assets keygen/encrypt/decrypt/rotate use AES-256-GCM chunked streaming, keyring decryption (--keyring, up to 64 keys), and copy-then-swap re-encryption without a plaintext temporary file; nrea assets manifest/verify cover asset integrity and optional Ed25519 signatures. At-rest protection only: decrypted client assets remain extractable at runtime, and rotation does not revoke the old key.
- **Server-side isolation guidance** (`supported`): Reference demo and docs in fixtures/server-isolation-demo/ and docs/server-isolation.md; moving logic or secrets to a server is a product/architecture change not automated by NREA.
- **Electron/ASAR/fuse release auditing** (`experimental`): ASAR adapter integrations/electron/scan-asar.mjs and fuse adapter integrations/electron/scan-fuses.mjs (NREA-EFUSE-001..014); tested on synthetic ASAR and fuse binaries, no Electron runtime validation, no ASAR/Electron binary rewriting, and no code-signature verification. Fuses are package-time flags, not encryption or signing.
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
- Electron ASAR/fuse auditing is experimental; fuses are package-time flags, not encryption or signing, and rely on OS-level code signing/notarization. NREA does not rewrite ASAR archives, Electron binaries, or fuse flags, verify code signatures, or inspect Electron/V8 bytecode.

## Next commands

1. `node integrations/electron/scan-fuses.mjs <release-dir> --json <fuse-scan.json>`
2. `node integrations/electron/scan-asar.mjs <app.asar> --json <asar-scan.json>`
3. `nrea verify <staged-dir>`
4. `nrea benchmark <staged-dir> --command "<self-test-command>" --json <benchmark.json>`
