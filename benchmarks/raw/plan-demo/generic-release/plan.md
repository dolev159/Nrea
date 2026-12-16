# NREA protection plan

- Plan ID: `30727839349804cb5d586a3106771426dcbe9b4ae13528a8bc779211e4bb7984`
- Source artifact: `generic-release` (scan report profile `standard`, schema `1.0`)
- Planning policy: `standard` — Balanced: staged removal/archival with nrea protect, hardening guidance, server-side isolation, manifest verification, and functional benchmark.
- Platform: `generic` (detected `generic`, source `auto`; signals: `no platform signals`)
- Risk level: **high**
- Planner: `nrea-plan 0.5.0` (advisory only; nothing is executed or modified)

## Summary

Findings: 7 (critical 0, high 3, medium 3, low 1, info 0)
Actions: 10 (P0 3, P1 4, P2 3, P3 0; automated by NREA: 9)

### Findings by rule

| Rule | Count |
| --- | ---: |
| `NREA-ASSET-001` | 1 |
| `NREA-CFG-001` | 1 |
| `NREA-DBG-001` | 1 |
| `NREA-DOC-001` | 1 |
| `NREA-INT-001` | 1 |
| `NREA-MAP-001` | 1 |
| `NREA-SRC-001` | 1 |

### Actions by category

| Category | Count |
| --- | ---: |
| `remove` | 3 |
| `archive` | 2 |
| `strip-debug` | 1 |
| `build-config` | 1 |
| `verify` | 2 |
| `benchmark` | 1 |

## Actions

### P0 — remove — Remove development configuration from the release (`ACT-1bb1c99a6b0a`)

- Targets: `config/settings.Development.json`
- Rules: `NREA-CFG-001`
- Reversible: yes; automated by NREA: yes
- Rationale: Ship only production configuration with no secrets or internal endpoints. nrea protect removes dev config files from a staged copy.
- Command: `nrea protect <release-dir> --output <staged-dir> --dry-run --profile standard`

### P0 — remove — Remove shipped source files from the release (`ACT-60e240c2318a`)

- Targets: `src/main.c`
- Rules: `NREA-SRC-001`
- Reversible: yes; automated by NREA: yes
- Rationale: Keep source in the private repository and ship only compiled/minified runtime artifacts. nrea protect removes source files from a staged copy; the original release directory is never modified.
- Command: `nrea protect <release-dir> --output <staged-dir> --dry-run --profile standard`

### P0 — archive — Archive source maps privately instead of shipping them (`ACT-923edfd070eb`)

- Targets: `app.js.map`
- Rules: `NREA-MAP-001`
- Reversible: yes; automated by NREA: yes
- Rationale: Do not ship source maps publicly. nrea protect archives source maps to a private sibling directory outside the public output; hardened policy removes them from the staged output.
- Command: `nrea protect <release-dir> --output <staged-dir> --dry-run --profile standard`

### P1 — remove — Remove internal documentation from the release (`ACT-de7f0c84200c`)

- Targets: `docs/design-notes.md`
- Rules: `NREA-DOC-001`
- Reversible: yes; automated by NREA: yes
- Rationale: Internal design/developer notes reveal business rules to human and AI analysts; keep them in the private repository. nrea protect removes internal docs from a staged copy.
- Command: `nrea protect <release-dir> --output <staged-dir> --dry-run --profile standard`

### P1 — archive — Archive sensitive assets outside the public release (`ACT-6e04fdc2d928`)

- Targets: `assets/private-design.dat`
- Rules: `NREA-ASSET-001`
- Reversible: yes; automated by NREA: yes
- Rationale: nrea protect archives sensitive assets to a private sibling directory and records them in the action log; private assets that must ship can be encrypted at rest with nrea assets (AES-256-GCM streaming, keyring decryption, and rotation) while authoritative logic and secrets stay server-side. Decrypted client assets remain extractable at runtime.
- Command: `nrea protect <release-dir> --output <staged-dir> --dry-run --profile standard`

### P1 — strip-debug — Archive loose debug symbols outside the public release (`ACT-7f7e75f71b7b`)

- Targets: `debug/app.pdb`
- Rules: `NREA-DBG-001`
- Reversible: yes; automated by NREA: yes
- Rationale: Loose debug symbol files make reconstruction easier. nrea protect archives debug symbols to a private sibling directory outside the public output.
- Command: `nrea protect <release-dir> --output <staged-dir> --dry-run --profile standard`

### P1 — verify — Verify staged release manifest and signatures (`ACT-2415f36dff4a`)

- Targets: `nrea-manifest.json`
- Rules: (none)
- Reversible: yes; automated by NREA: yes
- Rationale: Verify file hashes, missing/unexpected files, and signature trust on the staged output after protection. Supply a trusted --public-key to establish signature trust; validity alone is not trust.
- Command: `nrea verify <staged-dir>`

### P2 — build-config — Encrypt private assets at rest with nrea assets and plan key rotation (`ACT-9671c3a78c83`)

- Targets: `assets/private-design.dat`
- Rules: `NREA-ASSET-001`
- Reversible: yes; automated by NREA: no
- Rationale: nrea assets provides AES-256-GCM chunked streaming encryption (keygen/encrypt/decrypt), keyring decryption (--keyring), and copy-then-swap re-encryption (rotate) without a plaintext temporary file. Keep keys private and outside the release, rebuild and verify the asset manifest after encrypting, and rotate keys on exposure or schedule. Encryption at rest does not protect assets decrypted at runtime, and rotation does not revoke the old key; keep authoritative logic and secrets server-side.
- Snippet:

```text
nrea assets keygen --out <asset-key.json>
nrea assets encrypt <private-asset> --output <private-asset.enc> --key-file <asset-key.json>
nrea assets rotate <private-asset.enc> --output <private-asset.rotated.enc> --old-key-file <old-key.json> --new-key-file <new-key.json>
nrea assets decrypt <private-asset.enc> --output <restored-asset> --keyring <asset-keyring-dir>
nrea assets manifest <prepared-dir> --sign-key <signing-key.json>
nrea assets verify <prepared-dir> --public-key <public-key.json> --require-signature --json <assets-verify.json>
```

### P2 — verify — Generate and sign an integrity manifest (`ACT-2b4b4eb133b2`)

- Targets: `nrea-manifest.json`
- Rules: `NREA-INT-001`
- Reversible: yes; automated by NREA: yes
- Rationale: No nrea-manifest.json was found at the release root. Stage the release with nrea protect to write a deterministic SHA-256 manifest; hardened policy signs it with Ed25519 and requires a trusted public key for verification.
- Command: `nrea protect <release-dir> --output <staged-dir> --dry-run --profile standard`

### P2 — benchmark — Measure functional compatibility and timing on the staged release (`ACT-0643f0760cac`)

- Targets: `<staged-dir>`
- Rules: (none)
- Reversible: yes; automated by NREA: yes
- Rationale: Run a functional smoke test (for example a --self-test entry point) and measure size and timing on the staged output before shipping. Hardening and obfuscation can break runtime behavior.
- Command: `nrea benchmark <staged-dir> --command "<self-test-command>" --json <benchmark.json>`

## Capabilities

- **Built-in exposure scanner (nrea scan)** (`supported`): Produced the input findings. The planner only reads the scan report.
- **Staged protection (nrea protect)** (`supported`): Copies runtime files to a new output, removes/archives exposure files, writes a deterministic SHA-256 manifest, and never modifies the source artifact.
- **JavaScript hardening (nrea harden js-terser / js-obfuscator)** (`supported`): Transforms JS runtime bundles in a staged copy using external Terser or javascript-obfuscator; requires the tool on PATH or --tool-dir. Raises reconstruction effort only.
- **.NET hardening (nrea harden dotnet-obfuscar)** (`supported`): Transforms managed assemblies in a staged copy using external Obfuscar; requires Obfuscar on PATH or --tool-dir. Incompatible with single-file publish.
- **Deterministic manifest, Ed25519 signing, and verification** (`supported`): nrea protect writes and optionally signs nrea-manifest.json; nrea verify checks file hashes and signature validity, with trust only when a trusted public key is supplied.
- **Functional compatibility and benchmark (nrea benchmark)** (`supported`): Runs a caller-provided smoke-test command and measures size, timing, and peak memory on the staged output.
- **Asset encryption at rest and key rotation (nrea assets)** (`supported`): nrea assets keygen/encrypt/decrypt/rotate use AES-256-GCM chunked streaming, keyring decryption (--keyring, up to 64 keys), and copy-then-swap re-encryption without a plaintext temporary file; nrea assets manifest/verify cover asset integrity and optional Ed25519 signatures. At-rest protection only: decrypted client assets remain extractable at runtime, and rotation does not revoke the old key.
- **Server-side isolation guidance** (`supported`): Reference demo and docs in fixtures/server-isolation-demo/ and docs/server-isolation.md; moving logic or secrets to a server is a product/architecture change not automated by NREA.
- **Generic release directory auditing** (`supported`): Built-in generic release scanning and staged protection.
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
- Asset encryption at rest (nrea assets) protects stored files only: decrypted client assets remain extractable at runtime, and key rotation is copy-then-swap rather than revocation of old keys.

## Next commands

1. `nrea protect <release-dir> --output <staged-dir> --dry-run --profile standard`
2. `nrea protect <release-dir> --output <staged-dir> --profile standard`
3. `nrea verify <staged-dir>`
4. `nrea benchmark <staged-dir> --command "<self-test-command>" --json <benchmark.json>`
5. `nrea compare <release-dir> <staged-dir> --json <compare.json>`
