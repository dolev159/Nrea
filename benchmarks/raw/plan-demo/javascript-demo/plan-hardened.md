# NREA protection plan

- Plan ID: `a422a17f365dbe0127a58e9deb4b0684bad6bd5e75a748522e67945ab4c568f7`
- Source artifact: `javascript-demo` (scan report profile `standard`, schema `1.0`)
- Planning policy: `hardened` — Stronger: signed manifest and trusted-key verification are expected, protect/harden commands include --sign-key <signing-key.json>, and platform hardening guidance is prioritized one level higher.
- Platform: `js` (detected `js`, source `auto`; signals: `path:file:package.json`, `path:ext:.js/.ts`)
- Risk level: **high**
- Planner: `nrea-plan 0.5.0` (advisory only; nothing is executed or modified)

## Summary

Findings: 5 (critical 0, high 3, medium 1, low 1, info 0)
Actions: 10 (P0 6, P1 4, P2 0, P3 0; automated by NREA: 9)

### Findings by rule

| Rule | Count |
| --- | ---: |
| `NREA-CFG-001` | 1 |
| `NREA-DOC-001` | 1 |
| `NREA-INT-001` | 1 |
| `NREA-MAP-001` | 1 |
| `NREA-SRC-001` | 1 |

### Actions by category

| Category | Count |
| --- | ---: |
| `remove` | 3 |
| `archive` | 1 |
| `harden` | 2 |
| `server-isolation` | 1 |
| `verify` | 2 |
| `benchmark` | 1 |

## Actions

### P0 — remove — Remove development configuration from the release (`ACT-4649f81fd767`)

- Targets: `config/dev.json`
- Rules: `NREA-CFG-001`
- Reversible: yes; automated by NREA: yes
- Rationale: Ship only production configuration with no secrets or internal endpoints. nrea protect removes dev config files from a staged copy.
- Command: `nrea protect <release-dir> --output <staged-dir> --dry-run --profile hardened --sign-key <signing-key.json>`

### P0 — remove — Remove shipped source files from the release (`ACT-990606aa8a98`)

- Targets: `src/app.js`
- Rules: `NREA-SRC-001`
- Reversible: yes; automated by NREA: yes
- Rationale: Keep source in the private repository and ship only compiled/minified runtime artifacts. nrea protect removes source files from a staged copy; the original release directory is never modified.
- Command: `nrea protect <release-dir> --output <staged-dir> --dry-run --profile hardened --sign-key <signing-key.json>`

### P0 — archive — Archive source maps privately instead of shipping them (`ACT-f83e925845a6`)

- Targets: `app.js.map`
- Rules: `NREA-MAP-001`
- Reversible: yes; automated by NREA: yes
- Rationale: Do not ship source maps publicly. nrea protect archives source maps to a private sibling directory outside the public output; hardened policy removes them from the staged output.
- Command: `nrea protect <release-dir> --output <staged-dir> --dry-run --profile hardened --sign-key <signing-key.json>`

### P0 — harden — Apply stronger JavaScript obfuscation with javascript-obfuscator (`ACT-96a91c9f855c`)

- Targets: `app.js`
- Rules: `NREA-MAP-001`, `NREA-SRC-001`
- Reversible: yes; automated by NREA: yes
- Rationale: Transform runtime bundles with nrea harden js-obfuscator (identifier renaming, string array, control-flow flattening). Requires javascript-obfuscator on PATH or --tool-dir; run functional tests and benchmark after hardening. Obfuscation raises effort only and is not a boundary.
- Command: `nrea harden <release-dir> --output <hardened-dir> --adapter js-obfuscator --target app.js --dry-run --profile hardened --sign-key <signing-key.json>`

### P0 — harden — Minify and mangle JavaScript runtime bundles with Terser (`ACT-5843d06146b8`)

- Targets: `app.js`
- Rules: `NREA-MAP-001`, `NREA-SRC-001`
- Reversible: yes; automated by NREA: yes
- Rationale: Transform runtime bundles with nrea harden js-terser (Terser minify + identifier mangling) to raise reconstruction effort. Requires Terser on PATH or --tool-dir; run functional tests after hardening. Minification is not secrecy.
- Command: `nrea harden <release-dir> --output <hardened-dir> --adapter js-terser --target app.js --dry-run --profile hardened --sign-key <signing-key.json>`

### P0 — server-isolation — Move pricing, entitlement, and secret logic server-side (`ACT-91a1d9edfe80`)

- Targets: `app.js`
- Rules: `NREA-MAP-001`, `NREA-SRC-001`
- Reversible: yes; automated by NREA: no
- Rationale: Client-side pricing, entitlement, licensing, and secret logic in JavaScript/Electron can be read and patched. Keep authoritative decisions and secrets on a server you control; treat client checks as tamper evidence only. See docs/server-isolation.md and fixtures/server-isolation-demo/.

### P1 — remove — Remove internal documentation from the release (`ACT-530c24507e40`)

- Targets: `dev-notes.md`
- Rules: `NREA-DOC-001`
- Reversible: yes; automated by NREA: yes
- Rationale: Internal design/developer notes reveal business rules to human and AI analysts; keep them in the private repository. nrea protect removes internal docs from a staged copy.
- Command: `nrea protect <release-dir> --output <staged-dir> --dry-run --profile hardened --sign-key <signing-key.json>`

### P1 — verify — Generate and sign an integrity manifest (`ACT-eb7f7b50e617`)

- Targets: `nrea-manifest.json`
- Rules: `NREA-INT-001`
- Reversible: yes; automated by NREA: yes
- Rationale: No nrea-manifest.json was found at the release root. Stage the release with nrea protect to write a deterministic SHA-256 manifest; hardened policy signs it with Ed25519 and requires a trusted public key for verification.
- Command: `nrea protect <release-dir> --output <staged-dir> --dry-run --profile hardened --sign-key <signing-key.json>`

### P1 — verify — Verify staged release manifest and signatures (`ACT-f57798a46843`)

- Targets: `nrea-manifest.json`
- Rules: (none)
- Reversible: yes; automated by NREA: yes
- Rationale: Verify file hashes, missing/unexpected files, and signature trust on the staged output after protection. Supply a trusted --public-key to establish signature trust; validity alone is not trust.
- Command: `nrea verify <staged-dir> --require-signature --public-key <public-key>`

### P1 — benchmark — Measure functional compatibility and timing on the staged release (`ACT-ca98a59e7473`)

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
- **JavaScript/TypeScript release auditing** (`supported`): Built-in JS/TS release scanning; nrea harden supports js-terser and js-obfuscator adapters.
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
- Terser and javascript-obfuscator raise reconstruction effort only; small functions remain reconstructible and runtime behavior is observable.

## Next commands

1. `nrea protect <release-dir> --output <staged-dir> --dry-run --profile hardened --sign-key <signing-key.json>`
2. `nrea protect <release-dir> --output <staged-dir> --profile hardened --sign-key <signing-key.json>`
3. `nrea harden <release-dir> --output <hardened-dir> --adapter js-obfuscator --target app.js --dry-run --profile hardened --sign-key <signing-key.json>`
4. `nrea harden <release-dir> --output <hardened-dir> --adapter js-terser --target app.js --dry-run --profile hardened --sign-key <signing-key.json>`
5. `nrea verify <staged-dir> --require-signature --public-key <public-key>`
6. `nrea benchmark <staged-dir> --command "<self-test-command>" --json <benchmark.json>`
7. `nrea compare <release-dir> <staged-dir> --json <compare.json>`
