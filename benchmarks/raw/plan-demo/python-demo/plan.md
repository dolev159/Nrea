# NREA protection plan

- Plan ID: `64bf335b55326fdd1e9becae815ae99ca32dd573663ba6a6befc0f7be8b6e4cb`
- Source artifact: `release` (scan report profile `standard`, schema `1.0`)
- Planning policy: `standard` — Balanced: staged removal/archival with nrea protect, hardening guidance, server-side isolation, manifest verification, and functional benchmark.
- Platform: `python` (detected `python`, source `auto`; signals: `path:ext:.py`, `path:marker:python`)
- Risk level: **high**
- Planner: `nrea-plan 0.5.0` (advisory only; nothing is executed or modified)

## Summary

Findings: 9 (critical 0, high 7, medium 1, low 1, info 0)
Actions: 14 (P0 7, P1 4, P2 3, P3 0; automated by NREA: 10)

### Findings by rule

| Rule | Count |
| --- | ---: |
| `NREA-CFG-001` | 3 |
| `NREA-DOC-001` | 1 |
| `NREA-INT-001` | 1 |
| `NREA-SEC-004` | 1 |
| `NREA-SRC-001` | 3 |

### Actions by category

| Category | Count |
| --- | ---: |
| `remove` | 7 |
| `build-config` | 1 |
| `server-isolation` | 1 |
| `verify` | 2 |
| `benchmark` | 1 |
| `manual-review` | 2 |

## Actions

### P0 — remove — Remove development configuration from the release (`ACT-6b25ec00811a`)

- Targets: `.env`
- Rules: `NREA-CFG-001`
- Reversible: yes; automated by NREA: yes
- Rationale: Ship only production configuration with no secrets or internal endpoints. nrea protect removes dev config files from a staged copy.
- Command: `nrea protect <release-dir> --output <staged-dir> --dry-run --profile standard`

### P0 — remove — Remove development configuration from the release (`ACT-e09cd9e0b4e0`)

- Targets: `config/dev.json`
- Rules: `NREA-CFG-001`
- Reversible: yes; automated by NREA: yes
- Rationale: Ship only production configuration with no secrets or internal endpoints. nrea protect removes dev config files from a staged copy.
- Command: `nrea protect <release-dir> --output <staged-dir> --dry-run --profile standard`

### P0 — remove — Remove development configuration from the release (`ACT-ded8f466ec82`)

- Targets: `config/local.env`
- Rules: `NREA-CFG-001`
- Reversible: yes; automated by NREA: yes
- Rationale: Ship only production configuration with no secrets or internal endpoints. nrea protect removes dev config files from a staged copy.
- Command: `nrea protect <release-dir> --output <staged-dir> --dry-run --profile standard`

### P0 — remove — Remove shipped source files from the release (`ACT-c719b3958d0d`)

- Targets: `app.py`
- Rules: `NREA-SRC-001`
- Reversible: yes; automated by NREA: yes
- Rationale: Keep source in the private repository and ship only compiled/minified runtime artifacts. nrea protect removes source files from a staged copy; the original release directory is never modified.
- Command: `nrea protect <release-dir> --output <staged-dir> --dry-run --profile standard`

### P0 — remove — Remove shipped source files from the release (`ACT-64cafe5dc8a4`)

- Targets: `src/pricing_engine.py`
- Rules: `NREA-SRC-001`
- Reversible: yes; automated by NREA: yes
- Rationale: Keep source in the private repository and ship only compiled/minified runtime artifacts. nrea protect removes source files from a staged copy; the original release directory is never modified.
- Command: `nrea protect <release-dir> --output <staged-dir> --dry-run --profile standard`

### P0 — remove — Remove shipped source files from the release (`ACT-120a6e24a180`)

- Targets: `tests/test_pricing.py`
- Rules: `NREA-SRC-001`
- Reversible: yes; automated by NREA: yes
- Rationale: Keep source in the private repository and ship only compiled/minified runtime artifacts. nrea protect removes source files from a staged copy; the original release directory is never modified.
- Command: `nrea protect <release-dir> --output <staged-dir> --dry-run --profile standard`

### P0 — manual-review — Rotate exposed secret material and remove it from the release (`ACT-441b6775f995`)

- Targets: `.env`
- Rules: `NREA-SEC-004`
- Reversible: no; automated by NREA: no
- Rationale: Treat this value as compromised: rotate/revoke it immediately, remove the file or value from the release, and load secrets server-side at runtime. nrea protect can remove the file from a staged copy but cannot revoke a leaked credential.

### P1 — remove — Remove internal documentation from the release (`ACT-de7f0c84200c`)

- Targets: `docs/design-notes.md`
- Rules: `NREA-DOC-001`
- Reversible: yes; automated by NREA: yes
- Rationale: Internal design/developer notes reveal business rules to human and AI analysts; keep them in the private repository. nrea protect removes internal docs from a staged copy.
- Command: `nrea protect <release-dir> --output <staged-dir> --dry-run --profile standard`

### P1 — build-config — Ship a minimal Python release without sources, tests, dev configs, or docs (`ACT-3dab42013115`)

- Targets: `.`, `.env`, `app.py`, `config/dev.json`, `config/local.env`, `docs/design-notes.md`, `src/pricing_engine.py`, `tests/test_pricing.py`
- Rules: `NREA-CFG-001`, `NREA-DOC-001`, `NREA-INT-001`, `NREA-SEC-004`, `NREA-SRC-001`
- Reversible: yes; automated by NREA: no
- Rationale: Exclude .py sources, tests, dev configs, internal docs, and build metadata; .pyc bytecode is decompilable and retains identifiers and source paths, so keep authoritative logic server-side. nrea protect removes loose source/config/doc files from staged copies.

### P1 — server-isolation — Move secrets out of the client and rotate exposed values (`ACT-8a67be6b99af`)

- Targets: `.env`
- Rules: `NREA-SEC-004`
- Reversible: no; automated by NREA: no
- Rationale: Remove secret values from client artifacts, inject secrets server-side at runtime, and rotate every exposed credential. nrea protect can remove files from a staged copy but cannot revoke a leaked secret.

### P1 — verify — Verify staged release manifest and signatures (`ACT-2415f36dff4a`)

- Targets: `nrea-manifest.json`
- Rules: (none)
- Reversible: yes; automated by NREA: yes
- Rationale: Verify file hashes, missing/unexpected files, and signature trust on the staged output after protection. Supply a trusted --public-key to establish signature trust; validity alone is not trust.
- Command: `nrea verify <staged-dir>`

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

### P2 — manual-review — Scan the Python release with the Python adapter after each build (`ACT-28cc74904a4d`)

- Targets: `.`, `.env`, `app.py`, `config/dev.json`, `config/local.env`, `docs/design-notes.md`, `src/pricing_engine.py`, `tests/test_pricing.py`
- Rules: `NREA-CFG-001`, `NREA-DOC-001`, `NREA-INT-001`, `NREA-SEC-004`, `NREA-SRC-001`
- Reversible: yes; automated by NREA: no
- Rationale: The Python adapter (experimental) inspects bounded .pyc headers and strings read-only without executing or disassembling code. Re-run the adapter after every build.
- Command: `node integrations/python/scan-python.mjs <release-dir> --json <python-scan.json>`

## Capabilities

- **Built-in exposure scanner (nrea scan)** (`supported`): Produced the input findings. The planner only reads the scan report.
- **Staged protection (nrea protect)** (`supported`): Copies runtime files to a new output, removes/archives exposure files, writes a deterministic SHA-256 manifest, and never modifies the source artifact.
- **JavaScript hardening (nrea harden js-terser / js-obfuscator)** (`supported`): Transforms JS runtime bundles in a staged copy using external Terser or javascript-obfuscator; requires the tool on PATH or --tool-dir. Raises reconstruction effort only.
- **.NET hardening (nrea harden dotnet-obfuscar)** (`supported`): Transforms managed assemblies in a staged copy using external Obfuscar; requires Obfuscar on PATH or --tool-dir. Incompatible with single-file publish.
- **Deterministic manifest, Ed25519 signing, and verification** (`supported`): nrea protect writes and optionally signs nrea-manifest.json; nrea verify checks file hashes and signature validity, with trust only when a trusted public key is supplied.
- **Functional compatibility and benchmark (nrea benchmark)** (`supported`): Runs a caller-provided smoke-test command and measures size, timing, and peak memory on the staged output.
- **Asset encryption at rest and key rotation (nrea assets)** (`supported`): nrea assets keygen/encrypt/decrypt/rotate use AES-256-GCM chunked streaming, keyring decryption (--keyring, up to 64 keys), and copy-then-swap re-encryption without a plaintext temporary file; nrea assets manifest/verify cover asset integrity and optional Ed25519 signatures. At-rest protection only: decrypted client assets remain extractable at runtime, and rotation does not revoke the old key.
- **Server-side isolation guidance** (`supported`): Reference demo and docs in fixtures/server-isolation-demo/ and docs/server-isolation.md; moving logic or secrets to a server is a product/architecture change not automated by NREA.
- **Python release auditing** (`experimental`): Python adapter integrations/python/scan-python.mjs; synthetic fixture, read-only, no package rewriting.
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
- Python bytecode is not secrecy and can be decompiled; NREA does not rewrite Python packages.

## Next commands

1. `nrea protect <release-dir> --output <staged-dir> --dry-run --profile standard`
2. `nrea protect <release-dir> --output <staged-dir> --profile standard`
3. `node integrations/python/scan-python.mjs <release-dir> --json <python-scan.json>`
4. `nrea verify <staged-dir>`
5. `nrea benchmark <staged-dir> --command "<self-test-command>" --json <benchmark.json>`
6. `nrea compare <release-dir> <staged-dir> --json <compare.json>`
