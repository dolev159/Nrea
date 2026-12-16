# Tauri v2 release auditing (experimental)

> **Status: Experimental.** `integrations/tauri/scan-tauri.mjs` is an optional Node 22+ standard-library
> adapter that was tested on the first-party synthetic fixture `fixtures/tauri-demo/` (insecure and
> hardened trees) and on temporary synthetic trees in its `node:test` suite. **No real Tauri CLI build,
> Rust toolchain, Tauri binary, updater signature verification, or Tauri runtime was tested**; the
> fixture is a synthetic source/release tree only. The Rust core scanner is unchanged by this work.

## 1. Why Tauri needs a release-auditing adapter

Tauri v2 applications pair a Rust core with a system WebView (WebView2, WebKitGTK, WKWebView). The
frontend is ordinary HTML/CSS/JavaScript served from the embedded assets or a dev server, and the
Rust side exposes commands to the frontend through the IPC layer, constrained by **capabilities** and
**permissions**. The official Tauri v2 documentation describes the security model:

- **Configuration** (`tauri.conf.json`, optional JSON5/TOML variants, platform-specific overlays):
  the `app`, `build`, `bundle`, `identifier` and `plugins` objects, including `app.withGlobalTauri`,
  `app.security.csp`, `app.security.assetProtocol`, `app.security.capabilities`,
  `app.security.freezePrototype`, `app.security.dangerousDisableAssetCspModification`,
  `build.devUrl`, `build.frontendDist`, `build.features`, and `bundle.createUpdaterArtifacts`.
- **CSP**: Tauri's CSP protection is only enabled when configured; Tauri injects hashes/nonces for
  bundled scripts and styles at compile time unless `dangerousDisableAssetCspModification` disables
  that hardening. The docs warn against `unsafe-eval`, `unsafe-inline`, remote scripts, and wildcard
  sources.
- **Capabilities and permissions**: capability files under `src-tauri/capabilities/` (JSON or TOML)
  or inline `app.security.capabilities` entries grant permissions to specific windows/webviews.
  By default, all capability files in `capabilities/` are enabled unless `capabilities` is set
  explicitly. Capabilities can also grant IPC permissions to `remote.urls`, and Tauri docs warn
  explicitly about the security implications of remote sources.
- **Asset protocol scope**: `app.security.assetProtocol.scope` accepts an `FsScope` (array or object
  with `allow`/`deny`/`requireLiteralLeadingDot`). The official asset-protocol page calls `**`,
  `**/*`, `$HOME/**/*` and `requireLiteralLeadingDot: false` highly permissive and recommends narrow
  app-owned directories.
- **Updater**: the updater plugin requires `plugins.updater.pubkey` (public key content, not a path),
  HTTPS endpoints, and signatures (the docs say signatures cannot be disabled). The config option
  `dangerousInsecureTransportProtocol: true` allows non-HTTPS endpoints and is explicitly dangerous.
  `bundle.createUpdaterArtifacts` controls generation of updater bundles and `.sig` files.
- **Devtools**: window `devtools` works in debug builds and requires the `devtools` Cargo feature to
  be enabled in release builds; `build.features` is passed to cargo commands.
- **What ships to users**: everything in `frontendDist`/bundle resources, plus any loose files placed
  in the release tree, is readable by anyone. Source maps with `sourcesContent`, TypeScript/Vue/Svelte
  sources, dev configs, `.env`-like files, internal docs, Rust sources, Cargo manifests, debug symbols,
  and accidentally shipped signing keys are all direct exposure. Secrets and authoritative business
  logic (pricing, licensing, entitlements) belong on a trusted server, not in the WebView or frontend
  bundle.

### Official references (accessed 2026-12-16 UTC)

- Configuration reference (fields, defaults, CSP, capabilities, assetProtocol, updater, devtools):
  <https://v2.tauri.app/reference/config/>
- Configuration files and platform-specific merge (JSON Merge Patch RFC 7396):
  <https://v2.tauri.app/develop/configuration-files/>
- Content Security Policy: <https://v2.tauri.app/security/csp/>
- Capabilities: <https://v2.tauri.app/security/capabilities/>
- Permissions: <https://v2.tauri.app/security/permissions/>
- Core permissions (`core:default` contents): <https://v2.tauri.app/reference/acl/core-permissions/>
- Asset protocol scope: <https://v2.tauri.app/security/asset-protocol/>
- Updater plugin (signing, `pubkey`, `endpoints`, `dangerousInsecureTransportProtocol`):
  <https://v2.tauri.app/plugin/updater/>
- Application lifecycle threats (dev server, build/distribution/runtime threats):
  <https://v2.tauri.app/security/lifecycle/>
- Tauri security overview: <https://v2.tauri.app/security/>

## 2. Adapter

`integrations/tauri/scan-tauri.mjs` is a read-only Node 22+ adapter (standard library only; no npm
dependencies). It accepts a release/source directory or a single config file and:

1. Walks the tree bounded (skips `.git`, `node_modules`, symlinks; sorted for deterministic output).
2. Detects Tauri config files (`tauri.conf.json`, `tauri.conf.json5`, `Tauri.toml`, platform-specific
   `tauri.{linux,windows,macos,android,ios}.conf.json` / `tauri.{platform}.toml`) and capability
   files under `capabilities/`.
3. Parses JSON configs/capabilities bounded and fail-closed. Configuration parsing is capped by
   config count (`--max-configs`) and aggregate parsed bytes (`--max-total-config-bytes`) as well as
   per-file bytes (`--max-config-bytes`); skipped configurations produce a high fail-closed
   `NREA-TAURI-016` finding, counters and a note (never silently clean), and only base config values
   are retained for platform overlay merging. Platform-specific JSON overlays are merged with their
   sibling `tauri.conf.json` using RFC 7396 JSON Merge Patch and only overlay-introduced findings are
   reported. JSON5 and TOML files are detected but not parsed: they produce a medium
   `NREA-TAURI-017`/`NREA-TAURI-036` finding and a note (never silently clean).
4. Applies configuration, capability and shipped-exposure rules (table below).
5. Extracts text-like files **in memory only** within limits and scans for credential/private-key
   patterns and the synthetic fixture marker. Matched values are redacted and never written to the
   report or stdout.
6. Emits an NREA-style JSON report with `schema_version`, `tool`, `generated_utc`, `experimental`,
   `root_label` (basename only), `target_kind`, `layout`, `limits`, file/byte/text counters,
   `configs`, `capabilities`, `findings`, `summary`, and `notes`. Paths are relative forward-slash
   labels with drive prefixes, traversal segments, control characters and colons stripped/replaced.
   No execution, no extraction, no network access.

### CLI and report

```text
node integrations/tauri/scan-tauri.mjs <release-dir|config-file> [options]

  --json <file>                    Write the JSON report to this path
  --fail-on <level>                info | low | medium | high | critical | none (default: high)
  --max-files <n>                  default 5000
  --max-search-depth <n>           default 8
  --max-config-bytes <n>           default 262144 (256 KiB per config/capability JSON)
  --max-configs <n>                default 64 (Tauri configuration files parsed)
  --max-total-config-bytes <n>     default 1048576 (1 MiB aggregate config JSON parsed per target)
  --max-capabilities <n>           default 64
  --max-text-files <n>             default 300
  --max-text-bytes <n>             default 524288 (512 KiB per text file)
  --max-total-text-bytes <n>       default 4194304 (4 MiB per target)
```

Exit codes: `0` pass, `1` findings at or above `--fail-on`, `2` usage or IO error. The report's
`root_label` is a sanitized basename; finding paths are relative and never include absolute local
paths. The CLI prints the report basename, not its full path.

### Rule table

Configuration rules (path is the config file):

| Rule | Severity | Trigger |
|---|---|---|
| `NREA-TAURI-001` | high | `app.withGlobalTauri: true` (injects Tauri API on `window.__TAURI__`) |
| `NREA-TAURI-002` | high | `app.security.csp` missing, `null`, empty, or invalid type |
| `NREA-TAURI-003` | high | CSP contains `'unsafe-eval'` |
| `NREA-TAURI-004` | medium | CSP contains `'unsafe-inline'` |
| `NREA-TAURI-005` | medium | CSP source contains a wildcard (`*`, `https://*`, `https://*.example`) |
| `NREA-TAURI-006` | high / medium | `dangerousDisableAssetCspModification: true` (high) or non-empty directive array (medium) |
| `NREA-TAURI-007` | high / medium | `assetProtocol.enable: true` with broad wildcard scope (`**`, `**/*`, `*/**`, `*`, `$HOME/**/*`, drive-wide; high) or `requireLiteralLeadingDot: false` with allow entries (medium) |
| `NREA-TAURI-008` | high | Updater configured (`plugins.updater` / `createUpdaterArtifacts`) without non-empty `plugins.updater.pubkey` |
| `NREA-TAURI-009` | high | `plugins.updater.dangerousInsecureTransportProtocol: true` |
| `NREA-TAURI-010` | medium | Updater `endpoints` contains an `http://` URL |
| `NREA-TAURI-011` | medium | `build.features` includes the `devtools` feature |
| `NREA-TAURI-012` | low | `app.windows[].devtools: true` explicitly set (advisory; effective in release only with the devtools feature) |
| `NREA-TAURI-013` | low | `build.devUrl` present (advisory; host/scheme only reported, URL value not echoed) |
| `NREA-TAURI-014` | low | `app.security.freezePrototype` is not `true` (prototype-pollution hardening disabled) |
| `NREA-TAURI-015` | low | Identifier is default `com.tauri.dev` or missing/invalid reverse-domain format |
| `NREA-TAURI-016` | high | Config JSON unreadable, malformed, non-object, exceeds `--max-config-bytes`, or skipped because `--max-configs`/`--max-total-config-bytes` was reached (fail-closed) |
| `NREA-TAURI-017` | medium | Config is JSON5/TOML (detected, not parsed by this adapter; fail-closed note) |
| `NREA-TAURI-018` | low | `build.frontendDist` is a remote `http(s)://` URL (advisory; host/scheme only) |

Capability rules (path is the capability file or config file for inline capabilities):

| Rule | Severity | Trigger |
|---|---|---|
| `NREA-TAURI-030` | high | `shell:default`, `shell:allow-execute`, or `shell:allow-spawn` granted |
| `NREA-TAURI-031` | high | `fs:*` permission with broad wildcard scope path in `allow`/`deny` |
| `NREA-TAURI-032` | high / medium | `remote.urls` allows plain `http://`, bare `*`/wildcard host (high), or `https://*.domain` subdomain wildcard (medium) |
| `NREA-TAURI-033` | low | `core:default` included (broad default core API set) |
| `NREA-TAURI-034` | medium | `fs:default`, `http:default`, `updater:default`, or `process:default` included |
| `NREA-TAURI-035` | low | Capability `windows` or `webviews` uses `"*"` |
| `NREA-TAURI-036` | medium | Capability file is TOML/JSON5 (detected, not parsed; fail-closed note) |
| `NREA-TAURI-037` | high | Capability JSON unreadable/malformed, missing permissions array, or exceeds `--max-config-bytes` (fail-closed) |

Shipped exposure rules (path is the offending file):

| Rule | Severity | Trigger |
|---|---|---|
| `NREA-TAURI-040` | high / medium | `.map` source map; high when JSON contains non-empty `sourcesContent`, otherwise medium |
| `NREA-TAURI-041` | high | Shipped frontend source: `.ts`, `.tsx`, `.jsx`, `.vue`, `.svelte` |
| `NREA-TAURI-042` | high | Dev config or env-like file: `.env`, `*.env`, `.env.*`, `*dev*.json`/`development.json`/etc. |
| `NREA-TAURI-043` | medium | Internal docs: `dev-notes.md`, `design-notes.md`, `*-internal.md`, or anything under `internal/` |
| `NREA-TAURI-044` | high | Shipped Rust source (`.rs`) |
| `NREA-TAURI-045` | medium | Shipped `Cargo.toml` or `Cargo.lock` |
| `NREA-TAURI-046` | medium | Debug symbols: `.pdb`, `.debug`, `.dbg`, `.sym`, `.dSYM` path |
| `NREA-TAURI-047` | critical | PEM private-key header in text (case-insensitive; value redacted) |
| `NREA-TAURI-048` | critical | Cloud access-key pattern (`AKIA`/`ASIA` + 16) in text (value redacted) |
| `NREA-TAURI-049` | high | Quoted secret-like assignment or unquoted `.env`-style `*SECRET*`/`*PASSWORD*`/`*TOKEN*`/`*PRIVATE_KEY*` assignment (value redacted) |
| `NREA-TAURI-050` | high | Key material filename: `.key`, `.pem`, `.p12`, `.pfx`, `.jks`, `.keystore`, `id_rsa`/`id_ed25519`/`id_ecdsa`, or `updater/signing/private/secret` + `key` in the name (content not echoed) |
| `NREA-TAURI-060` | info | Synthetic fixture placeholder marker `DEMO_ONLY_NOT_A_REAL_SECRET_####` / `..._KEY_####` detected (value redacted; fixture verification only) |

`NREA-TAURI-060` proves bounded text extraction ran on the fixture; it is informational and never
causes a gate failure at the default threshold. Rule-number gaps are intentional.

### Bounds and fail-closed behavior

- Files: at most `--max-files` (5000) files are audited; additional files are not inspected and a note
  records truncation. `.git`, `node_modules`, and symlinks are skipped with notes.
- Config/capabilities: read fully only up to `--max-config-bytes` (256 KiB each), JSON only.
  Configuration parsing also stops at `--max-configs` (64 config files) and
  `--max-total-config-bytes` (1 MiB of successfully parsed config JSON per target); skipped configs
  are reported with a high fail-closed `NREA-TAURI-016` finding, `configs_truncated: true`,
  `configs_skipped_limit`/`configs_skipped_byte_budget` counters, and a note. Only sibling base config
  values needed for overlay merging are retained in memory during the scan. Malformed, unreadable,
  oversized, or non-object files produce high `NREA-TAURI-016`/`037` findings and notes; they are
  never treated as clean. JSON5/TOML produce medium findings and notes.
- Text: at most `--max-text-files` (300) files, `--max-text-bytes` (512 KiB) per file, and
  `--max-total-text-bytes` (4 MiB) per target. Files exceeding size are skipped before reading; files
  with NUL bytes in the first 8 KiB are skipped as binary; read errors are counted. Skips are recorded
  in `text` counters and a note; a source map skipped by limits stays at medium severity.
- No extraction, execution, or network access. Nothing is written except the optional `--json` report.

## 3. Synthetic fixture

`fixtures/tauri-demo/` contains deterministic first-party synthetic trees (small text files only):

- `insecure/` — `src-tauri/tauri.conf.json` + `tauri.windows.conf.json` overlay, an over-broad
  `capabilities/default.json`, `Cargo.toml`/`Cargo.lock`, `src/main.rs`, `local.env`, a synthetic
  placeholder key file (`keys/updater-signing-key.placeholder` with a lowercase demo-only header),
  and `frontend/` with built assets plus `app.js.map` (embedded `sourcesContent`), `app.ts`,
  `config/dev.json`, `docs/dev-notes.md`, `internal/roadmap-internal.md`, and `debug/app.pdb`.
- `hardened/` — strict object CSP, `withGlobalTauri: false`, `freezePrototype: true`,
  `dangerousDisableAssetCspModification: false`, narrow asset protocol scope
  (`$APPCACHE/nrea-tauri-demo/**/*`), updater with placeholder `pubkey` and HTTPS endpoint, unique
  identifier, no `devUrl`, no `devtools`, minimal capability (`core:event:default`,
  `core:window:allow-close`, `core:window:allow-start-dragging`), and only built frontend assets
  (`index.html`, `assets/app.js`, `assets/app.css`).

No real credentials, keys, or `.invalid` hosts are contacted. The fixture avoids `.env` filenames,
`.key`/`.pem` extensions, and uppercase PEM headers so the public-repo secret scanner does not mistake
it for real key material; the synthetic placeholder key file uses a lowercase demo-only header that
the adapter detects case-insensitively and redacts.

## 4. Measured fixture results (MEASURED)

Measured on 2026-12-16 UTC with Node v24.14.1 on Windows, using the existing
`target/release/nrea.exe` (core scan reports tool version 0.5.0). No real Tauri CLI build, Rust
toolchain, binary, updater signing, or Tauri runtime was used. Evidence:
`benchmarks/raw/tauri-demo/` (12 files) and `benchmarks/results/tauri-demo-dashboard.html`.

| Fixture | Files | Bytes | Configs parsed | Capabilities parsed | Text files scanned | Text bytes scanned |
|---|---|---|---|---|---|---|
| `fixtures/tauri-demo/insecure` | 18 | 5808 | 2/2 | 1/1 | 16 | 5565 |
| `fixtures/tauri-demo/hardened` | 5 | 2527 | 1/1 | 1/1 | 5 | 2527 |

Adapter findings (`--fail-on high`):

| Fixture | Total | Critical | High | Medium | Low | Info | Exit code |
|---|---|---|---|---|---|---|---|
| insecure | 35 | 1 | 16 | 8 | 6 | 4 | 1 |
| hardened | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

Insecure fixture findings by rule (count): `001` 1, `002` 1, `006` 1, `007` 1, `008` 1, `009` 1,
`010` 1, `011` 1, `012` 1, `013` 1, `014` 1, `015` 1, `030` 1, `031` 1, `032` 1, `033` 1, `034` 1,
`035` 1, `040` 1, `041` 1, `042` 2, `043` 2, `044` 1, `045` 2, `046` 1, `047` 1, `049` 1, `050` 1,
`060` 4. The platform overlay `tauri.windows.conf.json` was merged with the base config and introduced
no additional findings.

Core scanner (`nrea scan`, standard profile) on temporary copies of the fixture trees (copies removed
after the run):

| Fixture copy | Files | Bytes | Findings | Critical | High | Medium | Low | Exit code |
|---|---|---|---|---|---|---|---|---|
| insecure copy | 18 | 5808 | 10 | 0 | 5 | 3 | 2 | 1 |
| hardened copy | 5 | 2527 | 1 | 0 | 0 | 0 | 1 | 0 |

Core insecure findings by rule: `NREA-MAP-001` 1, `NREA-SRC-001` 2, `NREA-CFG-001` 2, `NREA-DBG-001`
1, `NREA-DOC-001` 2, `NREA-INT-001` 1, `NREA-ARCH-001` 1. Core hardened findings: `NREA-INT-001` 1
(low: no NREA integrity manifest in the synthetic fixture). Core scan results are complementary: the
core scanner covers generic shipped artifacts while the Tauri adapter adds Tauri config/capability
checks and keys/capability analysis.

Tests: fixture self-test `6/6` pass (`fixtures/tauri-demo/test-fixture.mjs`); adapter suite `17/17`
pass (`integrations/tauri/scan-tauri.test.mjs`). Evidence hygiene verified no local drive/user/temp/
repo absolute paths and no secret placeholder values in the 12 evidence files.

## 5. Honest limitations

- **Static heuristic/config checks only.** The adapter reads Tauri config/capability JSON and loose
  files; it does not compile, run, instrument, or dynamically verify a Tauri app. A clean report means
  no configured advisory or known shipped-file pattern matched, not that the app is secure.
- **No binary inspection or embedded-asset extraction.** Tauri embeds `frontendDist` assets into the
  compiled binary when a local path is configured; this adapter does not parse compiled Tauri/Rust
  binaries or extract embedded frontend assets. It audits source/config trees and loose release trees
  (for example an unpacked `frontendDist`/resources directory). For compiled release artifacts, pair
  it with core `nrea scan` and platform binary checks.
- **No updater signature verification.** The adapter checks config presence/shape (`pubkey`, HTTPS,
  `dangerousInsecureTransportProtocol`) only; it does not verify `.sig` files, key ownership, endpoint
  TLS, or the update manifest. Missing `pubkey` detection is a configuration check, not proof that
  updates are signed correctly.
- **No binary rewriting/hardening.** NREA does not modify Tauri binaries, inject protections, or
  provide DRM. It reports findings for the developer to fix in source and build configuration.
- **JSON only for configs/capabilities.** JSON5 (`tauri.conf.json5`) and TOML (`Tauri.toml`,
  capabilities `.toml`) are detected and flagged as uninspected (medium + note), not parsed.
- **Platform overlays.** Overlays are merged with sibling `tauri.conf.json` via RFC 7396 and only
  new/changed findings are reported; base-config findings remain reported even if an overlay would
  mitigate them on one platform. Overlays without a sibling base config are analyzed standalone.
- **Single-file target.** Scanning a single config file does not scan sibling capability files.
- **Bounds.** Files, configs and text above limits are skipped and noted (config truncation is also a
  high fail-closed finding); a hostile or huge tree may be partially inspected. Text scanning uses
  fixed patterns and can miss encoded/obfuscated secrets.
- **The Tauri WebView still exposes frontend code.** HTML/CSS/JavaScript shipped to the WebView is
  always readable and modifiable by users. Obfuscation/minification is not protection. Keep secrets,
  signing keys, and authoritative logic (pricing, licensing, entitlements) on a trusted server, and
  enforce authorization server-side.
- **No runtime/OS hardening verification.** OS code signing/notarization, installer signing, WebView2/
  WebKitGTK update policy, and Rust-side command validation are out of scope; Tauri's own docs note
  that capabilities do not protect against insecure Rust code or overly lax scopes.

### Recommendations for Tauri v2 releases

- Set `app.withGlobalTauri: false`; import only the specific `@tauri-apps/api` modules needed.
- Configure a strict `app.security.csp` (avoid `'unsafe-eval'`, `'unsafe-inline'`, wildcards, and
  remote scripts); keep `dangerousDisableAssetCspModification: false`.
- Enable `app.security.freezePrototype: true` (test frontend libraries first).
- Keep capabilities minimal and window-specific: avoid `core:default`/plugin `:default` sets when
  granular permissions suffice, never grant `shell:allow-execute`/`shell:allow-spawn` or wildcard
  `fs` scopes without a strong reason, and avoid `remote.urls` (especially plain HTTP or wildcards).
- Disable the asset protocol if unused; otherwise scope it to app-owned directories such as
  `$APPCACHE/<app>/**/*` with `deny` rules and keep `requireLiteralLeadingDot` at its default.
- Updater: keep `plugins.updater.pubkey` set to the public key content, use HTTPS endpoints only,
  never set `dangerousInsecureTransportProtocol`, keep `TAURI_SIGNING_PRIVATE_KEY` in CI secrets
  (not `.env` files or the repo), and never ship private keys.
- Release build hygiene: no `devUrl`, no `devtools` feature/window flag in release, no source maps,
  no TypeScript/Vue/Svelte sources, no dev configs/`.env` files, no internal docs, no Rust sources or
  Cargo manifests, no `.pdb`/`.debug`/`.dSYM` files, and no keys in `frontendDist` or bundle resources.
- Rust/native hardening: validate all IPC command inputs and authorization in Rust, minimize plugin
  permissions, sign installers/binaries and updater artifacts, keep Tauri/Rust/WebView dependencies
  patched, and prefer reproducible builds.

## 6. Reproduction

From the repository root (Windows PowerShell):

```text
node --test fixtures/tauri-demo/test-fixture.mjs
node --test integrations/tauri/scan-tauri.test.mjs
node integrations/tauri/scan-tauri.mjs fixtures/tauri-demo/insecure --fail-on high
node integrations/tauri/scan-tauri.mjs fixtures/tauri-demo/hardened --json benchmarks/raw/tauri-demo/adapter-scan-hardened.json --fail-on high
powershell -ExecutionPolicy Bypass -File scripts/tauri-e2e.ps1
```

`scripts/tauri-e2e.ps1` runs both test suites, scans the insecure and hardened fixtures with the
adapter, copies both fixture trees to a temporary directory, runs `nrea scan` on the copies, generates
`benchmarks/results/tauri-demo-dashboard.html` with `nrea report`, removes the temporary copies, and
checks the raw evidence for local absolute paths and secret placeholder values.

### Evidence files

- `benchmarks/raw/tauri-demo/adapter-scan-insecure.json`, `adapter-scan-hardened.json` — adapter reports
- `benchmarks/raw/tauri-demo/adapter-scan-insecure-output.txt`, `adapter-scan-hardened-output.txt`
- `benchmarks/raw/tauri-demo/core-adapter-scan-insecure.json`, `core-adapter-scan-hardened.json` — core `nrea scan`
- `benchmarks/raw/tauri-demo/core-scan-insecure-output.txt`, `core-scan-hardened-output.txt`
- `benchmarks/raw/tauri-demo/fixture-test.txt`, `adapter-test.txt` — `node:test` outputs
- `benchmarks/raw/tauri-demo/summary.json` — `MEASURED` summary
- `benchmarks/results/tauri-demo-dashboard.html` — `nrea report` dashboard plus Tauri section
