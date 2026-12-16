# Tauri v2 synthetic fixture (experimental)

Deterministic, first-party synthetic fixture for the NREA Tauri v2 release-auditing adapter
(`integrations/tauri/scan-tauri.mjs`). No real Tauri CLI, Rust toolchain, Tauri runtime, or real
credentials/keys are used. Every value is a synthetic placeholder; hosts use the reserved
`.invalid` TLD.

## Layout

- `insecure/` — synthetic insecure Tauri v2 source/release tree:
  - `src-tauri/tauri.conf.json` (and a harmless `tauri.windows.conf.json` platform overlay) with
    `withGlobalTauri: true`, `csp: null`, `dangerousDisableAssetCspModification: true`,
    `assetProtocol.scope: ["**"]`, `devUrl`, `build.features: ["devtools"]`,
    `freezePrototype: false`, default `com.tauri.dev` identifier, updater without `pubkey` and
    with `dangerousInsecureTransportProtocol: true` plus an `http://` endpoint.
  - `src-tauri/capabilities/default.json` with `core:default`, `shell:allow-execute`,
    `fs:default`, `fs:allow-read-file` wildcard scope, `http:default`, wildcard window target and
    remote wildcard URLs.
  - shipped `Cargo.toml`, `Cargo.lock`, `src/main.rs`, `local.env`, and a synthetic placeholder
    key file `keys/updater-signing-key.placeholder` (lowercase demo-only PEM-style header, not a
    real key).
  - `frontend/` with built assets plus shipped `app.js.map` (with `sourcesContent`), `app.ts`,
    `config/dev.json`, `docs/dev-notes.md`, `internal/roadmap-internal.md`, and `debug/app.pdb`.
- `hardened/` — synthetic hardened Tauri v2 tree:
  - strict object CSP, `withGlobalTauri: false`, `freezePrototype: true`,
    `dangerousDisableAssetCspModification: false`, narrow asset protocol scope
    (`$APPCACHE/nrea-tauri-demo/**/*`), updater with a placeholder `pubkey` and HTTPS endpoint,
    unique identifier, no `devUrl`, no `devtools`.
  - `src-tauri/capabilities/main.json` with only `core:event:default`,
    `core:window:allow-close`, `core:window:allow-start-dragging`.
  - `frontend/` with only built `index.html`, `assets/app.js`, `assets/app.css` (no maps, no
    sources, no keys, no Cargo/Rust files).

## Expected results

| Fixture | Files | Configs | Capabilities | Findings (critical/high/medium/low/info) |
|---|---|---|---|---|
| `insecure/` | 18 | 2/2 | 1/1 | 35 (1 / 16 / 8 / 6 / 4) |
| `hardened/` | 5 | 1/1 | 1/1 | 0 (0 / 0 / 0 / 0 / 0) |

## Commands

```text
node --test fixtures/tauri-demo/test-fixture.mjs
node integrations/tauri/scan-tauri.mjs fixtures/tauri-demo/insecure --fail-on high
node integrations/tauri/scan-tauri.mjs fixtures/tauri-demo/hardened --fail-on high
powershell -ExecutionPolicy Bypass -File scripts/tauri-e2e.ps1
```

No `.env` files, real key extensions (`.key`/`.pem`), or uppercase PEM private-key headers are
committed: the fixture uses `local.env`, `.placeholder`, and a lowercase demo-only marker header
so the public-repo secret scanner does not mistake it for real key material.
