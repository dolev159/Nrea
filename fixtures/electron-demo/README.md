# Electron/ASAR demo fixture (synthetic)

A first-party, synthetic Electron-style release used to demonstrate the optional
NREA Electron/ASAR and Electron fuse audit adapters
(`integrations/electron/scan-asar.mjs`, `integrations/electron/scan-fuses.mjs`).

This fixture is **not** a real Electron application:

- No real Electron binary, runtime, or Electron npm dependency is included.
- `resources/app.asar` is a real ASAR archive built with `@electron/asar` (MIT)
  from `app-src/`.
- `resources/electron.exe` and `resources/electron-hardened.exe` are **not
  executables**: they are deterministic plain-ASCII test files that embed the
  official Electron fuse sentinel and a valid v1 fuse wire (default-insecure
  states and recommended hardened states). They start with a synthetic banner
  and contain no real Electron code.
- `main.js` and `renderer.js` are Electron-shaped JavaScript files that also run
  under plain Node so the fixture logic can be verified without Electron.
- Every "sensitive" value is a synthetic placeholder
  (`DEMO_ONLY_NOT_A_REAL_SECRET_0000`). Nothing here is a credential.

## Layout

```
fixtures/electron-demo/
  app-src/                         source tree packed into the archive
    main.js                        synthetic main-process entry
    renderer.js                    synthetic renderer helper
    package.json                   synthetic app manifest
    src/pricing.js                 synthetic client-side pricing/license rules
    src/legacy/LicenseValidator.java  accidentally shipped Java source
    app.js.map                     accidental source map with sourcesContent
    config/dev.json                dev config with placeholder marker
    config/local.env               .env-like file with placeholder values
    docs/dev-notes.md              internal developer notes
  resources/app.asar               committed real ASAR archive (deterministic)
  resources/electron.exe           synthetic fuse fixture, default-insecure states
  resources/electron-hardened.exe  synthetic fuse fixture, hardened states
  build-asar.ps1                   rebuilds resources/app.asar from app-src/
  build-fuses.mjs                  rebuilds/checks the synthetic fuse binaries
  test-fixture.mjs                 node:test suite for the fixture
```

## Build and test

From the repository root:

```powershell
npm ci --prefix tools/electron-asar
powershell -ExecutionPolicy Bypass -File fixtures/electron-demo/build-asar.ps1
node --test fixtures/electron-demo/test-fixture.mjs
```

`build-asar.ps1` is idempotent: packing the same `app-src/` produces the same
archive bytes (same SHA-256). `build-fuses.mjs` is deterministic too: it rebuilds
the two synthetic fuse binaries, and `--check` verifies the committed bytes
without writing. `test-fixture.mjs` fails if the committed `resources/app.asar`
or fuse binaries do not match a fresh rebuild, lists/extracts the archive to a
temp directory, checks that no local absolute paths were packed, runs the
extracted synthetic app logic with Node, verifies the fuse sentinel/wire bytes
and synthetic banners, and removes the temp directory.

## Audit it

```powershell
node fixtures/electron-demo/build-fuses.mjs --check
node integrations/electron/scan-asar.mjs fixtures/electron-demo --json benchmarks/raw/electron-demo/asar-scan.json
node integrations/electron/scan-fuses.mjs fixtures/electron-demo --json benchmarks/raw/electron-demo/fuse-scan.json --fail-on high
```

The adapters are experimental and optional; see `docs/electron-auditing.md`.

## Run Node tests outside the checkout (development)

For read-only checkouts, use the locked tool dependency in a temporary directory. The fixture,
ASAR wrapper and scan adapter use the same resolver. `NREA_ASAR_MODULE` accepts the trusted
package directory or its `lib/asar.js`. This setting loads executable JavaScript: never point it
at a release under inspection. A missing override fails instead of falling back. A module with no
matching package metadata reports `unknown` rather than borrowing another installation's version.

```sh
tools_dir=$(mktemp -d)
cp tools/electron-asar/package*.json "$tools_dir/"
npm ci --prefix "$tools_dir" --ignore-scripts --no-audit --no-fund
export NREA_ASAR_MODULE="$tools_dir/node_modules/@electron/asar"
node tools/electron-asar/asar-cli.mjs version
node --test fixtures/electron-demo/test-fixture.mjs integrations/electron/scan-asar.test.mjs
```

With no override, Node still looks under `tools/electron-asar`. The PowerShell build and e2e
scripts retain their local dependency-install step; this recipe covers direct Node commands.
