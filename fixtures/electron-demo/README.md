# Electron/ASAR demo fixture (synthetic)

A first-party, synthetic Electron-style release used to demonstrate the optional
NREA Electron/ASAR audit adapter (`integrations/electron/scan-asar.mjs`).

This fixture is **not** a real Electron application:

- No Electron binary, runtime, or npm dependency is included.
- `resources/app.asar` is a real ASAR archive built with `@electron/asar` (MIT)
  from `app-src/`.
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
  build-asar.ps1                   rebuilds resources/app.asar from app-src/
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
archive bytes (same SHA-256). `test-fixture.mjs` fails if the committed
`resources/app.asar` does not match a fresh rebuild, lists/extracts the archive
to a temp directory, checks that no local absolute paths were packed, runs the
extracted synthetic app logic with Node, and removes the temp directory.

## Audit it

```powershell
node integrations/electron/scan-asar.mjs fixtures/electron-demo --json benchmarks/raw/electron-demo/asar-scan.json
```

The adapter is experimental and optional; see `docs/electron-auditing.md`.
