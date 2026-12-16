# Unreal Engine demo fixture (synthetic)

A first-party, synthetic Unreal Engine style release used to demonstrate the optional NREA Unreal
release-audit adapter (`integrations/unreal/scan-unreal.mjs`).

This fixture is **not** a real Unreal Engine project:

- No Unreal Engine editor, runtime, UnrealPak binary, or npm dependency is included.
- `release/Game/Content/Paks/Game-Windows.pak` is a real Unreal pak version 8 (8B layout:
  uncompressed, unencrypted) built by `build-pak.mjs` (Node stdlib only) from `pak-src/`.
- `release/Game/Content/Paks/Game-Windows.utoc` + `Game-Windows.ucas` are a synthetic minimal
  Unreal IoStore container pair (header version 8, 4 synthetic chunks, compression method `Oodle`,
  unencrypted) built by `build-pak.mjs` (Node stdlib only). They are not produced by Unreal Engine.
- `release/Game/` is the synthetic packaged release tree: loose runtime files plus intentional
  packaging exposures.
- Every "sensitive" value is a synthetic placeholder (`DEMO_ONLY_NOT_A_REAL_SECRET_0000`).
  Nothing here is a credential, real binary, or real game asset.

## Layout

```text
fixtures/unreal-demo/
  pak-src/                         source tree packed into the .pak
    Content/Game/Maps/MainMenu.umap      synthetic runtime map placeholder
    Content/Game/Data/Pricing.json       synthetic runtime pricing data
    Config/DefaultGame.ini               runtime config (not flagged)
    Config/DefaultEditor.ini             accidental editor config (flagged)
    Config/local.env                     .env with synthetic marker (flagged)
    docs/dev-notes.md                    internal notes with marker (flagged)
    Source/Game/Pricing.cpp              accidental shipped source (flagged)
    Binaries/Win64/Game.pdb              accidental debug symbols (flagged)
  release/Game/                    synthetic packaged release tree
    Content/Paks/Game-Windows.pak   committed real synthetic .pak (deterministic)
    Content/Paks/Game-Windows.utoc  committed synthetic IoStore metadata (deterministic)
    Content/Paks/Game-Windows.ucas  committed synthetic IoStore chunk bytes (deterministic)
    Content/Data/Balance.json       clean runtime data
    Config/DefaultGame.ini          clean runtime config
    Config/DefaultEditor.ini        accidental editor config
    Config/local.env                .env with synthetic marker
    docs/dev-notes.md               internal notes with marker
    Source/Game/Inventory.cpp       accidental shipped source
    Binaries/Win64/Game.pdb         accidental debug symbols
    Binaries/Win64/Game.exe         synthetic executable placeholder (text, not a real exe)
    Saved/Logs/Game.log             accidental Saved/ log with marker
    Intermediate/Build/Win64/Game.pch  accidental Intermediate/Build artifact
    Game.uproject                   accidental project descriptor
  build-pak.mjs                    deterministic pak + IoStore builder / CLI
  test-fixture.mjs                 node:test suite for the fixture
```

## Build and test

From the repository root:

```powershell
node fixtures/unreal-demo/build-pak.mjs
node --test fixtures/unreal-demo/test-fixture.mjs
```

`build-pak.mjs` is idempotent: CRLF/CR text line endings are normalized to LF so packing the same
`pak-src/` produces identical archive bytes (same SHA-256) across checkouts, and the IoStore pair
is deterministic too. `test-fixture.mjs` fails if the committed `.pak`, `.utoc`, or `.ucas` does not
match a fresh rebuild, parses the pak index and `.utoc` header, checks the expected entries and clean
relative paths, verifies no local absolute paths were packed, and checks the adapter findings on the
release tree.

## Audit it

```powershell
node integrations/unreal/scan-unreal.mjs fixtures/unreal-demo/release/Game --json benchmarks/raw/unreal-demo/pak-scan.json
node integrations/unreal/scan-unreal.mjs fixtures/unreal-demo/release/Game/Content/Paks/Game-Windows.pak --fail-on high
node integrations/unreal/scan-unreal.mjs fixtures/unreal-demo/release/Game/Content/Paks/Game-Windows.utoc --fail-on high
```

The adapter is experimental and optional; see `docs/unreal-auditing.md`.
