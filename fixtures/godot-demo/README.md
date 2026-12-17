# Godot demo - synthetic PCK fixture for NREA

A first-party synthetic Godot-style release used to audit a real binary PCK
with the NREA pipeline. Everything inside is invented: the pricing rule, the
"leaked" design notes, the development configuration, and its demo marker are
synthetic. No real secrets, credentials, or personal paths exist here.

## What the fixture contains

- `release/game.pck` is committed and generated deterministically by
  `build-pck.mjs` in Godot pack format version 2 (Godot 4.x layout, magic
  `GDPC`).
- `format4/game.pck` is committed and generated deterministically by
  `build-pck-v4.mjs` in Godot pack format version 4 (Godot 4.7+ layout with
  directory offset and 16-byte aligned data; same synthetic entries). It is a
  synthetic fixture, not a real Godot export.
- Runtime entries inside `release/game.pck`: `res://project.binary`,
  `res://data/catalog.json`, `res://data/level_01.scn`, `res://assets/icon.svg`.
- Intentional synthetic exposures inside `release/game.pck`:
  - `res://scripts/PricingEngine.gd` -> `NREA-PCK-001` (High)
  - `res://project.godot` and `res://config/application-dev.cfg` ->
    `NREA-PCK-002` (High dev config)
  - `res://debug/game.pdb` and `res://debug/source.map` ->
    `NREA-PCK-002` (Medium debug/source map)
  - `res://docs/design-notes.md` -> `NREA-PCK-003` (Medium)
  - `res://config/application-dev.cfg` contains the invented marker
    `DEMO_ONLY_NOT_A_REAL_SECRET_0000` as a fake `api_key` value ->
    `NREA-PCK-004` (High, redacted evidence)
- Loose exposures in `release/` for `nrea protect` removal:
  - `release/scripts/legacy_export_tool.py` -> `NREA-SRC-001` (High)
  - `release/config/dev.json` -> `NREA-CFG-001` (High)
  - `release/docs/design-notes.md` -> `NREA-DOC-001` (Medium)

## Build and self-test

```powershell
node fixtures/godot-demo/build-pck.mjs
node fixtures/godot-demo/build-pck-v4.mjs
node fixtures/godot-demo/self-test.mjs
```

`build-pck.mjs` rewrites `release/game.pck` deterministically (same bytes and
SHA-256 on every run). `self-test.mjs` parses the PCK with a small independent
reader (no Godot runtime needed), verifies the runtime resource
`res://data/catalog.json` exists and reads correctly, verifies stored MD5
hashes, and prints `PASS 15/15 checks`.

`nrea protect` removes the loose source/config/docs from the staged release
but does not rewrite `game.pck`; the `NREA-PCK-*` findings remain and are
reported honestly. See `docs/godot-auditing.md`.
