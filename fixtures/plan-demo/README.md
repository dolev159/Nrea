# Protection planner demo inputs

`nrea plan` is demonstrated on existing first-party fixtures read-only. No new binary or
archive inputs are needed, and the planner never writes to the scanned artifact:

- `fixtures/javascript-demo/` — JavaScript release with source maps, shipped source, dev config,
  and internal notes.
- `fixtures/native-audit-demo/release/baseline/` — PE/ELF fixture binaries with debug sections,
  embedded debug references, and symbol tables.
- `fixtures/generic-release/` — mixed generic release (source map, dev config, source, sensitive
  asset, loose PDB, internal docs).
- `fixtures/python-demo/release/` — Python release with source, dev configs, secret pattern,
  docs, and bytecode.
- `fixtures/android-demo/release/` — synthetic APK scanned through
  `integrations/android/scan-apk.mjs` (adapter output accepted as planner input; includes
  `NREA-DEX-*` metadata findings).
- `fixtures/electron-demo/` — synthetic Electron release scanned through
  `integrations/electron/scan-fuses.mjs` (`NREA-EFUSE-*` findings; adapter output accepted as
  planner input).
- `fixtures/unreal-demo/release/Game/` — synthetic Unreal release with pak and IoStore
  `.utoc/.ucas` scanned through `integrations/unreal/scan-unreal.mjs` (`NREA-PAK-*` and
  `NREA-IOSTORE-*`).
- `fixtures/native-exports-demo/release/baseline/` — synthetic PE/ELF binaries with exported
  symbols (`NREA-NATIVE-006`/`007` Low advisories).
- `fixtures/architecture-demo/insecure/` — synthetic client source scanned through
  `integrations/architecture/scan-architecture.mjs` (`NREA-ARCHA-001..004`).
- `fixtures/asset-demo/` — asset inventory with a sensitive private asset (`NREA-ASSET-001`)
  used to show asset keyring/rotation guidance.

Measured scan reports, plans, and Markdown renderings are stored under
`benchmarks/raw/plan-demo/`. Exact commands, the schema, the platform matrix, and measured
results are documented in `docs/protection-planner.md`.

Malformed-input, absolute-path, secret-redaction, empty-findings, and determinism edge cases are
covered by tests in `crates/nrea-plan/src/lib.rs` and `crates/nrea-cli/tests/plan.rs`.
