# WASM release artifact (text-only view)

This directory is the text-only release artifact used for LLM functional-reconstruction
benchmarking. The shipped release (`fixtures/js-protect-demo-wasm/release/`) contains the
binary `app.wasm` plus `loader.js`; here `app.wasm` is replaced by `app.wat`, its disassembly
produced with `wasm2wat` (wabt).

Files:
- `app.wat` — WebAssembly text disassembly of `app.wasm`.
- `loader.js` — plain JavaScript loader that instantiates `app.wasm` and exposes the JS API.
- `package.json` — package metadata.

Exported WASM functions:
- `resultPtr() -> i32` — address in linear memory of the 5-field result buffer.
- `computeQuote(seats, tierIndex, annual, loyaltyMonths) -> i32` — writes five little-endian
  i32 fields at `resultPtr()` in this order: `seats`, `subtotalCents`, `discountCents`,
  `totalCents`, `discountBps`; returns `discountBps`.
- `isEntitled(tierIndex, featureIndex) -> i32` — returns 1 for entitled, 0 otherwise.
- `memory` — exported linear memory (1 page).

Loader API:
- `computeQuote(seats, tierIndex, annual, loyaltyMonths)` returns
  `{ seats, subtotalCents, discountCents, totalCents, discountBps }`.
- `isEntitled(tierIndex, featureIndex)` returns a boolean.

Indices: `tierIndex` 0 = starter, 1 = pro, 2 = enterprise.
`featureIndex` 0 = pricing.engine, 1 = audit.export, 2 = sso.saml, 3 = custom.contracts.
