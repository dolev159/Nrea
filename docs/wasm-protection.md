# WebAssembly-protected release fixture (`fixtures/js-protect-demo-wasm`)

This document describes a first-party synthetic pricing/entitlement fixture shipped as a
WebAssembly-protected release, the plain JavaScript baseline it is compared against, the
measured compatibility/size/runtime/memory results, and the Nexus Auto functional-reconstruction
benchmark. All logic and data are invented test material.

The recorded LLM runs were made through the owner-authorized Fireworks Nexus Auto allowance
(3 runs per variant, max_tokens 16384, total reported cost $0.033805); raw answers and costs are
in `benchmarks/raw/js-protect-demo-wasm/llm-reconstruct-*.json`.

## Built-in metadata check

**Development, experimental.** Run `nrea scan ./release --json scan.json` on a directory containing core WebAssembly modules. The scanner inspects files ending in `.wasm` (case insensitive). It does not load a runtime, follow references, read custom section contents beyond the section name or modify binaries. The normal release inventory still hashes files.

| Rule | Severity | Custom section name | Recommended action |
| --- | --- | --- | --- |
| NREA-WASM-001 | Low | `name` | Decide whether public diagnostics justify shipping symbol names. |
| NREA-WASM-002 | Medium | `.debug_*` or `.zdebug_*` | Keep the symbolized build privately for debugging. |
| NREA-WASM-003 | Medium | `sourceMappingURL` or `external_debug_info` | Check the production compiler settings and restrict access to sidecars. |

A finding counts matching sections per file, not functions, URLs or leaked source bytes. Even empty matching sections count. The payload may be invalid or point to a private file. The reader does not expose the actual custom names or referenced locations in its findings. It checks core version 1 framing, standard section order, length bounds and UTF-8 names. It does **not** validate instructions, standard payloads, custom payloads, component modules, embedded modules or arbitrary application data. A complete metadata scan is not a statement that a module is valid or safe.

Limits per module: 256 MiB, 4,096 sections, 1,024 bytes per custom name. Unsupported headers, unknown section IDs, malformed framing, read errors and limit violations set `completeness.complete=false` with a per-file note. No partial counts are emitted for that file. Check completeness in addition to any severity gate.

### Reproduce on Linux

With Rust, a linker, Node and npm installed, run from the repository root:

```bash
export CARGO_TARGET_DIR=/tmp/nrea-target TMPDIR=/tmp
cargo test -p nrea-scan wasm
work=$(mktemp -d)
cp tools/wasm-hardening/package*.json "$work/"
npm ci --prefix "$work" --ignore-scripts --no-audit --no-fund
node scripts/wasm-metadata-check.mjs "$work/node_modules/assemblyscript/bin/asc.js"
```

The replay builds only the first-party fixture in temporary directories and compiles the actual Rust reader directly with `rustc`. It cross-checks names and references using Node's module API, compares the release bytes with the committed build and runs the fixture tests on each build. [Measured flags and hashes](../benchmarks/raw/js-protect-demo-wasm/metadata-replay.json). The Cargo tests separately exercise report integration, redaction, invalid framing and parser bounds.

## Architecture

The protected release is a **thin plain-JS loader + one WASM binary**:

```
fixtures/js-protect-demo-wasm/
  release/
    app.wasm      393 bytes   compiled pricing/entitlement rule (AssemblyScript, first-party)
    loader.js    2167 bytes   plain JS: reads app.wasm, WebAssembly.Module/Instance, marshals API
    index.html     224 bytes  placeholder page
    package.json   239 bytes  metadata (main: loader.js)
  baseline/
    app.js       2052 bytes   plain JS equivalent with the same numeric API and logic
    loader.js     128 bytes   re-exports app.js (same loader entry point as release)
    package.json  247 bytes
  test.js                    19-check deterministic self-test (accepts a release dir path)
```

`app.wasm` is compiled from `tools/wasm-hardening/assembly/index.ts`. It imports nothing and
exports:

- `resultPtr() -> i32` — address (`1024`) of a 5-field `i32` result buffer in linear memory.
- `computeQuote(seats, tierIndex, annual, loyaltyMonths) -> i32` — writes
  `[seats, subtotalCents, discountCents, totalCents, discountBps]` as little-endian `i32`
  values at `resultPtr()` and returns `discountBps`. Discount rounding uses an `i64`
  intermediate so annual enterprise quotes (`subtotal * bps > 2^31`) do not overflow.
- `isEntitled(tierIndex, featureIndex) -> i32` — returns `1` (entitled) or `0`.
- `memory` — one 64 KiB linear-memory page.

Numeric indices keep the WASM boundary small and deterministic: `tierIndex` 0 = starter,
1 = pro, 2 = enterprise; `featureIndex` 0 = pricing.engine, 1 = audit.export, 2 = sso.saml,
3 = custom.contracts. `loader.js` normalizes JS inputs (seat rounding/clamping semantics,
truthy `annual`, unknown tier/feature handling) and exposes
`computeQuote(seats, tierIndex, annual, loyaltyMonths)` and
`isEntitled(tierIndex, featureIndex)`.

The logic itself is not in `loader.js`; the loader only instantiates and marshals. A caller
who reads the numeric indices can still call the WASM exports directly, so the loader is not
a security boundary.

## Toolchain, licenses, build

Versions and licenses were checked with `npm view` and the installed packages:

| Component | Version | License | Role |
| --- | --- | --- | --- |
| `assemblyscript` (npm) | 0.28.21 | Apache-2.0 | Compiles `assembly/index.ts` to `app.wasm` |
| `wabt` (npm) | 1.0.39 | Apache-2.0 | `wasm2wat` disassembly for `app.wat` |
| Node.js | v24.14.1 | — | Loader/self-test/benchmark command runtime |
| `nrea` | 0.2.0 | MIT (repo) | scan / protect / verify / benchmark / report |

Rust/cargo was available, but `rustup target list --installed` showed only
`i686-pc-windows-msvc` and `x86_64-pc-windows-msvc`; no `wasm32-unknown-unknown` target was
installed. AssemblyScript installed cleanly, so it was used and no Rust target was installed.

Build tooling lives in `tools/wasm-hardening/` (`package.json`, `package-lock.json`,
`assembly/index.ts`, `build.mjs`, `verify-tasks.mjs`, `llm-artifact-readme.md`; `node_modules`
is git-ignored by the existing root `.gitignore` `node_modules/` rule).

Build commands (from repo root):

```powershell
cd tools/wasm-hardening
npm ci
cd ../..
node tools/wasm-hardening/build.mjs --wat-out benchmarks/raw/js-protect-demo-wasm/llm-artifact-wasm/app.wat
```

`scripts/wasm-e2e.ps1` runs the same build command plus the determinism check.

`build.mjs` runs AssemblyScript with:

```
asc assembly/index.ts --target release --runtime stub --optimize --noAssert --outFile <tmp>/app.wasm
```

then validates the module has zero imports, writes `fixtures/js-protect-demo-wasm/release/app.wasm`,
and optionally disassembles with wabt's `wasm2wat` CLI. The build is deterministic: two consecutive builds produce the same
bytes, and `node tools/wasm-hardening/build.mjs --check` rebuilds and compares against the
committed binary.

- `app.wasm` size: **393 bytes**
- `app.wasm` SHA-256: `9334f230d32e0c2bb21b964436b4a426f3472587d9946b18bd3c25046abbb01d`
- `app.wat` (wabt `wasm2wat`, LLM artifact only): **3030 bytes**

## Functional results (MEASURED)

`fixtures/js-protect-demo-wasm/test.js` runs 19 deterministic checks: 11 `computeQuote`
result-object checks (tiers, annual/loyalty discounts, seat clamping low/high, fractional
seat rounding, unknown tier, discount cap) and 8 `isEntitled` boolean checks (including unknown
feature/tier indices). It exits 0 and prints `SELF-TEST PASS checks=19 target=<dir>`.

| Variant | Self-test | Staged `nrea protect` + `nrea verify` | `nrea scan` |
| --- | --- | --- | --- |
| `baseline` (JS equivalent) | PASS, 19 checks | not run | 3 files, 2427 bytes, 2 low findings (`NREA-INT-001`, `NREA-ARCH-001:app.js`), exit 1 |
| `release` (WASM) | PASS, 19 checks | PASS 19 checks on staged copy; `verify ok=true` (4/4 files, unsigned integrity manifest) | 4 files, 3023 bytes, 2 low findings (`NREA-INT-001`, `NREA-ARCH-001:loader.js`), exit 1 |

`nrea scan` does not parse WebAssembly instructions. It records `app.wasm` in the asset
inventory with `sensitivity: "unknown"`, `size: 393`, and reason
`"no asset classification rule matched"`; the `NREA-ARCH-001` finding comes from the
`isEntitled` keyword in `loader.js`. Scan results are therefore not evidence that the WASM
logic is hidden.

Expected values in `benchmarks/tasks/js-protect-demo-wasm.json` (17 cases across 3 tasks)
were derived by running the WASM release and verified equal to the JS baseline by
`tools/wasm-hardening/verify-tasks.mjs` (`tasks-verification.json`: `cases=17`,
`all_match=true`, `expected_value_leaks_in_artifacts=[]`).

## Size, runtime and memory (MEASURED)

Comparison basis: `baseline` is a plain JS equivalent with the **same numeric API and same
logic** as the WASM release (`fixtures/js-protect-demo-wasm/baseline/app.js`), so the only
difference is the implementation medium (JS source vs `app.wasm` + loader). It is not the
older string-based `fixtures/js-protect-demo/release/app.js`.

Commands were run by `scripts/wasm-e2e.ps1` via:

```powershell
target\release\nrea.exe benchmark fixtures\js-protect-demo-wasm\baseline --command "node `"fixtures\js-protect-demo-wasm\test.js`" `"fixtures\js-protect-demo-wasm\baseline`"" --runs 10 --json benchmarks\raw\js-protect-demo-wasm\benchmark-baseline.json
target\release\nrea.exe benchmark fixtures\js-protect-demo-wasm\release --command "node `"fixtures\js-protect-demo-wasm\test.js`" `"fixtures\js-protect-demo-wasm\release`"" --runs 10 --json benchmarks\raw\js-protect-demo-wasm\benchmark-wasm.json
```

(The CLI takes the artifact directory as a positional argument; `--dir` is not a flag in
`nrea 0.2.0`.)

| Metric | baseline JS | WASM release | Source |
| --- | --- | --- | --- |
| Artifact files / total bytes | 3 / 2427 | 4 / 3023 | `benchmark-*.json`, `sizes.json` |
| Logic bytes | 2052 (`app.js`) | 393 (`app.wasm`) | `sizes.json` |
| Loader bytes | 128 | 2167 | `sizes.json` |
| Disassembly bytes (`wasm2wat`) | n/a | 3030 (`app.wat`) | `build.json` |
| Functional runs | 10/10 passed, 19 checks each | 10/10 passed, 19 checks each | `benchmark-*.json` |
| Run wall clock min / median / max (ms) | 89 / 124 / 201 | 87 / 90 / 111 | `sizes.json` |
| Peak working set (KB) | 50908 | 51204 | `sizes.json` |
| Raw run ms (10 runs) | 94, 89, 90, 124, 132, 201, 137, 138, 112, 111 | 88, 91, 89, 111, 107, 90, 91, 88, 89, 87 | `sizes.json` |

Interpretation: the rule logic binary is ~5.2x smaller than the JS source, but the release
artifact total is slightly larger than the baseline because the plain-JS loader (2167 bytes)
is much larger than the 128-byte baseline re-export shim. Both processes are dominated by
Node startup (~90 ms); the small timing difference between variants is within machine-load
noise seen across repeated e2e runs (earlier runs showed 109 ms baseline / 157 ms WASM and
192 ms / 132 ms), so this fixture does not establish a real runtime advantage or penalty.
Peak memory is effectively Node's baseline footprint.

Raw evidence: `benchmarks/raw/js-protect-demo-wasm/` (`build.json`, `sizes.json`,
`functional-baseline.txt`, `functional-wasm.txt`, `scan-baseline.json`, `scan-wasm.json`,
`protect-wasm.json`, `verify-wasm.json`, `benchmark-baseline.json`, `benchmark-wasm.json`,
`tasks-verification.json`). Dashboard: `benchmarks/results/js-protect-demo-wasm-dashboard.html`
(rendered with `nrea report`; personal/absolute paths scrubbed).

## LLM functional-reconstruction benchmark (MEASURED, Nexus Auto)

Text-only artifact directories (no expected answers):

- `benchmarks/raw/js-protect-demo-wasm/llm-artifact-baseline/` — `app.js`, `loader.js`,
  `package.json` (plain JS equivalent).
- `benchmarks/raw/js-protect-demo-wasm/llm-artifact-wasm/` — `app.wat` (wabt `wasm2wat`
  disassembly; filename is `app.wat`), `loader.js`, `package.json`, `README.md` (API and
  memory-layout description only). The binary `app.wasm` is deliberately not included, so the
  harness sends text only.

Task suite: `benchmarks/tasks/js-protect-demo-wasm.json` — 3 `function_io` tasks:
`F1` `computeQuote` full result objects (6 cases), `F2` `computeQuote` `discountBps` integers
(5 cases), `F3` `isEntitled` booleans (6 cases). Expected values were produced by executing the
WASM release and cross-checked against the baseline; artifacts contain no `expected` fields,
no `ANSWER <id>` lines, and no full expected JSON object strings (checked by
`tools/wasm-hardening/verify-tasks.mjs`).

Recorded results (Fireworks Nexus Auto `model: auto`, temperature 0, max_tokens 16384, 3 independent
runs per variant; observed model `deepseek-v4p1-flash-1214-ultrafast`):

| Variant | Run 1 | Run 2 | Run 3 | Reported cost (3 runs) |
| --- | --- | --- | --- | --- |
| JS baseline (`llm-artifact-baseline`) | 3/3 | 3/3 | 3/3 | $0.008222 |
| WASM/WAT (`llm-artifact-wasm`) | 3/3 | 3/3 | 2/3 | $0.025583 |

Run 3 of WASM/WAT failed task F2 with four of five `discountBps` values wrong (arithmetic error while
reading WAT), not a budget exhaustion. Honest interpretation: WAT disassembly remains readable enough
for a strong model to reconstruct function outputs in most runs; WASM is not an obfuscation boundary.

Reproduction commands (these spend API credits; require `--confirm-spend` and `FIREWORKS_API_KEY`
via the environment, never commit keys):

```powershell
python scripts/run-ai-benchmark.py --provider fireworks --model auto --release benchmarks/raw/js-protect-demo-wasm/llm-artifact-baseline --tasks benchmarks/tasks/js-protect-demo-wasm.json --max-tokens 16384 --confirm-spend --out benchmarks/raw/js-protect-demo-wasm/llm-reconstruct-baseline.json

python scripts/run-ai-benchmark.py --provider fireworks --model auto --release benchmarks/raw/js-protect-demo-wasm/llm-artifact-wasm --tasks benchmarks/tasks/js-protect-demo-wasm.json --max-tokens 16384 --confirm-spend --out benchmarks/raw/js-protect-demo-wasm/llm-reconstruct-wasm.json
```

## Honest limitations

- **WASM is not unreadable or obfuscation.** `wasm2wat` turns the 393-byte binary into a
  3030-byte readable module with the constants (`4900`, `800`, `1500`, `2200`, `500`, `400`,
  `5000`, `10000`) and control flow visible; `wasm-decompile`-style tools and debuggers can
  recover the same logic. Any obfuscation benefit would require additional transforms not
  applied here.
- **The WAT text-only benchmark is a proxy.** It measures whether a model can read a linear
  instruction listing, not whether it can run or decompile WASM. A model or agent with code
  execution could instantiate `app.wasm` and call `computeQuote`/`isEntitled` directly, or
  decompile it, and would score differently from the text-only result.
- **The loader and API remain visible.** `loader.js` exposes the function names, argument
  order, tier/feature index mapping, and result field order; the WASM export names are also
  visible in the binary. The README in the LLM artifact repeats this public API description.
- **Client-side control is not authoritative.** A user can patch `loader.js`, call WASM
  exports with arbitrary arguments, or replace `app.wasm`. `nrea protect`/`verify` provides an
  unsigned SHA-256 integrity manifest (tamper evidence), not authenticity or secrecy. Real
  pricing and entitlement decisions still need server-side authority.
- **`nrea scan` has no WASM semantic analysis.** It inventories `app.wasm` as an unknown
  binary asset; it cannot tell whether the module is the expected logic.
- **Small-fixture measurements.** Runtime and memory are dominated by Node startup and one
  machine's load; repeated runs varied by tens of milliseconds. Only the 10-run raw values in
  `sizes.json` are reported as MEASURED, and no claim is made that WASM is faster here.
- **LLM reconstruction result is a proxy, not a boundary.** Nexus Auto reconstructed the JS baseline
  3/3 in all runs and the WASM/WAT artifact 3/3, 3/3, 2/3; the single failure was arithmetic error,
  not budget exhaustion. Do not present WASM/WAT as protection against a capable reasoning model.

## Reproduction

From repo root (Windows PowerShell):

```powershell
# 1. Install build tools (once)
cd tools\wasm-hardening
npm ci
cd ..\..

# 2. Deterministic build + WAT
node tools\wasm-hardening\build.mjs --wat-out benchmarks\raw\js-protect-demo-wasm\llm-artifact-wasm\app.wat
node tools\wasm-hardening\build.mjs --check

# 3. Self-test both variants
node fixtures\js-protect-demo-wasm\test.js fixtures\js-protect-demo-wasm\release
node fixtures\js-protect-demo-wasm\test.js fixtures\js-protect-demo-wasm\baseline

# 4. Verify task expected values against both implementations
node tools\wasm-hardening\verify-tasks.mjs

# 5. Full e2e: build, self-tests, scan, protect/verify, 10-run benchmarks, scrub, dashboard
powershell -ExecutionPolicy Bypass -File scripts\wasm-e2e.ps1
```
