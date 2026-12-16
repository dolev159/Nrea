# JavaScript executable-protection research: stronger obfuscator profiles

Date: 2026-12-16 (UTC). Status: research experiment on branch `feat/executable-protection`.
Tools: `javascript-obfuscator` 5.12.0, `terser` 5.51.4, Node v24.14.1, `nrea` 0.2.0 release CLI.
Fixture: `fixtures/js-protect-demo/release` (synthetic `app.js`, 2,093 bytes, 3 release files /
2,581 bytes total; 11-check `fixtures/js-protect-demo/test.js`). Strong2 was later measured with
Nexus Auto functional reconstruction (3 runs: 2/3, 3/3, 2/3; total reported cost $0.1517147; raw
`benchmarks/raw/js-protect-demo/llm-reconstruct-strong2*.json`).
All numbers below are **MEASURED** from the raw files under
`benchmarks/raw/js-hardening-research/` (see `sizes.json` and per-variant JSON files).

## 1. What was changed

- `tools/js-hardening/nrea-js-obfuscator.mjs` now accepts an optional environment variable
  `NREA_JS_OBFUSCATOR_PROFILE=strong1|strong2|strong3|strong4`. When the variable is unset the
  options and output are unchanged: the default profile still produces the same 8,189-byte
  `app.js` with SHA-256 `845be8e0838596050dfc4aa292d06bfd1269cd8fe9c36c8d00497e390f7de351`
  (identical to the existing `benchmarks/raw/js-protect-demo/harden-obfuscator.json`).
  An unknown profile name fails with exit code 2.
- `scripts/js-hardening-research.ps1` reproduces all variants through the existing
  `nrea harden --adapter js-obfuscator` path (no new CLI adapter), runs functional tests, `nrea
  verify`, CLI output comparison, and `nrea benchmark --runs 10`, writing raw evidence to
  `benchmarks/raw/js-hardening-research/`.
- No changes to `crates/nrea-harden` or any other product code.

### Defensive boundaries (all variants)

Every profile explicitly keeps `debugProtection: false`, `selfDefending: false`,
`deadCodeInjection: false`, and `disableConsoleOutput: false`. No anti-debug, analyzer
disruption, or hidden tricks were added. `renameGlobals: false` keeps `module.exports` and
`require.main` working. All profiles use a fixed seed and were verified deterministic (two runs
produce identical SHA-256 for each profile).

## 2. Profiles and options

Common base (unchanged default profile): `compact: true`, `controlFlowFlattening: true`
threshold `0.5`, `identifierNamesGenerator: 'hexadecimal'`, `numbersToExpressions: true`,
`renameGlobals: false`, `simplify: true`, `splitStrings: true` chunk `5`, `stringArray: true`,
`stringArrayEncoding: ['base64']`, `stringArrayRotate: true`, `stringArrayShuffle: true`,
`stringArrayThreshold: 0.75`, `transformObjectKeys: true`, `unicodeEscapeSequence: false`,
`seed: 20261216`.

| Profile | Changes relative to default |
|---|---|
| `strong1` | `controlFlowFlatteningThreshold: 1.0`; `stringArrayEncoding: ['rc4']`; `stringArrayThreshold: 1.0`; `stringArrayWrappersType: 'function'`; `stringArrayWrappersCount: 2`; `splitStringsChunkLength: 4`; `target: 'node'`; `identifierNamesGenerator: 'hexadecimal'`; seed `20261216`. |
| `strong2` | All `strong1` options plus `stringArrayCallsTransform: true`; `stringArrayCallsTransformThreshold: 1.0`; `stringArrayIndexesType: ['hexadecimal-number']`; `stringArrayIndexShift: true`; `stringArrayWrappersChainedCalls: true`; `stringArrayWrappersParametersMaxCount: 2`; `target: 'node'`; seed `20261216`. |
| `strong3` | Terser pre-minify with the same options as `nrea-js-terser.mjs` (`compress.passes: 2`, `mangle.toplevel: true`, `module: true`, `format.comments: false`), then the `strong2` obfuscator options with seed `20261217`. |
| `strong4` | All `strong2` options plus `identifierNamesGenerator: 'mangled'`; `stringArrayEncoding: ['base64', 'rc4']`; seed `20261218`. |

Option/version checks against the installed 5.12.0 typings: `stringArrayCallsTransform`,
`stringArrayCallsTransformThreshold`, `stringArrayIndexesType` (`'hexadecimal-number'`),
`stringArrayIndexShift`, `stringArrayWrappersChainedCalls`, `stringArrayWrappersParametersMaxCount`,
`stringArrayWrappersType` (`'function'`), `stringArrayWrappersCount`, `target` (`'node'`),
`identifierNamesGenerator` (`'mangled'`), and `stringArrayEncoding` (`'base64'`, `'rc4'`) are all
valid and accepted with no validation errors or warnings. No option/version incompatibilities were
found.

## 3. Functional results

Each variant was produced with:

```powershell
$env:NREA_JS_OBFUSCATOR_PROFILE = "strong1"   # or strong2/strong3/strong4
nrea harden fixtures/js-protect-demo/release --output <dir> --adapter js-obfuscator `
  --target app.js --tool-dir tools/js-hardening --json <harden-strong1.json>
Remove-Item Env:NREA_JS_OBFUSCATOR_PROFILE
```

| Variant | `test.js` 11 checks | `node app.js` CLI output matches baseline | `nrea verify` | Deterministic |
|---|---|---|---|---|
| baseline | PASS 11/11 | PASS (reference) | n/a | n/a |
| default | PASS 11/11 | PASS | OK (3/3 files) | yes (unchanged hash) |
| strong1 | PASS 11/11 | PASS | OK (3/3 files) | yes |
| strong2 | PASS 11/11 | PASS | OK (3/3 files) | yes |
| strong3 | PASS 11/11 | PASS | OK (3/3 files) | yes |
| strong4 | PASS 11/11 | PASS | OK (3/3 files) | yes |

Baseline CLI output (identical for all variants):
`{"quote":{"seats":12,"subtotalCents":58800,"discountCents":11760,"totalCents":47040,"discountBps":2000},"fingerprint":"3bb3b825","entitled":true}`.
Raw evidence: `functional-*.txt`, `cli-*.txt`, `verify-*.json`, `harden-*.json`.

## 4. Size, runtime, and memory results

Artifact size is the release artifact total reported by `nrea benchmark` (3 files: `app.js`,
`index.html`, `package.json`; NREA manifest/harden metadata excluded). Runtime is the wall clock
of `node fixtures/js-protect-demo/test.js <variant>/app.js` over 10 runs (includes Node startup;
the fixture is tiny, so run-to-run noise is large). Memory is peak working set sampled every 5 ms.

| Variant | `app.js` bytes | Artifact bytes | Median run ms (min–max) | Peak memory KB |
|---|---:|---:|---:|---:|
| baseline | 2,093 | 2,581 | 98 (75–211) | 53,000 |
| default | 8,189 | 8,677 | 90 (75–159) | 53,184 |
| strong1 | 12,785 | 13,273 | 82 (78–99) | 56,696 |
| strong2 | 16,155 | 16,643 | 108 (97–116) | 56,620 |
| strong3 | 16,041 | 16,529 | 67 (63–79) | 56,896 |
| strong4 | 10,682 | 11,170 | 75 (69–102) | 53,972 |

Raw per-run timings: `benchmarks/raw/js-hardening-research/benchmark-<variant>.json` and
`sizes.json`. Summary of the tradeoffs:

- Size grows 5.1×–7.7× over baseline (`app.js` 2,093 → 10,682–16,155 bytes). `strong4` is the
  smallest strong profile because `mangled` identifiers are shorter than `hexadecimal` names.
  `strong3` is not smaller than `strong2` here: Terser pre-minification saves a little input
  size, but the different seed and post-obfuscation expansion offset it on this tiny file.
- Peak memory rises modestly: ~53.0–53.2 MB for baseline/default vs ~56.6–56.9 MB for
  strong1–strong3 (+~3.7 MB, ~7%) and ~54.0 MB for strong4 (+~1 MB).
- Runtime differences are within machine-load noise on a ~70–110 ms process; medians do not show
  a consistent strong-profile slowdown (strong3 was fastest in this run, baseline had an outlier
  at 211 ms). Do not claim a runtime penalty or speedup from these numbers; re-measure on a
  larger fixture or in-process loop for a stable signal.

## 5. Honest limits

- Obfuscation is **not an absolute boundary**. The previous Nexus Auto functional-reconstruction
  benchmark reconstructed this fixture on the baseline, Terser, and default obfuscated variants
  (see `docs/ai-shield-reconstruction.md` and `docs/benchmark-results.md`). Stronger
  control-flow flattening, RC4 string arrays, wrapper functions, and call transforms raise the
  manual/automated reverse-engineering cost, but they do not make behavior unobservable: the code
  must still decrypt strings and execute in the same runtime, and a determined analyst or model
  can trace or emulate it.
- Strong2 was run through the Nexus Auto functional-reconstruction benchmark under the
  owner-authorized allowance: **2/3, 3/3, 2/3** tasks passed across 3 independent runs at a
  16,384-token budget (failures were reasoning-budget exhaustion/timeouts). This is a
  cost-raising result, not a protection guarantee; strong1/strong3/strong4 remain unmeasured
  with the LLM harness.
- The fixture is a 2 KB synthetic module; results do not predict size/runtime/memory on real
  applications (which may also break under aggressive `transformObjectKeys`,
  `stringArrayCallsTransform`, or `controlFlowFlattening` and need their own functional tests).
- The real protection boundary is server-side isolation: keep authoritative logic and secrets on
  the server and ship only what the client must execute. NREA should keep stating that hardening
  raises cost but cannot guarantee secrecy of client-side JavaScript.

## 6. Recommendation

1. **Do not add a new CLI adapter.** The existing `js-obfuscator` adapter already invokes the
   wrapper and passes the environment through, so the opt-in `NREA_JS_OBFUSCATOR_PROFILE` profile
   is enough for experimentation and keeps `crates/nrea-harden` unchanged. If productizing later,
   prefer an explicit opt-in flag/env documented as non-default rather than a separate adapter
   (note `nrea harden --profile` already means the NREA policy profile, so the env var avoids
   colliding with it).
2. **Keep the default deterministic profile as the product default** (backwards compatible,
   smallest, fastest, already benchmarked). Document `strong1`–`strong4` as opt-in profiles with
   the size/memory tradeoffs above; `strong2`/`strong4` add the most structural hardening, while
   `strong4` is the smallest strong option.
3. **Do not advertise stronger profiles as preventing reconstruction.** Report them as
   cost-raising, deterministic, defensive-only transformations; keep the server-side isolation
   guidance and the honest LLM reconstruction findings. Measure any claim about LLM resistance
   separately with owner approval and the existing `function_io` harness.
