# Regression benchmarks: functional, performance, and memory

`scripts/regression-benchmarks.ps1` is a reproducible regression measurement suite for
NREA's existing first-party fixtures. It measures each fixture **before** protection
(`nrea scan` + functional self-test + `nrea benchmark`), **after** NREA protection
(`nrea protect` into a temp copy, then scan/verify/compare/benchmark), and after
NREA hardening (`nrea harden` with `js-terser` / `js-obfuscator` where applicable).
It also measures fixture-provided hardened/stripped variants when they are present.

The suite makes **no paid LLM calls and no network calls**. It never modifies repository
fixtures: protected/hardened copies and the Python release build are staged under a
unique temp directory that is removed and checked at the end of every run.

## Scenarios

Scenarios always run in this deterministic order (unless filtered with `-Scenario`):

| Scenario | Fixture (source) | Variants (in order) | Functional self-test | Toolchain requirement |
| --- | --- | --- | --- | --- |
| `js-small` | `fixtures/js-protect-demo/release` | `baseline`, `protected`, `terser`, `obfuscated` | `fixtures/js-protect-demo/test.js` — 11 checks | Node.js; `tools/js-hardening/node_modules` for `terser`/`obfuscated` |
| `js-large` | `fixtures/js-protect-demo-large/release` | `baseline`, `protected`, `terser` | `fixtures/js-protect-demo-large/test.js` — 23 checks | Node.js; `tools/js-hardening/node_modules` for `terser` |
| `wasm` | `fixtures/js-protect-demo-wasm` | `js-baseline` (comparison), `wasm` (release, reference), `wasm-protected` | `fixtures/js-protect-demo-wasm/test.js` — 19 checks | Node.js |
| `dotnet` | `fixtures/dotnet-demo/artifacts/release` (gitignored build output) | `baseline`, `protected`, `hardened-singlefile` (optional fixture artifact) | `Nrea.Demo.exe --self-test` — 24 checks | .NET SDK/runtime 10; built fixture artifacts |
| `native-audit` | `fixtures/native-audit-demo/release` | `baseline-win`, `protected-baseline-win`, `stripped-win` | `native-audit-*.exe --self-test` — 5/5 checks | Windows (PE only; ELF/WSL out of scope) |
| `python` | `fixtures/python-demo` (built into temp via `build_fixture.py --out <temp>`) | `baseline`, `protected` | `python app.py --self-test` — 10/10 checks | Python 3.7+ |

Roles in `summary.json`:

- `baseline`: the fixture's reference artifact for that scenario (for `wasm`, the WASM
  release is the reference; `js-baseline` is a `comparison-baseline`).
- `protected`: output of `nrea protect <reference> --output <temp>/<name>-protected`.
- `hardened`: output of `nrea harden <reference> --output <temp>/<name>-<variant> --adapter
  js-terser|js-obfuscator --target app.js --tool-dir tools/js-hardening`.
- `hardened-fixture`: a variant shipped/prepared by the fixture build itself
  (`dotnet` `hardened-singlefile`, `native-audit` `stripped-win`), not produced by an
  NREA `harden` adapter.

### Skips (clean, non-failing)

A scenario or variant that needs a missing optional toolchain/artifact is recorded as
`SKIP` with a reason in `summary.json`, `skip.txt` (scenario-level skip) or
`skipped_variants` (variant-level skip), and does not fail the suite:

- `node` missing → `js-small`, `js-large`, `wasm` skipped.
- `tools/js-hardening/node_modules/terser` or `javascript-obfuscator` missing → only
  that hardened variant is skipped; baseline/protected still run.
- `fixtures/dotnet-demo/artifacts/release` missing (gitignored; build with
  `fixtures/dotnet-demo/build.ps1`) or `dotnet` missing → `dotnet` skipped.
  `hardened-singlefile` is optional even when `release` exists.
- Non-Windows host or missing PE binary → `native-audit` skipped.
- `python` missing → `python` skipped.

If a toolchain/artifact is present and a functional self-test, `nrea verify`, or
benchmark run fails, the variant/scenario is marked `FAIL` and the script exits `1`.
A missing optional toolchain never fails the suite by itself.

## Exact commands

Full suite (from the repository root):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/regression-benchmarks.ps1
```

Options:

```powershell
# fewer runs, skip cargo rebuild (uses existing target/release/nrea.exe)
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/regression-benchmarks.ps1 -Runs 5 -SkipBuild

# one or more scenarios (comma-separated or repeated)
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/regression-benchmarks.ps1 -Scenario js-small,wasm
```

Flags: `-Runs <1..50>` (default `10`), `-SkipBuild` (use existing release binary even
if sources are newer; fails if the binary is missing), `-Scenario <name[,name...]>`
(deterministic order is preserved regardless of argument order).

Build behavior: if `target/release/nrea.exe` is missing or older than `Cargo.toml`,
`Cargo.lock`, or any `crates/**/*.rs`, the script runs
`cargo build --release -p nrea-cli` with up to 6 attempts (5 s backoff) to tolerate a
concurrent build/lock, then uses `target/release/nrea.exe`.

Per-scenario commands are recorded verbatim (with `<WORK>` / `<artifact>` placeholders
instead of absolute temp paths) in
`benchmarks/raw/regression-benchmarks/<scenario>/commands.txt`. The exact command
shapes are:

```text
# js-small (same shape for js-large with its own fixture/test paths)
nrea scan fixtures/js-protect-demo/release --json scan-baseline.json
node fixtures/js-protect-demo/test.js fixtures/js-protect-demo/release/app.js
nrea benchmark fixtures/js-protect-demo/release --command "node fixtures/js-protect-demo/test.js <artifact>/app.js" --runs 10 --json benchmark-baseline.json
nrea protect fixtures/js-protect-demo/release --output <WORK>/js-small-protected --json protect.json
nrea verify <WORK>/js-small-protected --json verify-protected.json
nrea compare fixtures/js-protect-demo/release <WORK>/js-small-protected --json compare-protected.json
nrea harden fixtures/js-protect-demo/release --output <WORK>/js-small-terser --adapter js-terser --target app.js --tool-dir tools/js-hardening --json harden-terser.json
nrea harden fixtures/js-protect-demo/release --output <WORK>/js-small-obfuscated --adapter js-obfuscator --target app.js --tool-dir tools/js-hardening --json harden-obfuscated.json

# wasm
node fixtures/js-protect-demo-wasm/test.js fixtures/js-protect-demo-wasm/baseline
node fixtures/js-protect-demo-wasm/test.js fixtures/js-protect-demo-wasm/release
nrea protect fixtures/js-protect-demo-wasm/release --output <WORK>/wasm-protected --json protect.json

# dotnet
fixtures/dotnet-demo/artifacts/release/Nrea.Demo.exe --self-test
nrea benchmark fixtures/dotnet-demo/artifacts/release --command "<artifact>/Nrea.Demo.exe --self-test" --runs 10 --json benchmark-baseline.json
nrea protect fixtures/dotnet-demo/artifacts/release --output <WORK>/dotnet-protected --json protect.json

# native-audit
fixtures/native-audit-demo/release/baseline/win/native-audit-debug.exe --self-test
nrea benchmark fixtures/native-audit-demo/release/baseline/win --command "<artifact>/native-audit-debug.exe --self-test" --runs 10 --json benchmark-baseline-win.json
nrea protect fixtures/native-audit-demo/release/baseline/win --output <WORK>/native-protected-baseline-win --json protect.json
fixtures/native-audit-demo/release/stripped/win/native-audit-stripped.exe --self-test

# python
python fixtures/python-demo/build_fixture.py --out <WORK>/python-release
python <WORK>/python-release/app.py --self-test
nrea protect <WORK>/python-release --output <WORK>/python-protected --json protect.json
# protected python tree has no app.py: benchmark runs without --command
nrea benchmark <WORK>/python-protected --runs 10 --json benchmark-protected.json
```

For each variant, `nrea scan <artifact> --json scan-<variant>.json` is also run
(exit codes `0`/`1` are accepted because scan returns a policy gate exit code `1` when
findings at/above `high` exist). `nrea verify` is run for `protected` and `hardened`
variants (manifest present) and must return `ok: true`. `nrea compare` is run for every
non-reference variant against the reference artifact. `nrea benchmark` is run with
`--command ... --runs <Runs>` for every variant with a runnable entry point; for the
`python` protected variant no command is passed because `nrea protect` removes `app.py`
as a `.py` source exposure, so functional/runtime/memory are honestly `NOT MEASURED`
(while scan/verify/compare still run).

## Raw evidence paths

All generated evidence is under `benchmarks/raw/regression-benchmarks/`:

```text
benchmarks/raw/regression-benchmarks/
  summary.json                         # machine-readable suite summary (all scenarios)
  js-small/
    commands.txt
    functional-<variant>.txt           # standalone self-test stdout/stderr (or NOT MEASURED note)
    scan-<variant>.json                # nrea scan report (findings before/after)
    benchmark-<variant>.json           # nrea benchmark report (runs, ms, memory, bytes)
    protect.json                       # nrea protect report (protected variant)
    harden-<variant>.json              # nrea harden report (terser/obfuscated)
    verify-<variant>.json              # nrea verify report (protected/hardened)
    compare-<variant>.json             # nrea compare report vs reference
  js-large/ ...                        # same layout (baseline/protected/terser)
  wasm/ ...                            # js-baseline/wasm/wasm-protected
  dotnet/ ...                          # baseline/protected/hardened-singlefile
  native-audit/ ...                    # baseline-win/protected-baseline-win/stripped-win
  python/
    build-python.txt                   # deterministic fixture build output
    ...                                # baseline/protected raw files
```

`summary.json` contains: `generated_utc`, `command`, `runs_per_variant`, `nrea_build`,
`temp_cleanup`, `toolchains` (only toolchains actually used, plus PowerShell/OS),
`totals`, `notes`, and `scenarios[]`. Each scenario has `fixture`,
`reference_variant`, `status`, `skip_reason`, `expected_checks`,
`findings_before_total`, `variants[]`, `skipped_variants[]`, `failure_messages[]`.
Each variant has `role`, `status`, `artifact_files`, `artifact_bytes`, `functional`
(`measurement`, `self_test_checks`, `expected_checks`, `runs`, `passed_runs`,
`failed_runs`, `raw_run_ms`, `min_ms`, `median_ms`, `max_ms`), `memory_peak_kb`,
`memory_measurement`, `scan` (exit code, severity/rule counts, findings total),
`verify`, `compare`, `protect`, `harden`, `evidence`, `failures`.

All `.json`/`.txt` raw files and the dashboard are scrubbed and checked for absolute
drive paths, repo/user/temp paths, and secret-like values; the check fails the run if
any remain. JSON files are re-parsed after scrubbing. The temp work directory is
removed and verified (`temp_cleanup: "ok"`).

## Measured results — 2026-12-16 (UTC)

Run: `powershell -NoProfile -ExecutionPolicy Bypass -File scripts/regression-benchmarks.ps1`
with default `-Runs 10`; `generated_utc: 2026-12-16T16:23:27Z`; `nrea_build: built`
(the build retried once after a transient locked `nrea.exe`); `temp_cleanup: ok`; all
6 scenarios executed, 0 skipped, 0 failed; 18 variants, 170/170 measured functional
runs passed, 1 variant (`python/protected`) functionally `NOT MEASURED`. Raw evidence:
`benchmarks/raw/regression-benchmarks/summary.json` and per-scenario files above.
Dashboard: `benchmarks/results/regression-benchmarks-dashboard.html`.

Toolchains used (recorded in `summary.json`): nrea 0.3.0 (built from the working tree),
Node v24.14.1, Python 3.12.10, .NET 10.0.300, terser 5.51.4, javascript-obfuscator
5.12.0, PowerShell 5.1.19041.6456, Windows 10.0.19045.

### Functional compatibility, timing, memory, size, and scan findings (MEASURED unless noted)

`min / median / max ms` are wall-clock per functional run from `nrea benchmark` (10
runs per variant; the tool reports the upper-middle element for even run counts; raw
per-run arrays are in `benchmark-<variant>.json`). Peak memory is the maximum working
set sampled every 5 ms by `nrea benchmark` during those runs (KiB). Artifact bytes are
from `nrea benchmark` (excludes NREA metadata files). `Findings ref → variant` is the
`nrea scan` total of the scenario reference variant vs this variant.

| Scenario | Variant | Role | Functional checks | Runs passed | min / median / max ms | Peak mem KiB | Artifact bytes | Findings ref → variant | Verify |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| js-small | baseline | baseline | 11/11 | 10/10 | 70 / 90 / 142 | 51092 | 2670 | 2 → 2 | n/a |
| js-small | protected | protected | 11/11 | 10/10 | 80 / 101 / 148 | 51512 | 2670 | 2 → 1 | ok |
| js-small | terser | hardened | 11/11 | 10/10 | 69 / 73 / 81 | 51480 | 1480 | 2 → 1 | ok |
| js-small | obfuscated | hardened | 11/11 | 10/10 | 62 / 69 / 83 | 52688 | 8598 | 2 → 1 | ok |
| js-large | baseline | baseline | 23/23 | 10/10 | 55 / 67 / 90 | 51584 | 8630 | 3 → 3 | n/a |
| js-large | protected | protected | 23/23 | 10/10 | 61 / 69 / 78 | 51776 | 8630 | 3 → 2 | ok |
| js-large | terser | hardened | 23/23 | 10/10 | 63 / 69 / 90 | 51856 | 4029 | 3 → 2 | ok |
| wasm | js-baseline | comparison-baseline | 19/19 | 10/10 | 79 / 86 / 99 | 51488 | 2499 | 2 → 2 | n/a |
| wasm | wasm | baseline | 19/19 | 10/10 | 75 / 88 / 97 | 51596 | 3104 | 2 → 2 | n/a |
| wasm | wasm-protected | protected | 19/19 | 10/10 | 55 / 81 / 88 | 51868 | 3104 | 2 → 1 | ok |
| dotnet | baseline | baseline | 24/24 | 10/10 | 55 / 71 / 108 | 16792 | 190204 | 9 → 9 | n/a |
| dotnet | protected | protected | 24/24 | 10/10 | 57 / 69 / 72 | 16744 | 175462 | 9 → 2 | ok |
| dotnet | hardened-singlefile | hardened-fixture | 24/24 | 10/10 | 56 / 60 / 69 | 15684 | 178201 | 9 → 7 | n/a |
| native-audit | baseline-win | baseline | 5/5 | 10/10 | 20 / 32 / 37 | 3220 | 495104 | 2 → 2 | n/a |
| native-audit | protected-baseline-win | protected | 5/5 | 10/10 | 22 / 26 / 44 | 3008 | 495104 | 2 → 1 | ok |
| native-audit | stripped-win | hardened-fixture | 5/5 | 10/10 | 20 / 25 / 39 | 3060 | 140800 | 2 → 1 | n/a |
| python | baseline | baseline | 10/10 | 10/10 | 95 / 142 / 181 | 10692 | 7676 | 9 → 9 | n/a |
| python | protected | protected | NOT MEASURED | NOT MEASURED | NOT MEASURED | NOT MEASURED | 3573 | 9 → 0 | ok |

Notes on individual rows:

- `python/protected`: `nrea protect` removed 7 files including `app.py` (source
  exposure), so the staged tree has no runnable entry point; `functional-protected.txt`
  records the `NOT MEASURED` reason, `nrea benchmark` ran without `--command`, and
  `memory_measurement` is `NOT MEASURED`. Scan findings dropped 9 → 0, verify ok,
  compare resolved 8 findings with 0 remaining.
- `dotnet/protected`: `nrea protect` exited with policy-gate code `1` because 2
  high findings (`NREA-NATIVE-002` in the compiled binary) remain by design; verify
  succeeded (`ok: true`), 6 findings were resolved, 2 remain.
- `native-audit/protected-baseline-win`: `nrea protect` exited with policy-gate code
  `1` because 1 high native finding remains; verify succeeded; protected baseline scan
  still reports `NREA-NATIVE-002` (protect stages binaries byte-identically). The
  fixture-stripped binary reports only `NREA-INT-001` (low) and has 0 high findings.

### Protect / harden / compare metadata (MEASURED)

| Scenario | Variant | Transform | Files copied / removed | Findings before → after (transform) | Bytes before → after | Compare resolved / remaining |
| --- | --- | --- | --- | --- | --- | --- |
| js-small | protected | `nrea protect` (exit 0) | 3 / 0 | 2 → 1 | 2670 → 2670 (runtime) | 0 / 1 |
| js-small | terser | `nrea harden` js-terser 5.51.4 | 3 files | — | 2670 → 1480 | 0 / 1 |
| js-small | obfuscated | `nrea harden` js-obfuscator 5.12.0 | 3 files | — | 2670 → 8598 | 0 / 1 |
| js-large | protected | `nrea protect` (exit 0) | 3 / 0 | 3 → 2 | 8630 → 8630 | 0 / 2 |
| js-large | terser | `nrea harden` js-terser 5.51.4 | 3 files | — | 8630 → 4029 | 0 / 2 |
| wasm | wasm-protected | `nrea protect` (exit 0) | 4 / 0 | 2 → 1 | 3104 → 3104 | 0 / 1 |
| dotnet | protected | `nrea protect` (exit 1, gate) | 4 / 2 | 9 → 2 | 190204 → 175462 | 6 / 2 |
| dotnet | hardened-singlefile | fixture publish variant | — | — | 190204 → 178201 | 2 / 7 |
| native-audit | protected-baseline-win | `nrea protect` (exit 1, gate) | 1 / 0 | 2 → 1 | 495104 → 495104 | 0 / 1 |
| native-audit | stripped-win | fixture stripped binary | — | — | 495104 → 140800 | 1 / 1 |
| python | protected | `nrea protect` (exit 0) | 5 / 7 | 9 → 0 | 7676 → 3573 | 8 / 0 |

`nrea scan` totals include NREA metadata files in staged/protected outputs (e.g.
`nrea-manifest.json`), whereas `artifact_bytes` from `nrea benchmark` excludes them;
that is why e.g. `js-small/protected` scans 5 files while its benchmark artifact is 3
files / 2670 bytes.

## Honest interpretation

- **Functional checks are deterministic** on these fixtures: all 170 measured benchmark
  runs across 17 measured variants exited `0` and matched the expected check counts
  (11, 23, 19, 24, 5, 10); all protected/hardened variants with manifests verified
  `ok: true`. This is a regression signal, not a proof for arbitrary software.
- **Timing is single-machine, shared-load noise.** This run was captured while other
  build/agent processes were active on the same machine (an earlier run of the same
  suite showed `js-large` baseline per-run times ranging 73–516 ms with median 272 ms).
  In the recorded run above, `js-large` baseline ranged 55–90 ms (median 67 ms) and
  `js-large` terser ranged 63–90 ms (median 69 ms); `wasm-protected` ranged 55–88 ms
  (median 81 ms) vs `wasm` baseline 75–97 ms (median 88 ms). Overlapping ranges show
  this is load noise, not a claimed speedup or penalty. **Do not claim a speedup or a
  penalty from these medians** without a quiet, repeated run and a stable signal.
- **Startup dominates.** These fixtures are tiny synthetic pricing/entitlement apps;
  Node.js, Python, and .NET process/runtime startup dominates wall-clock time
  (roughly tens of milliseconds), so code-transform differences are mostly invisible
  in the medians. `nrea protect` copies runtime files byte-identically (except removed
  files and added metadata), so no runtime overhead is expected from protection alone.
- **Memory is MEASURED with a sampling caveat** (direct child working set sampled every
  5 ms by `nrea benchmark`; short spikes may be missed). It is **NOT MEASURED** when no
  command is provided, as in `python/protected`; the summary/dashboard show
  `NOT MEASURED` rather than inventing a number. Memory differences of ~1–1.6 MiB
  between Node variants (e.g. obfuscated 52688 KiB vs baseline 51092 KiB) are
  single-sample observations on a small fixture, not a general overhead claim.
- **Scan findings reflect what NREA detects**, not a guarantee that residual runtime
  material is safe or that removed files are unrecoverable. Residual findings on
  protected/hardened artifacts (e.g. `NREA-ARCH-001`, `NREA-NATIVE-002`,
  `NREA-INT-001`) are reported honestly.
- **No LLM reconstruction benchmark** is part of this suite; it does not measure
  analyst/LLM success rates. It makes no paid or network calls.

## Dashboard

`benchmarks/results/regression-benchmarks-dashboard.html` is produced by `nrea report`
using the representative executed scenario (`js-small` in this run): baseline scan as
`--input`, plus `--protect`, `--compare`, `--verify`, and `--benchmark` from the
protected variant. Because `nrea report` renders one scan/benchmark at a time, the
script appends a clearly marked
`<!-- regression-benchmarks-summary:start -->` section built from `summary.json` with
the multi-scenario overview and variant measurements (including `NOT MEASURED`
labels and skip reasons). The dashboard is scrubbed and hygiene-checked like the raw
evidence. It is not hand-edited.

## How to run and verify

1. Prerequisites: Rust/cargo for the release build (or `-SkipBuild` with an existing
   `target/release/nrea.exe`); Node.js for JS/WASM scenarios; Python for the Python
   scenario; optional .NET SDK/runtime plus `fixtures/dotnet-demo/build.ps1` (and
   optionally `build-hardening.ps1`) for the dotnet scenario; optional `npm ci` in
   `tools/js-hardening` for Terser/obfuscator variants.
2. Run `powershell -NoProfile -ExecutionPolicy Bypass -File scripts/regression-benchmarks.ps1`
   (optionally `-Runs 5 -SkipBuild -Scenario js-small,js-large,wasm`).
3. Inspect the console table, `benchmarks/raw/regression-benchmarks/summary.json`, and
   `benchmarks/results/regression-benchmarks-dashboard.html`.
4. For a lower-noise timing comparison, close other workloads, run with a higher
   `-Runs` (up to 50) and compare raw per-run arrays/medians from the saved JSON; keep
   the previous evidence if you need a before/after record (each run replaces
   `benchmarks/raw/regression-benchmarks/`).

Exit codes: `0` all executed scenarios passed; `1` any functional/verify/benchmark
failure, failed hygiene, or temp-cleanup failure; `2` usage error.

### CI / verification integration suggestion

Keep this suite **opt-in** rather than part of the default fast gate: it needs optional
toolchains (Node/Python/.NET and `tools/js-hardening/node_modules`), builds a release
binary, and its wall-clock/memory numbers are machine-load sensitive. Suggested
integration (not applied here; `scripts/verify-all.ps1` is owned separately):

- Add an opt-in switch or separate CI job (e.g. `verify-all.ps1 -RunRegressionBenchmarks`
  or a scheduled/manual workflow step) that runs with `-Runs 5` or `10`, uploads
  `benchmarks/raw/regression-benchmarks/` and
  `benchmarks/results/regression-benchmarks-dashboard.html`, and treats exit code `1`
  as a regression gate.
- In CI, install `tools/js-hardening` dependencies (`npm ci`) and build the .NET
  fixture (`fixtures/dotnet-demo/build.ps1`) beforehand if those variants are wanted;
  otherwise the suite records clean `SKIP` notes for missing optional toolchains and
  still checks the available scenarios.
- Do not compare wall-clock numbers across different runners as a pass/fail threshold;
  gate on functional checks, verify/compare outcomes, scan finding changes, and
  `MEASURED`/`NOT MEASURED` presence, and keep timing/memory as reported evidence.

## Limitations

- Only the six scenarios above are covered; Godot, Unity, Unreal, Android/iOS,
  Electron, Java, Web, asset, and generic-release fixtures are out of scope for this
  suite (covered by their own E2E scripts).
- `native-audit` benchmarks only the Windows PE self-test; ELF binaries through WSL
  and the synthetic parser-only PE are not benchmarked here.
- The .NET fixture artifacts are gitignored; a fresh checkout skips the `dotnet`
  scenario until `fixtures/dotnet-demo/build.ps1` is run. The suite does not build it
  automatically (avoids touching fixture directories or requiring NuGet/network).
- Timing is single-machine and load-sensitive; medians from 10 runs on tiny fixtures
  are dominated by runtime startup. Memory sampling is every 5 ms on the direct child
  process, so very short peaks may be missed.
- Python protection removes `.py` source files including the fixture entry point;
  the protected tree is scanned/verified but its runtime/memory is `NOT MEASURED`.
- Scrub/assert checks cover drive/user/temp/repo paths and a small set of secret-like
  patterns/placeholders; they are not a substitute for the repository secret scan.
- No paid LLM calls, network calls, anti-debug/anti-VM, or concealment behavior are
  involved. NREA is defensive only; no absolute protection is claimed.
