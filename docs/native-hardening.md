# Native executable hardening — measured on a first-party fixture

This document records real, measured build-level hardening of a native Linux ELF
executable using the synthetic fixture in `fixtures/native-demo/`.

All numbers below are **MEASURED** on the recorded toolchain; timings vary with
machine load. Raw evidence is committed under `benchmarks/raw/native-demo/` and
rendered to `benchmarks/results/native-demo-dashboard.html`.

## Fixture

`fixtures/native-demo/src/quote.c` is a first-party synthetic C program with no
real customer data, licensing secret, or network access. It implements:

- tiered seat pricing (starter/team/business/enterprise base prices in cents),
- volume, annual, and loyalty discounts using deterministic integer math,
- a per-tier entitlement seat ceiling and input validation,
- an FNV-1a 32-bit fingerprint over a synthetic salt and quote fields,
- `--self-test` (deterministic checks, exit 0/1) and
  `--quote <seats> <tier> <annual> <loyalty>` (prints one JSON object).

The baseline and hardened binaries are built into temporary directories outside
the repository by `scripts/native-e2e.sh`; build outputs are git-ignored.

## Build commands and flag rationale

Toolchain: `gcc (Ubuntu 13.3.0-6ubuntu2~24.04.2) 13.3.0`, `nrea 0.1.0`.
`hyperfine` was not installed, so timing used Python `time.perf_counter`
(50 runs per command after functional tests).

Baseline (symbols and debug info retained):

```bash
gcc -O2 -g -o <out>/quote src/quote.c
```

Hardened:

```bash
gcc -O2 -s -fvisibility=hidden -fstack-protector-strong -D_FORTIFY_SOURCE=2 -flto \
  -Wl,-z,relro,-z,now -Wl,--as-needed \
  -o <out>/quote src/quote.c
```

| Flag | Rationale |
| --- | --- |
| `-O2` | Keeps optimized release code generation in both variants so the comparison isolates hardening and symbol/debug effects. |
| `-g` (baseline only) | Emits DWARF debug sections and local symbol names, exposing function/variable names and source structure to analysts. |
| `-s` | Strips the symbol table and debug information at link time. Measured result: `nm --defined-only` 37 → 0 symbols, debug sections 8 → 0. No separate `strip` invocation was needed. |
| `-fvisibility=hidden` | Marks non-exported definitions hidden so they are not exported through the dynamic symbol table. Combined with stripping, dynamic defined symbols measured 1 → 0. |
| `-fstack-protector-strong` | Inserts stack canaries for functions with local arrays/address-taken locals (`format_quote_json` has a local buffer); confirmed by the `__stack_chk_fail` dynamic reference. |
| `-D_FORTIFY_SOURCE=2` | Enables glibc compile-time/runtime buffer overflow checks for checked libc calls; confirmed by the `__snprintf_chk` dynamic reference. |
| `-flto` | Enables link-time optimization, allowing cross-translation-unit inlining/elimination and smaller/cleaner output. |
| `-Wl,-z,relro` | Marks relocation sections read-only after dynamic linking (GNU_RELRO segment present in both variants on this toolchain). |
| `-Wl,-z,now` | Forces immediate symbol binding (`BIND_NOW`/`NOW`) to reduce lazy-binding GOT overwrite opportunities. |
| `-Wl,--as-needed` | Drops shared-library dependencies that are not actually referenced by the link. |

No `-fno-asynchronous-unwind-tables` was added; the required flag set already
passes all functional tests, so no additional flag was needed.

### Toolchain default caveat (important)

On this Ubuntu 24.04 toolchain, `gcc` already enables `-fstack-protector-strong`,
`_FORTIFY_SOURCE=3`, PIE, and NOW/RELRO by default (recorded in
`size-runtime-summary.json` under `toolchain.gcc_defaults` and
`variants.*.hardening_indicators`). As a result, the baseline binary also reports
`GNU_RELRO`, `BIND_NOW`, `__stack_chk_fail`, and `__snprintf_chk` indicators.
The explicit hardened flags make those protections portable and intentional,
but the **measured delta on this toolchain comes from stripping, symbol
visibility, and LTO**, not from those indicators flipping from false to true.

## Measured results

### Size, symbols, debug info, and strings

| Metric (MEASURED) | Baseline (`-O2 -g`) | Hardened | Delta |
| --- | ---: | ---: | ---: |
| Artifact size | 30,288 bytes | 14,552 bytes | −15,736 bytes (−52.0%) |
| Defined symbols (`nm --defined-only`) | 37 | 0 | −37 |
| Dynamic defined symbols (`nm -D --defined-only`) | 1 | 0 | −1 |
| Debug sections (`readelf -S`) | 8 | 0 | −8 |
| `strings -a` total lines | 285 | 86 | −199 |
| Sensitive identifiers present (of 7 tracked) | 7 | 1 | −6 |

Debug sections removed from the baseline:
`.debug_aranges`, `.debug_info`, `.debug_abbrev`, `.debug_line`, `.debug_str`,
`.debug_line_str`, `.debug_loclists`, `.debug_rnglists`.

Tracked sensitive identifiers (`strings -a` line hits):

| Identifier | Baseline | Hardened |
| --- | ---: | ---: |
| `compute_quote_breakdown` | 2 | 0 |
| `verify_entitlement_token` | 2 | 0 |
| `apply_loyalty_discount` | 2 | 0 |
| `tier_base_price_cents` | 2 | 0 |
| `entitlement_seat_ceiling` | 2 | 0 |
| `fnv1a_fingerprint` | 2 | 0 |
| `NREA-SYNTHETIC-LICENSE-SALT-V1` (string constant) | 1 | 1 |

### Functional equivalence

- `--self-test`: passed on baseline and hardened.
- `tests/test-quote.sh`: passed for both binaries on 5 valid quote vectors,
  1 entitlement-denied vector, and invalid-CLI exit-code checks.
- Cross-binary equivalence: baseline and hardened outputs were byte-identical
  across 10 vectors (valid, denied, and out-of-range inputs).
- NREA benchmark (`--self-test`, 5 runs): 5/5 passed for baseline and 5/5
  passed for hardened; median 5 ms for both (`benchmark-baseline.json`,
  `benchmark-hardened.json`).

### Runtime and memory

Python `time.perf_counter`, 50 runs each, all exit codes 0:

| Command | Baseline median (min–max) | Hardened median (min–max) |
| --- | --- | --- |
| `quote --self-test` | 0.438 ms (0.362–0.615) | 0.647 ms (0.491–1.200) |
| `quote --quote 75 2 1 3` | 0.522 ms (0.329–1.019) | 0.596 ms (0.435–4.581) |

Sub-millisecond process startup dominates these measurements; the difference is
noise-level and should not be read as a performance improvement or regression.

Memory:

- `/usr/bin/time -v` max RSS, 5 runs of `--self-test`: baseline median
  1,444 KB (min 1,444, max 1,508); hardened median 1,508 KB (min 1,444,
  max 1,508). The small difference is consistent with page/allocator noise.
- NREA benchmark sampled peak working set during 5 functional runs: baseline
  292 KB, hardened 400 KB. NREA samples every 5 ms, so short-lived peaks can be
  missed; `/usr/bin/time -v` is the fuller max-RSS measurement above.

### NREA scan / protect / verify / compare

- `nrea scan` on both build directories: 1 file scanned (30,288 bytes baseline,
  14,552 bytes hardened), 1 low finding each (`NREA-INT-001`: no integrity
  manifest), exit 0.
- `nrea protect` on the hardened directory: staged `protected/`, copied 1 file,
  wrote `nrea-manifest.json`, findings 1 → 0, unsigned.
- `nrea verify` on `protected/`: OK — expected 1, verified 1, missing 0,
  modified 0, unexpected 0; integrity-only (no signature).
- `nrea compare baseline hardened`: 1 → 1 files, 30,288 → 14,552 bytes
  (−15,736), changed file `quote`.
- HTML dashboard: `benchmarks/results/native-demo-dashboard.html`, generated by
  `nrea report` from the hardened scan, protect, verify, compare, and benchmark
  JSON files.

## Honest limitations

- **String constants remain.** The synthetic salt string
  `NREA-SYNTHETIC-LICENSE-SALT-V1` is still present in the hardened binary
  because the program needs it at runtime. Tier names and JSON output keys also
  remain by design. Stripping removes names/debug metadata, not data the program
  must use.
- **Native code is still analyzable.** Disassembly, decompilation, dynamic
  tracing, and binary diffing remain possible; removing symbols raises effort
  but does not prevent reconstruction or patching.
- **Client-side entitlement is not a trust boundary.** A local check can be
  bypassed; authoritative pricing/licensing decisions belong on a server.
- **Hardening flags are mitigations, not guarantees.** Stack canaries and
  `_FORTIFY_SOURCE` only help when memory-safety bugs exist; RELRO/NOW narrow
  some exploitation paths but do not make a binary unexploitable. LTO and
  stripping do not encrypt code.
- **Toolchain-specific measurements.** On Ubuntu 24.04 several hardening
  defaults are already active in the baseline; other toolchains may show a
  larger delta from the explicit flags. Results apply to this fixture and
  compiler version.
- NREA itself reports native binary rewriting/virtualization as unsupported; it
  stages manifests, scans exposure, and measures artifacts rather than
  rewriting ELF code.

## Reproduction

From the repository root in WSL/Linux (builds into temp dirs and rewrites the
evidence files):

```bash
bash scripts/native-e2e.sh
```

WSL form:

```bash
wsl -e bash -lc "cd /path/to/Nrea && bash scripts/native-e2e.sh"
```

Fixture-only checks:

```bash
cd fixtures/native-demo
make test
make clean
```

The script scrubs repository and temporary work paths from committed evidence
and fails if `/mnt/<drive>/Nrea` or `/tmp/nrea-native-*` paths remain.

## Evidence files

- `benchmarks/raw/native-demo/scan-baseline.json`
- `benchmarks/raw/native-demo/scan-hardened.json`
- `benchmarks/raw/native-demo/protect.json`
- `benchmarks/raw/native-demo/verify.json`
- `benchmarks/raw/native-demo/compare.json`
- `benchmarks/raw/native-demo/benchmark-baseline.json`
- `benchmarks/raw/native-demo/benchmark-hardened.json`
- `benchmarks/raw/native-demo/symbols-baseline.txt`
- `benchmarks/raw/native-demo/symbols-hardened.txt`
- `benchmarks/raw/native-demo/functional-tests.txt`
- `benchmarks/raw/native-demo/size-runtime-summary.json`
- `benchmarks/results/native-demo-dashboard.html`
