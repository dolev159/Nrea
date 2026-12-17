# Large synthetic release-tree benchmark: 256 MiB

Date: 2026-12-17 (UTC). Branch: `main` @ `8428137`. Status: sanitized raw evidence and
MEASURED single-machine results for `nrea scan`, `nrea protect` (staged copy), and `nrea verify`
on a deterministic 256 MiB synthetic release tree, using the existing benchmark script
[`scripts/large-build-benchmark.ps1`](../scripts/large-build-benchmark.ps1).

Raw evidence: [`benchmarks/raw/large-build-256mb/`](../benchmarks/raw/large-build-256mb/)

## 1. What this measures

The same deterministic benchmark described in
[`docs/large-build-benchmark.md`](large-build-benchmark.md) was run at 256 MiB on the clean
committed tree (`8428137`). It records:

1. **Wall-clock time (MEASURED)** for `nrea scan <tree>`, `nrea protect <tree> --output <staged>`
   (fresh temp staging directory per run), and `nrea verify <staged>`.
2. **Peak working-set memory (MEASURED)** through `nrea benchmark <dir> --command "<nrea command>"`
   (`sysinfo` working-set sampling every 5 ms, one child run per operation).
3. **Path hygiene and cleanup**: all 8 evidence files are scrubbed/asserted free of repo, user,
   temp, and workspace absolute paths and the temp workspace name; the temp workspace is removed
   in `finally`.

The run made no network or paid calls, did not modify Rust source or shared docs, and did not
commit or push.

## 2. Recorded run

Environment (from `summary.json`):

| Field | Value |
| --- | --- |
| Generated UTC | 2026-12-17T17:36:51Z |
| OS | Microsoft Windows NT 10.0.19045.0 |
| PowerShell | 5.1.19041.6456 |
| CPU | Intel64 Family 6 Model 186 Stepping 2, GenuineIntel; 12 logical processors |
| RAM | 32,472 MB |
| NREA | `nrea 0.9.0` |
| Git | `main` @ `8428137` |
| Optional external adapters | gitleaks, syft, osv-scanner, trivy, cosign not found on PATH in this environment (skipped by NREA) |

Parameters: `-TotalMB 256 -Seed 1337 -Runs 3 -OutDir benchmarks\raw\large-build-256mb`
(`-ProbeTimeoutSecs 600` default). Profile: `standard`.

### Synthetic tree

Generated in 13,756.064 ms (MEASURED, not part of NREA timings): **3,465 files, 268,435,456 bytes
(256.000 MiB)** exactly. Same deterministic layout/content scheme as the 64 MiB and 128 MiB runs
(seeded placeholders; valid minimal WASM v1 headers with a bounded custom section; opaque `.pak`
placeholders; source maps below the 1 MiB policy read bound).

| Category | Files | Bytes | Examples |
| --- | ---: | ---: | --- |
| Binary runtime placeholders (`.bin`, `.wasm`, `.pak`, `.asset`) | 256 | 144,955,146 | `bin/runtime/native-0000.bin`, `dist/wasm/module-0001.wasm` |
| Text/JS runtime chunks | 2,880 | 72,477,573 | `dist/assets/chunks/g00/chunk-0000.js` |
| Source-map placeholders | 256 | 21,474,836 | `dist/assets/chunks/g00/chunk-0000.js.map` |
| PDB-like placeholders | 64 | 21,474,836 | `debug/symbols/symbols-0000.pdb` |
| Misc (README/index/locale JSON/runtime pak + source, dev-config, internal-doc, `.gitignore`, sensitive-asset placeholders) | 9 | 8,053,065 | `src/main.ts`, `config/settings.Development.json`, `assets/private-proprietary.bin` |

### Timed operations (MEASURED wall clock)

Wall-clock values include process startup and PowerShell invocation/pipeline overhead. Timed runs
are sequential; the `scan` exit code 1 is the expected policy gate on the intentionally
finding-heavy fixture.

| Operation | Runs | Raw ms | Min ms | Median ms | Max ms | Mean ms | Exit codes |
| --- | ---: | --- | ---: | ---: | ---: | ---: | --- |
| `nrea scan` (baseline tree) | 3 | 15365.593, 12860.086, 11362.149 | 11362.149 | **12860.086** | 15365.593 | 13195.943 | 1, 1, 1 |
| `nrea protect` (staged copy) | 3 | 37937.885, 18874.096, 26199.649 | 18874.096 | **26199.649** | 37937.885 | 27670.543 | 0, 0, 0 |
| `nrea verify` (staged copy) | 3 | 795.931, 468.769, 786.259 | 468.769 | **786.259** | 795.931 | 683.653 | 0, 0, 0 |

Observed pipeline results for the same tree:

- `nrea scan`: 3,465 files, 268,435,456 bytes, complete traversal
  (`completeness.complete: true`), 326 findings (critical 0, high 258, medium 66, low 2, info 0).
- `nrea protect`: copied 3,140 files / 223,472,152 bytes, removed 4 files, archived 321 files,
  findings 326 -> 0, manifest written.
- `nrea verify`: `ok: true`, expected 3,140, verified 3,140, missing 0, modified 0, unexpected 0.

### Memory probes (MEASURED via `nrea benchmark --command`)

Each probe is a separate one-child-run invocation; the benchmark aggregate-hash pass is outside
the recorded child time/memory. The scan probe adds `--fail-on critical` so the wrapper sees
exit code 0 on the finding-heavy fixture; the verify probe runs on the last timed staged copy
(`protected-run3`).

| Operation | Peak working set (`memory_peak_kb`, KiB) | Child wall (`raw_run_ms`, ms) | Measurement label | Benchmark exit / functional |
| --- | ---: | ---: | --- | --- |
| `nrea scan` | 14,964 | 11,756 | MEASURED (peak working set sampled during functional runs) | 0 / 1 passed, 0 failed |
| `nrea protect` | 18,852 | 27,553 | MEASURED (peak working set sampled during functional runs) | 0 / 1 passed, 0 failed |
| `nrea verify` | 10,868 | 630 | MEASURED (peak working set sampled during functional runs) | 0 / 1 passed, 0 failed |

### Path hygiene and cleanup

- `path_hygiene.passed: true` on all 8 evidence files: `scan-baseline.json`, `protect.json`,
  `verify.json`, `benchmark-scan.json`, `benchmark-protect.json`, `benchmark-verify.json`,
  `summary.json`, `summary.txt`.
- `cleanup.temp_workspace_removed: true`, `keep_temp_requested: false`; the temporary workspace
  under the system temp directory was removed and verified absent.
- `git_commit: 8428137` recorded in `summary.json` (tree was clean at `8428137` when the run
  started).

## 3. Raw evidence

Under `benchmarks/raw/large-build-256mb/` (8 files):

| File | Content |
| --- | --- |
| `summary.json` | Sanitized machine-readable summary: environment, tree composition, timings, memory probes, hygiene, cleanup, caveats. |
| `summary.txt` | Human-readable rendering of the same summary. |
| `scan-baseline.json` | Last timed `nrea scan` JSON report. |
| `protect.json` | Last timed `nrea protect` JSON report. |
| `verify.json` | Last timed `nrea verify` JSON report. |
| `benchmark-scan.json` | `nrea benchmark --command` probe JSON for scan. |
| `benchmark-protect.json` | `nrea benchmark --command` probe JSON for protect. |
| `benchmark-verify.json` | `nrea benchmark --command` probe JSON for verify. |

## 4. Reproducing

From the repository root:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/large-build-benchmark.ps1 `
  -TotalMB 256 -Seed 1337 -Runs 3 -OutDir "benchmarks\raw\large-build-256mb"
```

## 5. Honest limits and caveats

- **Synthetic data, not a real application.** Generated placeholders only: random binary blobs,
  JS-like text chunks, synthetic source-map JSON, PDB-like headers, and a few files exercising
  removal/archival. No real executables, real native binaries, archives, or runnable app.
- **Single machine, 3-run noisy numbers.** One Windows host, one local filesystem, 3 sequential
  runs, no reboot/cache drop, possible background load. Protect raw times ranged 18.9 s to 37.9 s
  across the 3 runs; medians are indicative, not statistically rigorous.
- **Memory is sampled, not exact.** `sysinfo` working set sampled every 5 ms on a separate one-run
  child invocation; short spikes may be missed. It is a sampled peak, not an exact high-water mark.
- **Policy gate exit codes.** Timed `nrea scan` exits 1 by design on this fixture; protect and
  verify exit 0.
- **Scale limits.** 64 MiB, 128 MiB, 256 MiB, 512 MiB and 1 GiB have recorded evidence (see [512 MiB](large-build-512mb.md) and [1 GiB](large-build-1024mb.md)). **2 GiB through 10 GiB
  are NOT MEASURED.** The script itself is bounded to `-TotalMB` 4..512, so runs above 512 MiB
  are not supported by this script as written.
