# Large synthetic release-tree performance benchmark

Date: 2026-12-16 (UTC). Branch: `feat/protection-cycle15`. Status: script, sanitized raw
evidence, and MEASURED single-machine results for `nrea scan`, `nrea protect` (staged copy),
and `nrea verify` on a deterministic 64 MiB synthetic release tree. The recorded run uses
bounded parallel per-file inspection in `nrea-scan` (working-tree change on top of `88300f5`).

Script: [`scripts/large-build-benchmark.ps1`](../scripts/large-build-benchmark.ps1)
Raw evidence: [`benchmarks/raw/large-build-benchmark/`](../benchmarks/raw/large-build-benchmark/)

## 1. What this measures

The benchmark generates a bounded, deterministic, synthetic release tree in a temporary
directory, runs the standard NREA pipeline against it, and records:

1. **Wall-clock time (MEASURED)** for `nrea scan <tree>`, `nrea protect <tree> --output <staged>`
   (copying into a fresh temp staging directory), and `nrea verify <staged>`.
2. **Peak working-set memory (MEASURED where available)** for the same operations through
   `nrea benchmark <dir> --command "<nrea command>" --runs 1 --json ...`. `nrea benchmark` uses
   the `sysinfo` crate to sample the child process's resident/working-set memory every 5 ms
   and records `memory_peak_kb` plus `memory_measurement`. If sampling yields nothing, the
   script records `null` and `NOT MEASURED` honestly.
3. **Path hygiene and cleanup**: all evidence files are scrubbed of repo, user-profile, temp,
   and workspace paths and asserted free of drive-letter absolute paths and the temp workspace
   name; the temporary workspace is removed in `finally`.

The script does not modify Rust source, does not edit top-level README/CHANGELOG, makes no
network or paid calls, and does not commit or push.

## 2. Recorded run

Environment (from `summary.json`):

| Field | Value |
| --- | --- |
| Generated UTC | 2026-12-17T16:53:19Z |
| OS | Microsoft Windows NT 10.0.19045.0 |
| PowerShell | 5.1.19041.6456 |
| CPU | Intel64 Family 6 Model 186 Stepping 2, GenuineIntel; 12 logical processors |
| RAM | 32,472 MB |
| NREA | `nrea 0.9.0` (release binary with bounded parallel scanning, built-in WASM metadata audit and Unreal `.pak`/`.utoc` auditing) |
| Git | `main` @ `8a88006` |
| Optional external adapters | gitleaks, syft, osv-scanner, trivy, cosign not found on PATH in this environment (skipped by NREA) |

Parameters: `-TotalMB 64 -Seed 1337 -Runs 3 -ProbeTimeoutSecs 600` (defaults; timeout raised for larger runs). Profile: `standard`.

### Synthetic tree

Generated in 2,962.071 ms (MEASURED, not part of NREA timings): **873 files, 67,108,864 bytes
(64.000 MiB)** exactly. The `.wasm` placeholders are valid core WebAssembly v1 modules with a
single bounded custom section, and `.pak` placeholders have no Unreal footer magic so the built-in
Unreal audit treats them as opaque generic binaries (previously random WASM bytes made the built-in
WASM audit mark the scan incomplete).

| Category | Files | Bytes | Examples |
| --- | ---: | ---: | --- |
| Binary runtime placeholders (`.bin`, `.wasm`, `.pak`, `.asset`) | 64 | 36,238,786 | `bin/runtime/native-0000.bin`, `dist/wasm/module-0001.wasm` |
| Text/JS runtime chunks | 720 | 18,119,393 | `dist/assets/chunks/g00/chunk-0000.js` |
| Source-map placeholders (valid JSON with `sources`/`sourcesContent`, < 1 MiB each) | 64 | 5,368,709 | `dist/assets/chunks/g00/chunk-0000.js.map` |
| PDB-like placeholders | 16 | 5,368,709 | `debug/symbols/symbols-0000.pdb` |
| Misc (README/index/locale JSON/runtime pak + source, dev-config, internal-doc, `.gitignore`, sensitive-asset placeholders) | 9 | 2,013,267 | `src/main.ts`, `config/settings.Development.json`, `assets/private-proprietary.bin` |

Counts and sizes scale with `-TotalMB` (4..512; counts keep average per-file sizes roughly
constant, e.g. source maps stay below the 1 MiB policy read bound). File layout, size
distribution, and content are derived from `-Seed`; the generated tree counts and scan report are
recorded in the checked-in evidence.

### Parallel scanning in this run

`nrea-scan` now inspects files on a bounded worker pool using `std::thread::scope` (no new
crates). The default worker count is
`min(std::thread::available_parallelism(), 8, walked.files.len())`; an explicit worker limit
is clamped to `1..=8`. Trees with zero or one file, and any scan resolving to one worker, use
the original sequential path. On this run the synthetic tree has 873 files and the host has
12 logical CPUs, so the scan resolved to **8 workers** for per-file inspection (content
checks, source-map parsing, JAR/PCK/native auditing). Directory traversal and SHA-256 hashing
(`nrea-core::fsutil::walk`) and the optional external adapters remain sequential.

Determinism is preserved by collecting each file's result into an index-addressed slot and
folding slots in the original walked-file order before the existing global finding sort,
ignore-glob filtering, capability aggregation, and completeness-note assembly. Shared
policy/secret-regex/architecture-keyword data is read-only; per-file panics are caught with
`catch_unwind` and returned as an error instead of escaping a worker thread. The recorded run
produced the same 86 findings, asset inventory, completeness state, and exit codes as the
sequential baseline.

### Timed operations (MEASURED wall clock)

Wall-clock values include process startup and PowerShell invocation/pipeline overhead.
Timed runs are sequential; the `scan` exit code 1 is the expected policy gate because the
synthetic tree intentionally contains high-severity findings (maps, dev config, source).

| Operation | Runs | Raw ms | Min ms | Median ms | Max ms | Mean ms | Exit codes |
| --- | ---: | --- | ---: | ---: | ---: | ---: | --- |
| `nrea scan` (baseline tree) | 3 | 3386.562, 4031.032, 2554.901 | 2554.901 | **3386.562** | 4031.032 | 3324.165 | 1, 1, 1 |
| `nrea protect` (staged copy) | 3 | 7589.962, 6267.401, 6616.767 | 6267.401 | **6616.767** | 7589.962 | 6824.710 | 0, 0, 0 |
| `nrea verify` (staged copy) | 3 | 135.235, 92.745, 132.915 | 92.745 | **132.915** | 135.235 | 120.298 | 0, 0, 0 |

Observed pipeline results for the same tree:

- `nrea scan`: 873 files, 67,108,864 bytes, complete traversal (`completeness.complete: true`),
  86 findings (critical 0, high 66, medium 18, low 2, info 0).
- `nrea protect`: copied 788 files / 55,867,764 bytes, removed 4 files, archived 81 files,
  findings 86 -> 0, manifest written. (Protect scans before and after staging, copies the
  runtime tree, moves maps/PDB/sensitive asset to the private archive directory, removes
  source/dev-config/internal-doc/metadata files, and writes the manifest; all of that is
  inside the measured protect time.)
- `nrea verify`: `ok: true`, expected 788, verified 788, missing 0, modified 0, unexpected 0.

### Before/after comparison (MEASURED, single machine, noisy)

The table compares the checked-in baseline evidence from the previous cycle with a fresh
pre-change run on this same machine and the current recorded run. All rows use the same
script defaults (`-TotalMB 64 -Seed 1337 -Runs 3`, profile `standard`).

| Run | NREA / branch | Scan median (raw ms) | Protect median (raw ms) | Verify median (raw ms) | Peak scan / protect / verify (KiB) |
| --- | --- | ---: | ---: | ---: | --- |
| Previously committed raw evidence (`benchmarks/raw/large-build-benchmark/` at `2ca6099`) | 0.7.0 / `feat/protection-cycle12` | 2714.582 (2735.295, 2714.582, 2319.118) | 4859.616 (4859.616, 4343.183, 5265.103) | 83.987 (77.683, 83.987, 88.430) | 10,712 / 11,872 / 7,088 |
| Fresh pre-change local run at `88300f5` (sequential per-file inspection; overwritten by the post-change run, not retained in raw evidence) | 0.8.0 / `feat/protection-cycle15` | 2249.202 (3847.236, 2249.202, 2075.180) | 4072.125 (5850.471, 3873.386, 4072.125) | 82.286 (94.893, 82.286, 72.782) | 9,908 / 10,712 / 7,112 |
| Prior recorded run (parallel per-file inspection, v0.8.0-era evidence) | 0.8.0 / `feat/protection-cycle15` working tree | **1778.275** (1970.723, 1778.275, 1735.113) | **3520.289** (3765.070, 3459.858, 3520.289) | **69.287** (69.287, 71.069, 69.111) | 11,212 / 12,436 / 8,716 |
| Current recorded run (v0.9.0 + built-in Unreal audits, clean commit) | 0.9.0 / `main` @ `8a88006` | **3386.562** (3386.562, 4031.032, 2554.901) | **6616.767** (7589.962, 6267.401, 6616.767) | **132.915** (135.235, 92.745, 132.915) | 12,116 / 13,576 / 7,912 |

The prior v0.8.0-era row was recorded with the same script defaults on the same host; the current
row additionally exercises the built-in WASM metadata audit and built-in Unreal `.pak`/`.utoc`
auditing, so differences are not a clean optimization comparison. Single-machine medians remain
noisy under background load; use the raw per-run values in `summary.json` and the memory probes
below as indicative measurements, not statistically rigorous benchmarks.

### Memory probes (MEASURED via `nrea benchmark --command`)

Each probe is a separate `nrea benchmark <dir> --command "<op>" --runs 1` invocation. The
benchmark's aggregate-hash pass happens before the child run and is outside the recorded
child memory/time. The scan probe adds `--fail-on critical` so the wrapper sees exit code 0
on the intentionally finding-heavy fixture; it does not change scanning work. The verify
probe runs on the last timed staged copy (`protected-run3`).

| Operation | Peak working set (`memory_peak_kb`, KiB) | Child wall (`raw_run_ms`, ms) | Measurement label | Benchmark exit / functional |
| --- | ---: | ---: | --- | --- |
| `nrea scan` | 12,116 | 4,125 | MEASURED (peak working set sampled during functional runs) | 0 / 1 passed, 0 failed |
| `nrea protect` | 13,576 | 9,049 | MEASURED (peak working set sampled during functional runs) | 0 / 1 passed, 0 failed |
| `nrea verify` | 7,912 | 184 | MEASURED (peak working set sampled during functional runs) | 0 / 1 passed, 0 failed |

### Path hygiene and cleanup

- `path_hygiene.passed: true` on all 8 evidence files: `scan-baseline.json`, `protect.json`,
  `verify.json`, `benchmark-scan.json`, `benchmark-protect.json`, `benchmark-verify.json`,
  `summary.json`, `summary.txt`.
- `cleanup.temp_workspace_removed: true`; the temporary workspace under the system temp
  directory was removed and verified absent.

### 128 MiB scale run (MEASURED, clean commit `f59661a`)

A second recorded run uses the same script and deterministic layout with `-TotalMB 128 -Seed 1337 -Runs 3`
and a separate evidence directory: `benchmarks/raw/large-build-128mb/`. The tree is **1,737 files,
134,217,728 bytes (128.000 MiB)**, generated in 2,483.392 ms; it produced 166 findings (130 high,
34 medium, 2 low), `protect` copied 1,572 files / 111,735,893 bytes, removed 4, archived 161, and
`verify` verified 1,572/1,572 files with 0 missing/modified/unexpected.

| Operation | Runs | Raw ms | Min ms | Median ms | Max ms | Mean ms | Peak working set (KiB) |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| `nrea scan` (baseline tree) | 3 | 2660.198, 2849.844, 2757.748 | 2660.198 | **2757.748** | 2849.844 | 2755.930 | 12,596 |
| `nrea protect` (staged copy) | 3 | 5125.650, 5322.896, 5420.665 | 5125.650 | **5322.896** | 5420.665 | 5289.737 | 15,820 |
| `nrea verify` (staged copy) | 3 | 132.470, 128.467, 135.057 | 128.467 | **132.470** | 135.057 | 131.998 | 7,700 |

All 8 evidence files passed path hygiene, the temporary workspace was removed, and the run is
recorded as `main` @ `f59661a` in `benchmarks/raw/large-build-128mb/summary.json` (this rerun
supersedes the earlier dirty-tree run recorded at `8a833c1`). Single-machine, synthetic, 3-run
medians remain noisy and indicative; 512 MiB and 1 GiB are recorded in [large-build-512mb.md](large-build-512mb.md) and [large-build-1024mb.md](large-build-1024mb.md); 2 GiB through 10 GiB are NOT MEASURED.

## 3. Raw evidence

Under `benchmarks/raw/large-build-benchmark/`:

| File | Content |
| --- | --- |
| `summary.json` | Sanitized machine-readable summary: environment, tree composition, timings, memory probes, hygiene, cleanup, caveats. |
| `summary.txt` | Human-readable rendering of the same summary. |
| `scan-baseline.json` | Last timed `nrea scan` JSON report. |
| `protect.json` | Last timed `nrea protect` JSON report. |
| `verify.json` | Last timed `nrea verify` JSON report. |
| `benchmark-scan.json` | `nrea benchmark --command` probe JSON for scan (artifact stats + memory). |
| `benchmark-protect.json` | `nrea benchmark --command` probe JSON for protect. |
| `benchmark-verify.json` | `nrea benchmark --command` probe JSON for verify. |

## 4. Reproducing

From the repository root:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/large-build-benchmark.ps1
```

Optional parameters:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/large-build-benchmark.ps1 `
  -TotalMB 128 -Seed 1337 -Runs 3
```

- `-TotalMB` (default 64, range 4..512): approximate generated tree size in MiB.
- `-Seed` (default 1337): deterministic layout/content seed.
- `-Runs` (default 3, range 1..10): timed runs per operation (protect writes a fresh staged
  copy per run; all copies live in the temp workspace and are removed at the end).
- `-NreaPath`: explicit `nrea` binary; otherwise `target/release/nrea.exe` is used (and built
  with `cargo build --release -p nrea-cli` only if missing).
- `-KeepTemp`: keep the temporary workspace for inspection (default off; evidence records
  cleanup accordingly).

The script checks free space on the temp drive before generating the tree and removes the
workspace in `finally` even on failure.

## 5. Honest limits and caveats

- **Synthetic data, not a real application.** The tree is generated placeholders: random
  binary blobs, generated JS-like text chunks, synthetic source-map JSON, PDB-like headers,
  and a handful of files that exercise removal/archival. It contains no real executables,
  native PE/ELF/Mach-O binaries, JAR/PCK archives, WASM parsing targets, or functional app to
  run. Timings are indicative of NREA's traversal/hashing/copy/manifest path on this kind of
  file mix, not a guarantee for any real release.
- **Single machine, noisy numbers.** All results come from one Windows machine and one local
  filesystem, with 3 sequential runs, no reboot/cache drop, and possible background load.
  Wall-clock includes process startup and PowerShell overhead; protect also includes two
  policy scans plus file copying, archiving/removal, and manifest writing. Treat medians as
  indicative, not statistically rigorous. The fresh pre-change run is reported in this document
  but its raw JSON was overwritten by the post-change run; the old cycle-12 baseline remains
  available in git history.
- **Parallel scanning scope.** Only per-file inspection in `nrea-scan` is parallelized
  (bounded to at most 8 scoped worker threads). Directory walking, SHA-256 hashing, external
  adapters, and report post-processing remain sequential. Parallel I/O and buffering can
  raise peak working-set memory (observed in the memory probes above), and small trees or
  single-CPU hosts take the sequential path. Output ordering and report contents are designed
  to be identical to sequential scanning, but the timings here are measured on a 12-logical-CPU
  host with cached local files.
- **Environment-dependent scanning.** Optional external adapters (gitleaks, syft,
  osv-scanner, trivy, cosign) were not installed, so they were skipped. A machine with those
  tools installed will spend additional time in scan/protect. Filesystem cache state and
  antivirus/indexing activity also affect timings.
- **Memory is sampled, not exact.** `nrea benchmark`/`sysinfo` samples working set every
  5 ms during a separate one-run child invocation; spikes shorter than the sampling interval
  may be missed. The memory probe is not averaged across runs, and its child wall time can
  differ from the timed medians (for example, the protect probe was 3,961 ms vs. median
  3,520 ms). It is a sampled peak, not an exact high-water mark.
- **Policy gate exit codes.** Timed `nrea scan` exits 1 by design on this fixture (default
  `standard` profile fails on high findings). That is a policy result, not a crash; protect
  resolves the findings and exits 0, and verify exits 0 with `ok: true`.
- **Determinism scope.** File counts, paths, and size allocation are deterministic from
  `-TotalMB` and `-Seed`; content bytes use seeded `.NET System.Random`, so bit-for-bit
  output is expected within the same PowerShell/.NET runtime but is not guaranteed across
  runtime versions. The recorded artifact SHA-256 is included for comparison.
- **Windows-first script.** The script is PowerShell 5.1-compatible and written to avoid
  Windows-only APIs where practical, but it was only executed on Windows in this cycle.
- **Hygiene scope.** Path hygiene checks scrub/assert local absolute paths and the temp
  workspace name in generated evidence; they are not a general secret scanner. The synthetic
  fixture contains no secrets, and no real customer data is used.
