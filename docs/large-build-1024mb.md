# Large synthetic release-tree benchmark: 1 GiB

Date: 2026-12-17 (UTC). Branch: `main` @ `f581059`. Status: sanitized raw evidence and MEASURED
single-machine results for `nrea scan`, `nrea protect` (staged copy) and `nrea verify` on a
deterministic 1 GiB (1,024 MiB) synthetic release tree, using
[`scripts/large-build-benchmark.ps1`](../scripts/large-build-benchmark.ps1).

Raw evidence: [`benchmarks/raw/large-build-1024mb/`](../benchmarks/raw/large-build-1024mb/)

## 1. What this measures

The same deterministic benchmark described in
[`docs/large-build-benchmark.md`](large-build-benchmark.md),
[`docs/large-build-256mb.md`](large-build-256mb.md) and
[`docs/large-build-512mb.md`](large-build-512mb.md) was run at 1,024 MiB on the clean committed
tree (`f581059`). It records wall-clock time (MEASURED) for `nrea scan`, staged `nrea protect` and
`nrea verify`, peak working-set memory sampled every 5 ms through `nrea benchmark --command`, and
path-hygiene/cleanup assertions over all 8 evidence files. No network or paid calls were made.

## 2. Recorded run

| Field | Value |
| --- | --- |
| Generated UTC | 2026-12-17T18:00:43Z |
| OS / PowerShell | Microsoft Windows NT 10.0.19045.0; PowerShell 5.1.19041.6456 |
| CPU / RAM | Intel64 Family 6 Model 186 Stepping 2; 12 logical CPUs; 32,472 MB RAM |
| NREA / Git | `nrea 0.9.0`; `main` @ `f581059` |
| Parameters | `-TotalMB 1024 -Seed 1337 -Runs 3 -OutDir benchmarks\raw\large-build-1024mb`; profile `standard` |

### Synthetic tree

Generated in 27,005.350 ms (MEASURED, outside NREA timings): **13,833 files, 1,073,741,824 bytes
(1,024.000 MiB)**. The deterministic layout scales with `-TotalMB` (binary runtime placeholders,
text/JS chunks, source-map placeholders, PDB-like placeholders and 9 misc files).

### Timed operations (MEASURED wall clock)

| Operation | Runs | Raw ms | Min ms | Median ms | Max ms | Mean ms | Exit codes |
| --- | ---: | --- | ---: | ---: | ---: | ---: | --- |
| `nrea scan` (baseline tree) | 3 | 22345.987, 19591.920, 23770.308 | 19591.920 | **22345.987** | 23770.308 | 21902.738 | 1, 1, 1 |
| `nrea protect` (staged copy) | 3 | 42330.302, 42673.346, 45694.621 | 42330.302 | **42673.346** | 45694.621 | 43566.090 | 0, 0, 0 |
| `nrea verify` (staged copy) | 3 | 1181.935, 1436.320, 1334.353 | 1181.935 | **1334.353** | 1436.320 | 1317.536 | 0, 0, 0 |

Observed pipeline results: `nrea scan` read 13,833 files / 1,073,741,824 bytes with complete
traversal and 1,286 findings (0 critical, 1,026 high, 258 medium, 2 low, 0 info); `nrea protect`
copied 12,548 files / 893,889,704 bytes, removed 4, archived 1,281, reduced findings 1,286 -> 0 and wrote the manifest;
`nrea verify` returned `ok: true` with 12,548/12,548 verified and 0 missing/modified/unexpected.

### Memory probes (MEASURED, 5 ms sysinfo sampling, one child run each)

| Operation | Peak working set (KiB) | Child wall (ms) | Functional |
| --- | ---: | ---: | --- |
| `nrea scan` | 28,036 | 24,087 | 1 passed, 0 failed |
| `nrea protect` | 38,592 | 50,247 | 1 passed, 0 failed |
| `nrea verify` | 27,452 | 2,348 | 1 passed, 0 failed |

### Path hygiene and cleanup

All 8 evidence files passed path hygiene; the temporary workspace was removed
(`temp_workspace_removed: true`). `summary.json` records `git_commit: f581059`.

## 3. Raw evidence and reproduction

Under `benchmarks/raw/large-build-1024mb/`: `summary.json`, `summary.txt`, `scan-baseline.json`,
`protect.json`, `verify.json`, `benchmark-scan.json`, `benchmark-protect.json` and
`benchmark-verify.json`.

```powershell
powershell -ExecutionPolicy Bypass -File scripts/large-build-benchmark.ps1 `
  -TotalMB 1024 -Seed 1337 -Runs 3 -OutDir "benchmarks\raw\large-build-1024mb"
```

## 4. Limits

Synthetic placeholders only, not a real application; wall-clock values include process startup and
PowerShell overhead and vary with host load; memory is a 5 ms sampled peak on a separate child run;
only 3 runs per operation. The 2 GiB run is recorded in [large-build-2048mb.md](large-build-2048mb.md); 4 GiB through 10 GiB are NOT MEASURED.
