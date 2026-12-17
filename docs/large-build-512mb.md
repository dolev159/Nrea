# Large synthetic release-tree benchmark: 512 MiB

Date: 2026-12-17 (UTC). Branch: `main` @ `1eaf7c8`. Status: sanitized raw evidence and MEASURED
single-machine results for `nrea scan`, `nrea protect` (staged copy) and `nrea verify` on a
deterministic 512 MiB synthetic release tree, using
[`scripts/large-build-benchmark.ps1`](../scripts/large-build-benchmark.ps1).

Raw evidence: [`benchmarks/raw/large-build-512mb/`](../benchmarks/raw/large-build-512mb/)

## 1. What this measures

The same deterministic benchmark described in
[`docs/large-build-benchmark.md`](large-build-benchmark.md) and
[`docs/large-build-256mb.md`](large-build-256mb.md) was run at 512 MiB on the clean committed tree
(`1eaf7c8`). It records wall-clock time (MEASURED) for `nrea scan`, staged `nrea protect` and
`nrea verify`, peak working-set memory sampled every 5 ms through `nrea benchmark --command`, and
path-hygiene/cleanup assertions over all 8 evidence files. No network or paid calls were made.

## 2. Recorded run

| Field | Value |
| --- | --- |
| Generated UTC | 2026-12-17T17:55:16Z |
| OS / PowerShell | Microsoft Windows NT 10.0.19045.0; PowerShell 5.1.19041.6456 |
| CPU / RAM | Intel64 Family 6 Model 186 Stepping 2; 12 logical CPUs; 32,472 MB RAM |
| NREA / Git | `nrea 0.9.0`; `main` @ `1eaf7c8` |
| Parameters | `-TotalMB 512 -Seed 1337 -Runs 3 -OutDir benchmarks\raw\large-build-512mb`; profile `standard` |

### Synthetic tree

Generated in 14,033.702 ms (MEASURED, outside NREA timings): **6,921 files, 536,870,912 bytes
(512.000 MiB)**. Categories: binary runtime placeholders 512 files / 289,910,292 B; text/JS runtime
chunks 5,760 files / 144,955,146 B; source-map placeholders 512 files / 42,949,672 B; PDB-like
placeholders 128 files / 42,949,672 B; misc 9 files / 16,106,130 B.

### Timed operations (MEASURED wall clock)

| Operation | Runs | Raw ms | Min ms | Median ms | Max ms | Mean ms | Exit codes |
| --- | ---: | --- | ---: | ---: | ---: | ---: | --- |
| `nrea scan` (baseline tree) | 3 | 10862.296, 10999.186, 10327.462 | 10327.462 | **10862.296** | 10999.186 | 10729.648 | 1, 1, 1 |
| `nrea protect` (staged copy) | 3 | 21902.173, 19486.597, 21353.343 | 19486.597 | **21353.343** | 21902.173 | 20914.038 | 0, 0, 0 |
| `nrea verify` (staged copy) | 3 | 609.802, 512.295, 647.487 | 512.295 | **609.802** | 647.487 | 589.861 | 0, 0, 0 |

Observed pipeline results: `nrea scan` read 6,921 files / 536,870,912 bytes with complete traversal
and 646 findings (0 critical, 514 high, 130 medium, 2 low, 0 info); `nrea protect` copied 6,276
files / 446,944,670 bytes, removed 4, archived 641, reduced findings 646 -> 0 and wrote the
manifest; `nrea verify` returned `ok: true` with 6,276/6,276 verified and 0 missing/modified/
unexpected.

### Memory probes (MEASURED, 5 ms sysinfo sampling, one child run each)

| Operation | Peak working set (KiB) | Child wall (ms) | Functional |
| --- | ---: | ---: | --- |
| `nrea scan` | 19,960 | 10,934 | 1 passed, 0 failed |
| `nrea protect` | 25,908 | 20,505 | 1 passed, 0 failed |
| `nrea verify` | 14,628 | 585 | 1 passed, 0 failed |

### Path hygiene and cleanup

All 8 evidence files passed path hygiene; the temporary workspace was removed
(`temp_workspace_removed: true`). `summary.json` records `git_commit: 1eaf7c8`.

## 3. Raw evidence and reproduction

Under `benchmarks/raw/large-build-512mb/`: `summary.json`, `summary.txt`, `scan-baseline.json`,
`protect.json`, `verify.json`, `benchmark-scan.json`, `benchmark-protect.json` and
`benchmark-verify.json`.

```powershell
powershell -ExecutionPolicy Bypass -File scripts/large-build-benchmark.ps1 `
  -TotalMB 512 -Seed 1337 -Runs 3 -OutDir "benchmarks\raw\large-build-512mb"
```

## 4. Limits

Synthetic placeholders only, not a real application; wall-clock values include process startup and
PowerShell overhead and vary with host load; memory is a 5 ms sampled peak on a separate child run;
only 3 runs per operation. The 1 GiB run is recorded separately in [large-build-1024mb.md](large-build-1024mb.md); 2 GiB through 10 GiB are NOT MEASURED.
