# Large synthetic release-tree benchmark: 4 GiB

Date: 2026-12-17 (UTC). Branch: `main` @ `f5627bc`. Status: sanitized raw evidence and MEASURED
single-machine results for `nrea scan`, `nrea protect` (staged copy) and `nrea verify` on a
deterministic 4 GiB (4,096 MiB) synthetic release tree, using
[`scripts/large-build-benchmark.ps1`](../scripts/large-build-benchmark.ps1) with the explicit
large-tree policy [`benchmarks/policies/large-build.policy.json`](../benchmarks/policies/large-build.policy.json)
(`max_files: 100000`, `max_total_bytes: 16 GiB`).

Raw evidence: [`benchmarks/raw/large-build-4096mb/`](../benchmarks/raw/large-build-4096mb/)

## 1. Recorded run

| Field | Value |
| --- | --- |
| Generated UTC | 2026-12-17T18:52:13Z |
| OS / PowerShell | Microsoft Windows NT 10.0.19045.0; PowerShell 5.1.19041.6456 |
| CPU / RAM | Intel64 Family 6 Model 186 Stepping 2; 12 logical CPUs; 32,472 MB RAM |
| NREA / Git | `nrea 0.9.0`; `main` @ `f5627bc` (clean at run start) |
| Parameters | `-TotalMB 4096 -Seed 1337 -Runs 3 -OutDir benchmarks\raw\large-build-4096mb -PolicyPath benchmarks\policies\large-build.policy.json`; profile `standard` |
| Synthetic tree | 55,305 files, 4,294,967,296 bytes (4,096.000 MiB), generated in 102,193.461 ms (outside NREA timings) |

### Timed operations (MEASURED wall clock)

| Operation | Runs | Raw ms | Min ms | Median ms | Max ms | Mean ms | Exit codes |
| --- | ---: | --- | ---: | ---: | ---: | ---: | --- |
| `nrea scan` (baseline tree) | 3 | 69228.846, 73684.859, 93195.786 | 69228.846 | **73684.859** | 93195.786 | 78703.164 | 1, 1, 1 |
| `nrea protect` (staged copy) | 3 | 165865.212, 168297.727, 184057.935 | 165865.212 | **168297.727** | 184057.935 | 172740.291 | 0, 0, 0 |
| `nrea verify` (staged copy) | 3 | 4815.442, 6139.413, 7237.365 | 4815.442 | **6139.413** | 7237.365 | 6064.073 | 0, 0, 0 |

Observed pipeline results: `nrea scan` read 55,305 files / 4,294,967,296 bytes with complete
traversal and 5,126 findings (0 critical, 4,098 high, 1,026 medium, 2 low, 0 info); `nrea protect`
copied 50,180 files / 3,575,559,909 bytes, removed 4, archived 5,121, reduced findings 5,126 -> 0
and wrote the manifest; `nrea verify` returned `ok: true` with 50,180/50,180 verified and 0
missing/modified/unexpected.

### Memory probes (MEASURED, 5 ms sysinfo sampling, one child run each)

| Operation | Peak working set (KiB) |
| --- | ---: |
| `nrea scan` | 80,068 |
| `nrea protect` | 123,588 |
| `nrea verify` | 87,044 |

All 8 evidence files passed path hygiene; the temporary workspace was removed
(`temp_workspace_removed: true`). `summary.json` records `git_commit: f5627bc`.

## 2. Reproduction

```powershell
powershell -ExecutionPolicy Bypass -File scripts/large-build-benchmark.ps1 `
  -TotalMB 4096 -Seed 1337 -Runs 3 -OutDir "benchmarks\raw\large-build-4096mb" `
  -PolicyPath "benchmarks\policies\large-build.policy.json"
```

## 3. Limits

Synthetic placeholders only, not a real application; wall-clock values include process startup and
PowerShell overhead and vary with host load; memory is a 5 ms sampled peak on a separate child run;
only 3 runs per operation. The default standard policy's 20,000-file bound was raised explicitly
for this synthetic tree; this is not a change to product defaults. The 8 GiB run is recorded in [large-build-8192mb.md](large-build-8192mb.md); 10 GiB is NOT MEASURED.
