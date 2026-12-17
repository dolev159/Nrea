# Large synthetic release-tree benchmark: 2 GiB

Date: 2026-12-17 (UTC). Branch: `main` @ `ec0677b`. Status: sanitized raw evidence and MEASURED
single-machine results for `nrea scan`, `nrea protect` (staged copy) and `nrea verify` on a
deterministic 2 GiB (2,048 MiB) synthetic release tree, using
[`scripts/large-build-benchmark.ps1`](../scripts/large-build-benchmark.ps1) with the explicit
large-tree policy [`benchmarks/policies/large-build.policy.json`](../benchmarks/policies/large-build.policy.json)
(`max_files: 100000`, `max_total_bytes: 16 GiB`; the default 20,000-file policy bound is intentionally
lower and marks a 27,657-file tree incomplete).

Raw evidence: [`benchmarks/raw/large-build-2048mb/`](../benchmarks/raw/large-build-2048mb/)

## 1. Recorded run

| Field | Value |
| --- | --- |
| Generated UTC | 2026-12-17T18:22:29Z |
| OS / PowerShell | Microsoft Windows NT 10.0.19045.0; PowerShell 5.1.19041.6456 |
| CPU / RAM | Intel64 Family 6 Model 186 Stepping 2; 12 logical CPUs; 32,472 MB RAM |
| NREA / Git | `nrea 0.9.0`; `main` @ `ec0677b` |
| Parameters | `-TotalMB 2048 -Seed 1337 -Runs 3 -OutDir benchmarks\raw\large-build-2048mb -PolicyPath benchmarks\policies\large-build.policy.json`; profile `standard` |
| Synthetic tree | 27,657 files, 2,147,483,648 bytes (2,048.000 MiB), generated in 82,119.396 ms (outside NREA timings) |

### Timed operations (MEASURED wall clock)

| Operation | Runs | Raw ms | Min ms | Median ms | Max ms | Mean ms | Exit codes |
| --- | ---: | --- | ---: | ---: | ---: | ---: | --- |
| `nrea scan` (baseline tree) | 3 | 48806.319, 43232.108, 43159.130 | 43159.130 | **43232.108** | 48806.319 | 45065.852 | 1, 1, 1 |
| `nrea protect` (staged copy) | 3 | 98725.771, 93136.272, 88034.214 | 88034.214 | **93136.272** | 98725.771 | 93298.752 | 0, 0, 0 |
| `nrea verify` (staged copy) | 3 | 2999.310, 2607.222, 2484.335 | 2484.335 | **2607.222** | 2999.310 | 2696.956 | 0, 0, 0 |

Observed pipeline results: `nrea scan` read 27,657 files / 2,147,483,648 bytes with complete
traversal and 2,566 findings (0 critical, 2,050 high, 514 medium, 2 low, 0 info); `nrea protect`
copied 25,092 files / 1,787,779,772 bytes, removed 4, archived 2,561, reduced findings 2,566 -> 0
and wrote the manifest; `nrea verify` returned `ok: true` with 25,092/25,092 verified and 0
missing/modified/unexpected.

### Memory probes (MEASURED, 5 ms sysinfo sampling, one child run each)

| Operation | Peak working set (KiB) |
| --- | ---: |
| `nrea scan` | 49,172 |
| `nrea protect` | 67,932 |
| `nrea verify` | 48,872 |

All 8 evidence files passed path hygiene; the temporary workspace was removed
(`temp_workspace_removed: true`). `summary.json` records `git_commit: ec0677b`.

## 2. Reproduction

```powershell
powershell -ExecutionPolicy Bypass -File scripts/large-build-benchmark.ps1 `
  -TotalMB 2048 -Seed 1337 -Runs 3 -OutDir "benchmarks\raw\large-build-2048mb" `
  -PolicyPath "benchmarks\policies\large-build.policy.json"
```

## 3. Limits

Synthetic placeholders only, not a real application; wall-clock values include process startup and
PowerShell overhead and vary with host load; memory is a 5 ms sampled peak on a separate child run;
only 3 runs per operation. The default standard policy's 20,000-file bound was raised explicitly
for this synthetic tree; this is not a change to product defaults. The 4 GiB run is recorded in [large-build-4096mb.md](large-build-4096mb.md); 8 GiB through 10 GiB are NOT MEASURED.
