# Large synthetic release-tree benchmark: 10 GiB

Date: 2026-12-17 (UTC). Branch: `main` @ `e511317`. Status: sanitized raw evidence and MEASURED
single-machine results for `nrea scan`, `nrea protect` (staged copy) and `nrea verify` on a
deterministic 10 GiB (10,240 MiB) synthetic release tree, using
[`scripts/large-build-benchmark.ps1`](../scripts/large-build-benchmark.ps1) with the explicit
large-tree policy [`benchmarks/policies/large-build.policy.json`](../benchmarks/policies/large-build.policy.json)
(`max_files: 200000`, `max_total_bytes: 16 GiB`). Runs=1 at this scale; timings are a single
MEASURED run, not a median of three.

Raw evidence: [`benchmarks/raw/large-build-10240mb/`](../benchmarks/raw/large-build-10240mb/)

## 1. Recorded run

| Field | Value |
| --- | --- |
| Generated UTC | 2026-12-17T19:54:07Z |
| OS / PowerShell | Microsoft Windows NT 10.0.19045.0; PowerShell 5.1.19041.6456 |
| CPU / RAM | Intel64 Family 6 Model 186 Stepping 2; 12 logical CPUs; 32,472 MB RAM |
| NREA / Git | `nrea 0.9.0`; `main` @ `e511317` |
| Parameters | `-TotalMB 10240 -Seed 1337 -Runs 1 -OutDir benchmarks\raw\large-build-10240mb -PolicyPath benchmarks\policies\large-build.policy.json`; profile `standard` |
| Synthetic tree | 55,305 files, 10,737,418,240 bytes (10,240.000 MiB), generated in 155,112.408 ms (outside NREA timings) |

For trees above 4 GiB the generator keeps the 4 GiB file-count layout and grows per-file sizes
(`file_scale_mb: 4096`), keeping the bounded 16 MiB manifest reader representative of large-file
builds rather than unbounded file counts.

### Timed operations (MEASURED wall clock, single run)

| Operation | Runs | Raw ms | Median ms | Exit code |
| --- | ---: | ---: | ---: | --- |
| `nrea scan` (baseline tree) | 1 | 71235.682 | **71235.682** | 1 |
| `nrea protect` (staged copy) | 1 | 266115.906 | **266115.906** | 0 |
| `nrea verify` (staged copy) | 1 | 9622.424 | **9622.424** | 0 |

Observed pipeline results: `nrea scan` read 55,305 files / 10,737,418,240 bytes with complete
traversal and 5,126 findings (0 critical, 4,098 high, 1,026 medium, 2 low, 0 info); `nrea protect`
copied 50,180 files / 8,938,900,319 bytes, removed 4, archived 5,121, reduced findings 5,126 -> 0
and wrote the manifest; `nrea verify` returned `ok: true` with 50,180/50,180 verified and 0
missing/modified/unexpected.

### Memory probes (MEASURED, 5 ms sysinfo sampling, one child run each)

| Operation | Peak working set (KiB) |
| --- | ---: |
| `nrea scan` | 81,988 |
| `nrea protect` | 115,080 |
| `nrea verify` | 86,544 |

All 8 evidence files passed path hygiene; the temporary workspace was removed
(`temp_workspace_removed: true`). `summary.json` records `git_commit: e511317`.

## 2. Reproduction

```powershell
powershell -ExecutionPolicy Bypass -File scripts/large-build-benchmark.ps1 `
  -TotalMB 10240 -Seed 1337 -Runs 1 -OutDir "benchmarks\raw\large-build-10240mb" `
  -PolicyPath "benchmarks\policies\large-build.policy.json"
```

## 3. Limits

Synthetic placeholders only, not a real application; single run only (not a median); wall-clock
values include process startup and PowerShell overhead and vary with host load; memory is a 5 ms
sampled peak on a separate child run. The default standard policy's 20,000-file bound was raised
explicitly for this synthetic tree; this is not a change to product defaults. Real applications
and real file mixes remain NOT MEASURED.
