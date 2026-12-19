# NREA performance results

Measured: `2026-12-19T23:57:26Z`
Label: `after`
Binary: `/agent/repos/Nrea/target/release/nrea`
Git HEAD: `c124bc48414fc299e5226a1e8824e1537e0f630f`

## Machine

- OS: Linux-6.12.120+-x86_64-with-glibc2.39
- CPU: Intel(R) Xeon(R) Processor (4 logical CPUs)
- Memory: 16387308 KiB MemTotal
- Python: 3.12.3
- rustc: rustc 1.100.1 (20ddd0171 2026-11-25)

These numbers are MEASURED on this machine with the commands recorded in the raw JSON.
They are not a claim about other hardware, CI runners, or production game builds.

## Startup latency

- Command: `nrea --no-config --version`
- Median wall time: 0.001260 s
- Median CPU utilization: 0.75
- Peak RSS (max of runs): 18156 KiB

## Scan throughput

| Artifact | Files | Bytes | Median wall (s) | CPU util | Files/s | MiB/s | Peak RSS KiB | JSON bytes |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| small | 11 | 2605 | 0.0035 | 1.10 | 3103.1 | 0.70 | 18156 | 13500 |
| medium | 401 | 819267 | 0.0097 | 2.13 | 41413.7 | 80.69 | 18156 | 104431 |
| large | 4001 | 16384067 | 0.0860 | 2.54 | 46519.7 | 181.67 | 18344 | 975637 |

## Protect / verify (small fixture)

- Protect median wall: 0.0058 s
- Protect median CPU utilization: 1.08
- Verify median wall: 0.0013 s
- Verify median CPU utilization: 0.88
- Output size / source size median ratio: 2.4012

## Concurrent scans

- Workers: 4, jobs: 8
- Wall time: 0.0448 s
- Jobs/s: 178.59
- Median per-job CPU utilization: 0.93

## Synthetic VM workload

- Source: `/agent/repos/Nrea/fixtures/sample-game/logic/license.nrea` (232 bytes)
- Module size: 269438 bytes (ratio 1161.37)
- Compile median: 0.0045 s
- Unprotected eval median: 0.001259 s
- Protected run median: 0.004495 s
- Run/eval overhead ratio: 3.57
- Correctness (eval vs run): PASS

## Limitations

- Peak RSS and CPU come from `os.wait4`/`rusage` after the child exits, with `/proc`
  sampling as a secondary peak while the process is alive. Very short commands still
  depend on kernel accounting; RSS is reported in KiB on Linux.
- CPU utilization is process CPU time divided by wall time and can exceed 1.0 when
  the scanner uses multiple worker threads.
- Synthetic trees are generated `.dat` files, not real Unity/Unreal/Godot releases.
- VM measurements use the harmless `license.nrea` fixture, not native machine code.
- Allocator counts (`memory allocations`) are NOT MEASURED; RSS is the memory metric.
- Results are single-machine and will vary with load, filesystem cache, and CPU model.

## Reproduce

```bash
cargo build --release --locked -p nrea-cli
python3 scripts/bench_performance.py --bin target/release/nrea --label after --write-results
```


## Before / after

Both columns are MEASURED on the same machine. `before` is the pre-change
`c124bc48414fc299e5226a1e8824e1537e0f630f` release binary. `after` is the post-change binary.
Small deltas within run-to-run noise are not claimed as speedups.

| Metric | Before | After | Delta (after - before) |
|---|---:|---:|---:|
| startup median wall (s) | 0.001252 | 0.001260 | +0.000008 |
| small scan median wall (s) | 0.003577 | 0.003545 | -0.000033 |
| medium scan median wall (s) | 0.009711 | 0.009683 | -0.000028 |
| large scan median wall (s) | 0.080831 | 0.086007 | +0.005176 |
| protect median wall (s) | 0.005932 | 0.005824 | -0.000108 |
| VM run median wall (s) | 0.004513 | 0.004495 | -0.000018 |
| small scan peak RSS (KiB) | 18008.000000 | 18156.000000 | +148.000000 |
| medium scan peak RSS (KiB) | 18008.000000 | 18156.000000 | +148.000000 |
| large scan peak RSS (KiB) | 18268.000000 | 18344.000000 | +76.000000 |

- Before VM correctness: PASS
- After VM correctness: PASS

Raw files: `benchmarks/performance/raw/before.json`, `benchmarks/performance/raw/after.json`.
