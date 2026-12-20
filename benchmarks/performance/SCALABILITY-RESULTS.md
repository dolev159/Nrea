# Scalability lab results

Measured: `2026-12-20T01:24:04Z`  
Binary: `nrea 1.3.1`  
Measurement: **MEASURED**

These numbers are from this VM only. They are not a claim about other hardware.

## Startup

- Cold `--version`: 0.001844 s, RSS 4224 KiB
- Warm `--version` median: 0.001633 s (IQR 4.3e-05)

## File-count scaling

| Files | Median s | IQR s | Files/s | MiB/s | Peak RSS KiB | Complete |
|---:|---:|---:|---:|---:|---:|---|
| 100 | 0.004925 | 0.000138 | 20304.569 | 4.957 | 7208.0 | True |
| 1000 | 0.016739 | 0.000483 | 59740.725 | 14.585 | 8480.0 | True |
| 10000 | 0.142477 | 0.00232 | 70186.767 | 17.135 | 19676.0 | True |
| 50000 | 0.723027 | 0.049728 | 69153.711 | 16.883 | 67388.0 | True |
| 100000 | 1.449567 | 0.067675 | 68986.118 | 16.842 | 128800.0 | True |

## Byte-size scaling

| Bytes | Files | Median s | IQR s | MiB/s | Peak RSS KiB | Complete |
|---:|---:|---:|---:|---:|---:|---|
| 10485760 | 10 | 0.029046 | 0.004432 | 344.281 | 21772.0 | True |
| 104857600 | 100 | 0.213155 | 0.009284 | 469.142 | 25616.0 | True |
| 524288000 | 500 | 1.07048 | 0.129059 | 467.08 | 29020.0 | True |

## Report generation, concurrency, memory

- JSON+HTML report median: 0.018242 s (IQR 0.000507)
- Concurrent 4 workers / 8 jobs: 0.089105 s wall, 89.781 jobs/s
- Repeated 10k-file scans RSS drift: 420 KiB

## Regression budgets

Ceilings are `max(2.5 × median, median + 5 × IQR + 0.01)` from this MEASURED run.

- `startup_warm_seconds`: median 0.001633, ceiling 0.011848
- `scan_1000_seconds`: median 0.016739, ceiling 0.041848
- `scan_10000_seconds`: median 0.142477, ceiling 0.356192
- `scan_10000_peak_rss_kb`: median 19676.0, ceiling 49190.0

## Reproduce

```sh
cargo build --release --locked --bin nrea
python3 benchmarks/performance/run_scalability.py --nrea ./target/release/nrea
```

