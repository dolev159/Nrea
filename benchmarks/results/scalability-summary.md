# Scalability lab results

Measured: `2026-12-20T13:16:02Z`  
Binary: `nrea 2.0.0`  
Measurement: **MEASURED**

These numbers are from this VM only. They are not a claim about other hardware.

## Startup

- Cold `--version`: 0.001829 s, RSS 4328 KiB
- Warm `--version` median: 0.001806 s (IQR 9.6e-05)

## File-count scaling

| Files | Median s | IQR s | Files/s | MiB/s | Peak RSS KiB | Complete |
|---:|---:|---:|---:|---:|---:|---|
| 100 | 0.005059 | 0.000145 | 19766.752 | 4.826 | 7856.0 | True |
| 1000 | 0.016027 | 0.000534 | 62394.709 | 15.233 | 9432.0 | True |
| 10000 | 0.127936 | 0.008238 | 78164.082 | 19.083 | 22492.0 | True |
| 50000 | 0.659053 | 0.045944 | 75866.433 | 18.522 | 88476.0 | True |
| 100000 | 1.382973 | 0.023697 | 72307.992 | 17.653 | 156604.0 | True |

## Byte-size scaling

| Bytes | Files | Median s | IQR s | MiB/s | Peak RSS KiB | Complete |
|---:|---:|---:|---:|---:|---:|---|
| 10485760 | 10 | 0.023741 | 0.001562 | 421.212 | 22300.0 | True |
| 104857600 | 100 | 0.151942 | 0.005002 | 658.146 | 26508.0 | True |
| 524288000 | 500 | 0.722155 | 0.02857 | 692.372 | 28168.0 | True |

## Report generation, concurrency, memory

- JSON+HTML report median: 0.020103 s (IQR 0.001518)
- Concurrent 4 workers / 8 jobs: 0.088116 s wall, 90.79 jobs/s
- Repeated 10k-file scans RSS drift: 388 KiB

## Regression budgets

Ceilings are `max(2.5 × median, median + 5 × IQR + 0.01)` from this MEASURED run.

- `startup_warm_seconds`: median 0.001806, ceiling 0.012286
- `scan_1000_seconds`: median 0.016027, ceiling 0.040067
- `scan_10000_seconds`: median 0.127936, ceiling 0.31984
- `scan_10000_peak_rss_kb`: median 22492.0, ceiling 56230.0

## Reproduce

```sh
cargo build --release --locked --bin nrea
python3 benchmarks/performance/run_scalability.py --nrea ./target/release/nrea
```

