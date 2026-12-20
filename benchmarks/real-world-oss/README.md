# Real-world public OSS benchmark

Reproducible NREA scans of 50+ public, properly licensed GitHub repositories.

This harness never vendors third-party source trees. It pins each project to
an exact commit SHA, shallow-clones that commit into a work directory outside
the git tree, runs the real `nrea` binary, and writes compact redacted
summaries.

## Files

- `seed.json` — curated public repository list and categories
- `pin.py` — resolves default-branch HEAD SHAs and SPDX licenses
- `manifest.json` — pinned SHAs, licenses, and clone URLs
- `scan-limits.policy.json` — raised scan limits for large public trees
- `run.py` — clone, verify SHA, scan, redact, and write summaries

## Reproduce

```sh
cargo build --release --locked --bin nrea
python3 benchmarks/real-world-oss/pin.py
python3 benchmarks/real-world-oss/run.py --nrea ./target/release/nrea
python3 tools/secret_scan.py --worktree
```

Results:

- `benchmarks/results/real-world-oss-results.json`
- `benchmarks/results/real-world-oss-summary.md`
- `incomplete-root-causes.md` — original 18 incomplete scans, fixes, and remaining fail-closed fixtures

Finding counts on public source checkouts are exposure observations, not
precision or recall. Secret-looking evidence is redacted before summaries
are written.
