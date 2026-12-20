# Unseen public licensed dataset

Brand-new evaluation set of public, properly licensed repositories and npm
release artifacts. Every project is absent from the 70-repo
`benchmarks/real-world-oss/` list and from the 1,423-case scanner corpus.

This harness never vendors third-party source trees. It pins each project to
an exact commit SHA or npm tarball SHA-256, inspects files **before** any
scanner runs, freezes ground-truth labels, then evaluates the real
`./target/release/nrea` binary.

## Files

- `seed.json` — curated unseen public list
- `pin.py` — resolves SHAs, licenses, and npm tarball hashes
- `manifest.json` — pinned inputs
- `labeling-policy.md` — independent ground-truth policy
- `inspect.py` — clone/extract, inspect, freeze labels (does not run NREA)
- `labels.json` — frozen positive/negative cases with file SHA-256
- `inspection-evidence.json` — per-project inspection notes
- `scan-limits.policy.json` — raised limits; built-in secret scan on, adapter hits scored separately
- `run.py` — scan and score against the frozen labels
- `results/` — committed MEASURED summaries

## Reproduce

```sh
cargo build --release --locked --bin nrea
python3 benchmarks/unseen-public/pin.py
python3 benchmarks/unseen-public/inspect.py
python3 benchmarks/unseen-public/run.py --nrea ./target/release/nrea
python3 tools/secret_scan.py --worktree
```

Finding counts on unlabeled paths are observations, not precision or recall.
