# Raw evidence

Large scan dumps under this directory are regenerable and are not tracked in git.
Keep compact summaries in `benchmarks/results/`. Recreate raw outputs with the
scripts under `scripts/` (for example `scripts/run-benchmarks.ps1`,
`scripts/compare_bla.py`, and `scripts/compare_public_corpus.py`).

A few small fixtures stay tracked because tests or the evidence card read them:

- `generic-release/scan-baseline.json` and the six `generic-release/llm-*.json` runs
- `javascript-demo/llm-*.json` and `dotnet-demo/llm-*.json` (AI Shield classification runs)
- `large-build-256mb/summary.json`
- `unity-il2cpp-real/adapter-real-metadata-scan.json`
- `unity-assetbundle-real/adapter-real-dir-scan.json`
- `server-isolation-demo/markers/`
- `native-demo/path-remap/`

Historical notes about older dry-run wording apply only to regenerated snapshots.
