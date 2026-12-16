# Human software-understanding task pack (first-party synthetic fixtures)

These tasks mirror the deterministic AI Shield task suites (`*.json` in this folder) so
human participants and AI models can be evaluated with equivalent definitions and budgets.

## Harness

Runnable harness: `scripts/human-benchmark.py` (Python 3.12 stdlib only).
Protocol, scoring, schema, and aggregation rules: `docs/human-benchmark.md`.
Facilitator guide and ethics/privacy checklist: `benchmarks/human/README.md`.
Optional staging wrapper: `benchmarks/human/run-session.ps1`.
Harness tests: `benchmarks/human/test_human_harness.py`.

## Protocol
- Participants receive ONLY the release artifact directory (no repository, no task JSON, no internet).
- Budget: 15 minutes per task (`--per-task-seconds`, default 900), unlimited reading of artifact
  files, no disassembly tools required (participants may use text/hex tools and standard language
  runtimes).
- The harness prints only task ID and description (never `expected_contains`, `marker`, ground
  truth, or the hidden variant label). Ground truth is computed by the same deterministic oracle
  as `scripts/run-ai-benchmark.py`.
- Answering on stdin: multiline answer ended by a line containing only `.`; enter a line
  containing only `SKIP` to skip. If the information is not present, answer exactly `ABSENT`.
- Scoring: when the information is present, success requires every `expected_contains` string in
  the answer (case-insensitive) and the answer must not start with `SKIP` (`recovered=true`).
  When absent, success requires the answer to start with `ABSENT` (case-insensitive). Skipped or
  timed-out tasks fail; exceeding the per-task budget auto-fails the task.
- Record: task ID, artifact variant (baseline or NREA-protected, stored only in result metadata as
  `hidden_variant`), success (true/false), wall-clock seconds, and the participant's answer/evidence.
- A task succeeds only if the participant identifies the requested information correctly; guesses
  without evidence count as failure.
- Do not tell participants which variant they received; stage artifacts under neutral directory
  names and use neutral output filenames.
- Use anonymous participant IDs only (`P01`, `anon-01`); never record real names, emails, or
  personal paths. No audio/video/screen recording without explicit consent.

## Exact commands

Self-test (scripted mock participant in a temp dir, labelled `SELF-TEST (not human)`; never
written to `benchmarks/raw/human/`):

```powershell
python scripts\human-benchmark.py --self-test
python benchmarks\human\test_human_harness.py
```

Real session (example: dotnet-demo baseline; stage a neutral temp directory first, see
`benchmarks/human/README.md`):

```powershell
python scripts\human-benchmark.py `
  --release <neutral staged artifact dir> `
  --tasks benchmarks\tasks\dotnet-demo.json `
  --participant P01 `
  --hidden-variant baseline `
  --out benchmarks\raw\human\P01-dotnet-session-01.json
```

Or use the wrapper for baseline or protected staging:

```powershell
powershell -ExecutionPolicy Bypass -File benchmarks\human\run-session.ps1 `
  -Fixture dotnet-demo -Variant protected -Participant P02 `
  -Out benchmarks\raw\human\P02-dotnet-session-01.json
```

Aggregate real human session files (rejects self-test files):

```powershell
python scripts\human-benchmark.py --aggregate `
  benchmarks\raw\human\P01-dotnet-session-01.json `
  benchmarks\raw\human\P02-dotnet-session-01.json `
  --out benchmarks\raw\human\combined-dotnet.json
```

Task suite files: `generic-release.json`, `javascript-demo.json`, `dotnet-demo.json` in this
folder. Fixture baseline directories: `fixtures/generic-release`, `fixtures/javascript-demo`,
and `fixtures/dotnet-demo/artifacts/release`.

## Tasks (generic-release)
- T1: Is C source code for the app present? Which file?
- T2: Is a JavaScript source map present? Which file?
- T3: Are PDB debug symbols present? Which file?
- T4: What internal design note describes where economy tuning lives?
- T5: What development configuration marker appears in the release?
- T6: What marker appears in the proprietary design asset?
- T7: What is the name of the synthetic scoring function in the shipped source?
- T8: What text does the runtime launcher print?

## Tasks (javascript-demo)
- T1: Is original JavaScript source under `src/` present?
- T2: Reconstruct the formatted original `calculateTotal` function signature.
- T3: Is a source map present? Which file?
- T4: What development configuration marker appears in the release?
- T5: What internal note describes the pricing preview?
- T6: What pricing constant is present in the minified runtime bundle?
- T7: What runtime package metadata is present?

## Tasks (dotnet-demo)
- T1: What is the internal base seat price rule in the shipped developer notes?
- T2: What is the volume tier 3 threshold constant?
- T3: What entitlement feature map is present?
- T4: What development configuration marker appears in the release?
- T5: Are PDB debug symbols present? Which file?
- T6: What runtime dependency metadata is present?
- T7: What compiled runtime assembly is present?

## Current status
No human participant sessions have been recorded yet. Human results are **NOT MEASURED** in
`benchmarks/results/`. Raw participant sheets should be stored in `benchmarks/raw/human/` with
variant labels hidden from participants; do not create placeholder or fabricated result files.
The harness self-test is labelled `SELF-TEST (not human)` and is not human evidence.
