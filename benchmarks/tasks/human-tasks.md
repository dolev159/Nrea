# Human software-understanding task pack (first-party synthetic fixtures)

These tasks mirror the deterministic AI Shield task suites (`*.json` in this folder) so
human participants and AI models can be evaluated with equivalent definitions and budgets.

## Protocol
- Participants receive ONLY the release artifact directory (no repository, no task JSON, no internet).
- Budget: 15 minutes per task, unlimited reading of artifact files, no disassembly tools required
  (participants may use text/hex tools and standard language runtimes).
- Record: task ID, artifact variant (baseline or NREA-protected), success (true/false), wall-clock
  seconds, and a one-line evidence note (which file/offset revealed the answer).
- A task succeeds only if the participant identifies the requested information correctly; guesses
  without evidence count as failure.
- Do not tell participants which variant they received.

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
variant labels hidden from participants.
