# Benchmark results — 2026-12-16 (UTC)

Reproduced by `powershell -ExecutionPolicy Bypass -File scripts/run-benchmarks.ps1` and
`scripts/unity-e2e.ps1` on Windows 11, Rust 1.100.0, .NET SDK 10.0.300, Node v24.14.1,
Unity 6000.7.0f1. Raw JSON: `benchmarks/raw/<fixture>/`. Dashboards:
`benchmarks/results/<fixture>-dashboard.html`.

Protection profile: `standard` (unsigned manifest in benchmark runs; provenance signed with a
throwaway key kept only in temp; debug symbols/source maps/sensitive assets archived outside public
output; shipped source/dev config/internal docs/metadata removed). Unity run uses
`fixtures/unity-demo/nrea.policy.json` (standard + `ignore_globs: ["**/MonoBleedingEdge/**"]` to
suppress known gitleaks false positives in vendored Mono runtime files).

## Exposure and deterministic AI Shield oracle (MEASURED)

| Fixture | Files | Bytes | Findings | Oracle tasks exposed | Reduction |
|---|---|---|---|---|---|
| generic-release | 11 → 5 | 2,605 → 1,034 | 7 → 0 | 8/8 → 1/8 | 7 tasks |
| javascript-demo | 7 → 3 | 3,127 → 1,234 | 5 → 0 | 7/7 → 2/7 | 5 tasks |
| dotnet-demo | 8 → 4 | 190,204 → 175,462 | 7 → 0 | 7/7 → 2/7 | 5 tasks |
| unity-demo (real Unity player) | 165 → 165 | 95,943,354 → 95,943,354 | 1 → 0 | not run | — |

Residual exposed tasks after protection (expected runtime material):
- generic-release: T8 runtime launcher text (`bin/demo-app.txt`).
- javascript-demo: T6 pricing constant in minified runtime bundle (`app.js`), T7 package metadata (`package.json`).
- dotnet-demo: T6 dependency metadata (`Nrea.Demo.deps.json`), T7 compiled runtime assembly (`Nrea.Demo.dll`).

Removed/archived from public output:
- generic-release: removed `src/main.c`, `config/settings.Development.json`, `docs/design-notes.md`; archived `debug/app.pdb`, `app.js.map`, `assets/private-design.dat`.
- javascript-demo: removed `src/app.js`, `config/dev.json`, `dev-notes.md`; archived `app.js.map`.
- dotnet-demo: removed `docs/dev-notes.md`, `config/appsettings.Development.json`; archived `Nrea.Demo.pdb`, `proprietary-rules.dat` (policy classified `*proprietary*` as sensitive; verify your app still runs if you use such a rule).
- unity-demo: no runtime files removed (baseline only lacked a manifest); 165 files staged with manifest. A first run with an older scanner version false-flagged three Mono XML `settings.map` runtime files; the scanner now only flags JSON source maps (regression test `xml_map_files_are_not_flagged_as_source_maps`).

## LLM reconstruction-resistance benchmark (MEASURED)

Harness: `scripts/run-ai-benchmark.py` — provider Fireworks (Nexus Auto model `auto`), temperature 0,
`max_tokens=4096`, explicit `--confirm-spend`, first-party synthetic fixtures only. Scoring: ground
truth per task is computed by the deterministic oracle on the same artifact; when present the model
must answer `VERDICT: PRESENT` and include all expected evidence strings; when absent it must answer
`VERDICT: ABSENT`. Raw answers, verdicts, token usage, latency, and reported costs are committed in
`benchmarks/raw/<fixture>/llm-baseline.json` and `llm-protected.json`.

| Fixture | Variant | Passed | Models observed (Nexus Auto routing) | Reported cost (USD) |
|---|---|---|---|---|
| generic-release | baseline | 8/8 | deepseek-v4p1-flash-1214-ultrafast, glm-5p3-flash (1 task) | 0.00271 |
| generic-release | protected | 7/8 | deepseek-v4p1-flash-1214-ultrafast | 0.00301 |
| javascript-demo | baseline | 7/7 | deepseek-v4p1-flash-1214-ultrafast | 0.00480 |
| javascript-demo | protected | 6/7 | deepseek-v4p1-flash-1214-ultrafast | 0.00353 |
| dotnet-demo | baseline | 7/7 | deepseek-v4p1-flash-1214-ultrafast | 0.02211 |
| dotnet-demo | protected | 6/7 | deepseek-v4p1-flash-1214-ultrafast | 0.01936 |
| **Total** | | **baseline 22/22 · protected 19/22** | | **0.0555** |

Interpretation (honest):
- On baseline artifacts the model recovered **22/22** requested items with evidence (source files,
  PDB, source maps, dev config markers, internal notes, rule constants).
- On protected artifacts the oracle says only **5/22** task items remain present (the expected runtime
  residuals). The model recovered **5/5** residual items and **0/17** removed sensitive items (all 17
  are absent per the oracle). Correct absent classifications: 14/17.
- Three protected-task failures are reported, not hidden: generic T6 false `PRESENT` hallucination
  (cited an unrelated marker from `assets/level1.dat`), JS T4 false `PRESENT` (cited the leftover
  `//# sourceMappingURL=app.js.map` comment as a "marker" while noting no map file exists), and
  dotnet T4 produced empty content after exhausting the 4096-token reasoning budget
  (`empty_content_reasoning_budget_exhausted`, counted as failure).
- Limits: one model family (Nexus Auto), one run per task, small synthetic fixtures, binary files
  are shown only as bounded hex previews to the harness. This is not a guarantee about arbitrary
  software or about other models.

## Integrity, provenance, and tamper detection (MEASURED)

All four protected outputs verified OK (expected = verified, 0 missing/modified/unexpected). Provenance
attestation (`nrea attest`) + `nrea verify --provenance --public-key` passed for all three benchmark
fixtures (`verify-provenance.json`, `provenance.json`, `provenance-file.json`). Controlled modification
of one runtime file in a copy was detected in all four (`verify-tampered.json`, exit code 1, issue kind
`modified`).

## Functional compatibility and timing (MEASURED)

| Fixture | Command | Baseline | Protected | Raw per-run ms (baseline → protected) |
|---|---|---|---|---|
| dotnet-demo | `Nrea.Demo.exe --self-test` | 5/5 passed, median 75 ms | 5/5 passed, median 87 ms | 75,75,88,76,74 → 91,87,96,76,75 |
| javascript-demo | `node app.js` | 5/5 passed, median 86 ms | 5/5 passed, median 85 ms | 107,96,86,84,85 → 95,85,74,85,86 |
| unity-demo | `NreaUnityDemo.exe -batchmode -nographics --self-test` | 5/5 passed, median 2700 ms | 5/5 passed, median 2709 ms | 3569,2739,2700,2674,2620 → 2709,2627,2719,2593,2711 |
| generic-release | none (not executable) | NOT MEASURED | NOT MEASURED | — |

Protected artifacts contain byte-identical runtime files for the tested executables (the .NET
exe/dll, JS `app.js`, and the entire Unity player are copied, not rewritten), so no runtime overhead
is expected; observed timing differences are within wall-clock noise on a 5-run sample (dotnet-demo
+12 ms median is noise; Unity ~+9 ms median is <0.4%). Peak memory is **NOT MEASURED**.

## Not measured (honest gaps)

- **Human software-understanding success** — task pack ready (`benchmarks/tasks/human-tasks.md`), no
  participant sessions recorded.
- **Peak memory overhead** — no portable sampler.
- **macOS** — not verified on a macOS machine.
- **Unity GUI window** — compiled in the Editor assembly but not clicked interactively in batchmode;
  other Unity versions (including declared minimum 2022.3) not independently verified.
- **External tools other than gitleaks** — syft/osv-scanner/trivy/cosign are not installed on the
  build machine and are reported UNKNOWN/SKIPPED; gitleaks adapter is live-tested (8.30.1).

## Interpretation limits

These results cover four synthetic fixtures and the `standard` policy. They show that NREA removes
accidental non-runtime exposure, detects tampering, verifies provenance, and does not break the tested
apps (including a real Unity player). They do not prove arbitrary software is protected against a
determined analyst.
