# Human software-understanding benchmark

This folder holds the human participant harness support files for the first-party synthetic
NREA AI Shield task suites (`benchmarks/tasks/{generic-release,javascript-demo,dotnet-demo}.json`).
The runnable harness is `scripts/human-benchmark.py` (Python 3.12 standard library only).
Full protocol and scoring: [../../docs/human-benchmark.md](../../docs/human-benchmark.md).

**Current status: NOT MEASURED.** No human participant sessions have been recorded yet.
Do not create placeholder result files in `benchmarks/raw/human/`.

## Files

- `scripts/human-benchmark.py` — session runner, deterministic oracle scoring, self-test, aggregator.
- `benchmarks/human/run-session.ps1` — optional PowerShell wrapper that stages a neutral artifact
  (baseline copy or `nrea protect` output) in a temp dir and runs one session.
- `benchmarks/human/test_human_harness.py` — stdlib `unittest` tests for oracle, scoring, timeout,
  output schema, prompt leak checks, self-test labeling, and aggregation.
- `benchmarks/tasks/human-tasks.md` — human task pack and protocol summary.

## Self-test and harness tests (no human data)

```powershell
# Automated scripted mock participant in a temp dir; labelled "SELF-TEST (not human)".
python scripts\human-benchmark.py --self-test

# Full harness test suite (temp dirs only; nothing written under benchmarks/raw/human/).
python benchmarks\human\test_human_harness.py
```

`--self-test` refuses to write under `benchmarks/raw/human/`. Self-test result files are also
rejected by `--aggregate`.

## Running a real session

Preparation (facilitator only; do this before the participant starts):

1. Choose a fixture and build/prepare its baseline release:
   - `generic-release`: `fixtures\generic-release`
   - `javascript-demo`: `fixtures\javascript-demo`
   - `dotnet-demo`: `fixtures\dotnet-demo\artifacts\release`
     (build with `powershell -ExecutionPolicy Bypass -File fixtures\dotnet-demo\build.ps1`
     if it is missing)
2. Build the CLI if you need a protected artifact:
   ```powershell
   cargo build --release -p nrea-cli
   ```
3. Stage the artifact under a **neutral** directory name so the participant cannot tell which
   variant they received (do not name it `baseline` or `protected`):
   ```powershell
   $work = Join-Path $env:TEMP ("nrea-human-" + [guid]::NewGuid().ToString("N"))
   New-Item -ItemType Directory -Force -Path $work | Out-Null
   $baseline = "fixtures\dotnet-demo\artifacts\release"
   $stage = Join-Path $work "artifact"

   # Baseline variant: copy the fixture release.
   Copy-Item -Recurse $baseline $stage

   # Protected variant: protect into the neutral temp directory instead of copying.
   # & target\release\nrea.exe protect $baseline --output $stage
   ```
4. Run one session. The participant sees only the release artifact directory, one task
   description at a time, and answers in the terminal. They do not see the task JSON,
   `expected_contains`, `marker`, or `--hidden-variant`.

   ```powershell
   python scripts\human-benchmark.py `
     --release $stage `
     --tasks benchmarks\tasks\dotnet-demo.json `
     --participant P01 `
     --hidden-variant baseline `
     --out benchmarks\raw\human\P01-dotnet-session-01.json
   ```

   Use `--hidden-variant protected` for the protected staging directory. Use a neutral
   output filename (`P01-dotnet-session-01.json`) so the variant is stored only in the
   result JSON metadata. Keep the `--hidden-variant` value off the participant's screen.
   `--per-task-seconds` defaults to `900` (15 minutes).
5. Clean up the temp artifact after the session:
   ```powershell
   Remove-Item -Recurse -Force $work
   ```

### Wrapper (baseline or protected)

`run-session.ps1` stages the selected variant under a neutral temp directory name, runs the
session, and removes the temp directory afterwards. Run it from the repository root:

```powershell
# Baseline session
powershell -ExecutionPolicy Bypass -File benchmarks\human\run-session.ps1 `
  -Fixture dotnet-demo -Variant baseline -Participant P01 `
  -Out benchmarks\raw\human\P01-dotnet-session-01.json

# Protected session (requires target\release\nrea.exe)
powershell -ExecutionPolicy Bypass -File benchmarks\human\run-session.ps1 `
  -Fixture dotnet-demo -Variant protected -Participant P02 `
  -Out benchmarks\raw\human\P02-dotnet-session-01.json
```

Supported fixtures: `generic-release`, `javascript-demo`, `dotnet-demo`. Add
`-PerTaskSeconds 900` to override the budget. The wrapper passes `-Variant` to the harness as
`--hidden-variant`; the participant prompt never prints it.

### Answer protocol shown to the participant

- If the requested information is present: give the answer and concrete evidence (file name,
  constant, quoted text, code).
- If it is not present: answer exactly `ABSENT`.
- End each answer with a line containing only `.` on its own line.
- Enter a line containing only `SKIP` to skip the task.
- Per-task time budget is 15 minutes by default; exceeding it auto-fails the task.

### Saving and aggregating real results

Only save result JSON produced by real human sessions under `benchmarks/raw/human/` (the
harness creates the folder when a real session is written there). Never hand-edit answers,
timings, or success values. After real sessions exist, aggregate them with:

```powershell
python scripts\human-benchmark.py --aggregate `
  benchmarks\raw\human\P01-dotnet-session-01.json `
  benchmarks\raw\human\P02-dotnet-session-01.json `
  --out benchmarks\raw\human\combined-dotnet.json
```

The aggregator reports per-variant pass rates and mean/median elapsed seconds, and labels the
combined summary `MEASURED (human participant session)` only when every input file carries that
exact label. Self-test files and files with any other label are rejected with a non-zero exit
code and no output file.

## Ethics and privacy rules

- Use anonymous participant IDs only (`P01`, `anon-01`, etc.). Do not record real names,
  email addresses, phone numbers, or personal paths. The harness rejects labels containing
  `@`, spaces, or unsupported characters.
- Inform participants what the session measures and how their anonymous answers/timings are
  recorded. Participation is voluntary; participants may stop at any time or use `SKIP`.
- Do not record audio, video, screen capture, or keystroke logs without explicit consent.
  The harness records only the typed task answers and wall-clock timings.
- Use only first-party synthetic fixtures in this repository. Never use customer, employer,
  or third-party software.
- Do not reveal the variant label, task JSON, `expected_contains`, `marker`, oracle output,
  the repository, or internet access to the participant.
- Never fabricate or simulate human results. The automated mock participant is for
  `--self-test` only and is always labelled `SELF-TEST (not human)`.
