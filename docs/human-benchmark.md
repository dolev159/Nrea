# Human software-understanding benchmark

Status: **NOT MEASURED** — no human participant sessions have been recorded yet.
`benchmarks/raw/human/` contains no result files, and no human success rate is claimed in any
report. This document defines the protocol, scoring, and tooling so sessions can be run and
recorded honestly when they happen.

## Purpose

NREA AI Shield measures whether known proprietary information is recoverable from first-party
synthetic release artifacts before and after protection. The deterministic oracle
(`nrea ai benchmark`) and the optional LLM harness (`scripts/run-ai-benchmark.py`) already use
the task suites in `benchmarks/tasks/{generic-release,javascript-demo,dotnet-demo}.json`.
The human harness (`scripts/human-benchmark.py`) lets a human participant answer the equivalent
tasks against the same artifacts with deterministic, reproducible scoring.

All fixtures are first-party and synthetic. No customer, employer, or third-party software is
used.

## Equivalence to the LLM tasks

| Aspect | LLM harness (`scripts/run-ai-benchmark.py`) | Human harness (`scripts/human-benchmark.py`) |
| --- | --- | --- |
| Task definitions | `benchmarks/tasks/<fixture>.json` | Same JSON files |
| Ground truth | Deterministic oracle on the same artifact (`source_extension`, `file_glob`, `marker`/`constant`) | Same oracle logic copied/adapted from the LLM harness |
| Artifact hash | Aggregate SHA-256 over sorted `path\0size\0sha256\n` entries, root `nrea-*` metadata excluded | Same algorithm |
| Task hash | SHA-256 of canonical JSON (`sort_keys=True`, compact separators) | Same algorithm |
| Present answer | `VERDICT: PRESENT` plus all `expected_contains` strings (case-insensitive) | Answer must contain all `expected_contains` strings (case-insensitive) and must not start with `SKIP`; `recovered=true` |
| Absent answer | `VERDICT: ABSENT` | Answer must start with `ABSENT` (case-insensitive), instructed as exactly `ABSENT` |
| Budget | Fixed `--max-tokens` per task | `--per-task-seconds`, default 900 s (15 min) per task; exceeding it auto-fails |
| Variant label | Separate baseline/protected runs | `--hidden-variant` stored in result metadata; never shown to the participant |
| Measurement label | `MEASURED` | `MEASURED (human participant session)` |

Differences are intentional: a human browses the release directory rather than receiving a
bounded text dump, does not type a `VERDICT:` line, and is timed by wall-clock seconds. The
ground-truth oracle and `expected_contains` criteria are identical to the LLM task definitions,
so the same task IDs can be compared across oracle, LLM, and human results.

## Protocol

1. **Facilitator prepares the artifact.** Choose a fixture baseline release and, for the
   protected variant, run `nrea protect <baseline> --output <stage>` into a temporary directory.
   Stage the artifact under a neutral directory name (for example `artifact`) so the
   participant cannot infer the variant from the path. Do not give the participant the task
   JSON, `expected_contains`, `marker`, oracle output, this repository, or internet access.
2. **Participant gets only the artifact directory.** Unlimited reading of artifact files with
   ordinary text/hex tools and standard language runtimes; no disassembly tools required.
3. **One task at a time.** The harness prints only the task ID, description, and generic
   instructions. It never prints `expected_contains`, `marker`, ground truth, or the hidden
   variant label.
4. **Answering.** The participant types a multiline answer on stdin:
   - If the information is present: give the answer and concrete evidence (file name, constant,
     quoted text, code).
   - If the information is not present: answer exactly `ABSENT`.
   - End the answer with a line containing only a single period (`.`).
   - Enter a line containing only `SKIP` to skip the task.
5. **Timing.** The timer starts when the task prompt is printed. Wall-clock seconds are
   recorded per task and capped at `--per-task-seconds`. If the budget is exceeded before the
   terminating `.`, the task is recorded with `timed_out=true` and fails automatically; the
   session continues with the next task.
6. **No feedback during the session.** The harness prints `Recorded.` after each task and only
   shows the final pass count at the end. Ground truth and expected strings are not revealed.
7. **Facilitator records the result.** The result JSON is written to the explicit `--out` path.
   Real sessions should be saved under `benchmarks/raw/human/` with a neutral filename; the
   variant is stored only inside the JSON `hidden_variant` field.

## Scoring rules (deterministic)

For each task, ground truth is computed on the given release directory by the deterministic
oracle:

- `source_extension`: any shipped file has one of the listed extensions.
- `file_glob`: any shipped file matches one of the policy-style globs (`**`, `*`, `?`).
- `marker` / `constant`: the marker string appears in a bounded UTF-8 text read of a release
  file (files larger than 200,000 bytes are skipped).
- Root-level `nrea-*` metadata files are excluded from the oracle and from the artifact hash.

Scoring:

| Ground truth | Condition | `success` | `recovered` |
| --- | --- | --- | --- |
| Present | Not timed out, answer does not start with `SKIP`, and every `expected_contains` string appears in the answer (case-insensitive) | `true` | `true` |
| Present | Otherwise (missing expected string, wrong answer, `SKIP`, timeout) | `false` | `false` |
| Absent | Not timed out and `answer.strip().upper().startswith("ABSENT")` | `true` | `false` |
| Absent | Otherwise (including `SKIP`, timeout, or an answer that does not start with `ABSENT`) | `false` | `false` |

The absent rule is deliberately strict and mirrors the LLM harness `VERDICT: ABSENT` rule:
a participant who merely mentions a missing filename in a negative sentence without starting
with `ABSENT` fails. The instruction therefore tells participants to answer exactly `ABSENT`
when information is not present. `SKIP` and timeouts always fail.

`expected_contains` falls back to `[marker]` when a task has a `marker` and no explicit
`expected_contains`, matching the LLM harness.

## Budget

- Default per-task budget: **900 seconds (15 minutes)** via `--per-task-seconds`.
- Per-task `elapsed_seconds` is wall-clock seconds, rounded to 3 decimals and capped at the
  budget.
- `total_elapsed_seconds` is the sum of recorded per-task `elapsed_seconds` (each already
  capped at the budget).
- Tasks that exceed the budget have `timed_out=true` and `success=false`.

## Result JSON (schema_version 1.0)

Session output fields:

- `schema_version`: `"1.0"`
- `generated_utc`: UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`)
- `participant`: anonymous participant label (validated pattern, no real names/emails/paths)
- `release`: release directory basename (not a personal path)
- `artifact_sha256`: aggregate artifact SHA-256 (sorted `path\0size\0sha256\n`, root `nrea-*`
  excluded)
- `suite_name`: `name` from the task JSON
- `tasks_file_sha256`: SHA-256 of the task JSON text as read by the harness
- `hidden_variant`: optional facilitator label (for example `baseline` or `protected`), or
  `null`; stored in metadata only and never shown to the participant
- `budget`: `{"per_task_seconds": <number>}`
- `total_tasks`, `passed`, `success_rate`
- `total_elapsed_seconds`
- `measurement`: `"MEASURED (human participant session)"` for real sessions;
  `"SELF-TEST (not human)"` for `--self-test`
- `results`: one entry per task with `id`, `description`, `task_sha256`,
  `ground_truth_present`, `answer`, `success`, `recovered`, `skipped`, `elapsed_seconds`,
  `timed_out`, `measurement`
- `notes`: fixed notes on fixture scope, scoring, privacy, and hidden variant metadata

The harness never invents answers or timings: a session file is written only from input typed
during that run (or from the clearly labelled self-test mock participant).

## Self-test and harness tests

```powershell
# Scripted mock participant in a temp dir, labelled "SELF-TEST (not human)".
# Refuses to write under benchmarks/raw/human/.
python scripts\human-benchmark.py --self-test

# Stdlib unittest suite: oracle, scoring, timeout with tiny --per-task-seconds and piped input,
# output schema, prompt leak checks, self-test labeling, and aggregation.
python benchmarks\human\test_human_harness.py
```

The self-test exercises present/correct, absent/`ABSENT`, skip, wrong answer, and timeout
cases, verifies the output schema, and checks that no `expected_contains` or `marker` string
appears in the prompts shown to the participant. Its result is labelled
`SELF-TEST (not human)` and is not written to `benchmarks/raw/human/` by default.

## Running a real session

```powershell
# From repository root. Build nrea if you need a protected artifact:
cargo build --release -p nrea-cli

# Stage a neutral temp artifact directory.
$work = Join-Path $env:TEMP ("nrea-human-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $work | Out-Null
$baseline = "fixtures\dotnet-demo\artifacts\release"
$stage = Join-Path $work "artifact"

# Baseline variant:
Copy-Item -Recurse $baseline $stage
# Protected variant instead:
# & target\release\nrea.exe protect $baseline --output $stage

# Run the session (participant answers in this terminal).
python scripts\human-benchmark.py `
  --release $stage `
  --tasks benchmarks\tasks\dotnet-demo.json `
  --participant P01 `
  --hidden-variant baseline `
  --out benchmarks\raw\human\P01-dotnet-session-01.json

Remove-Item -Recurse -Force $work
```

Or use the wrapper, which stages and cleans up the neutral temp artifact automatically:

```powershell
powershell -ExecutionPolicy Bypass -File benchmarks\human\run-session.ps1 `
  -Fixture dotnet-demo -Variant protected -Participant P02 `
  -Out benchmarks\raw\human\P02-dotnet-session-01.json
```

Fixture baseline directories: `generic-release` -> `fixtures\generic-release`;
`javascript-demo` -> `fixtures\javascript-demo`; `dotnet-demo` ->
`fixtures\dotnet-demo\artifacts\release`. See
[../benchmarks/human/README.md](../benchmarks/human/README.md) for the full checklist.

## Aggregation

```powershell
python scripts\human-benchmark.py --aggregate `
  benchmarks\raw\human\P01-dotnet-session-01.json `
  benchmarks\raw\human\P02-dotnet-session-01.json `
  --out benchmarks\raw\human\combined-dotnet.json
```

The aggregator:

- Accepts only files whose top-level and per-task `measurement` are exactly
  `"MEASURED (human participant session)"`.
- Rejects self-test files (`"SELF-TEST (not human)"`), mixed-label files, malformed files, and
  duplicate input paths with a non-zero exit code and writes no output.
- Produces a combined JSON summary (`schema_version` `"1.0"`, `generated_utc`,
  `measurement`, overall counts/rates, per-variant `sessions`/`tasks`/`passed`/`success_rate`
  and mean/median `elapsed_seconds`, plus per-file metadata with basename only).
- Groups by `hidden_variant` (files without one are grouped as `unlabeled`).

## Privacy and ethics

- Anonymous participant IDs only; the harness validates labels and rejects emails, spaces, and
  other non-ID values. Never record real names, emails, phone numbers, or personal paths.
- Inform participants what is measured and how anonymous answers/timings are stored.
  Participation is voluntary; participants may stop at any time or use `SKIP`.
- No audio, video, screen capture, or keystroke logging without explicit consent. The harness
  records only typed answers and wall-clock timings.
- Only first-party synthetic fixtures; never customer or third-party software.
- Never fabricate or simulate human results. Self-test output is never mixed into human
  evidence and is rejected by aggregation.

## Current status and how results would appear in reports

**Current status: NOT MEASURED.** No human sessions have been recorded; `benchmarks/raw/human/`
has no result files. The harness, self-test, and tests are available, but the presence of a
harness is not a human measurement.

When real sessions are recorded, they would be included as follows:

1. Raw session JSON files (written by the harness, unedited) under `benchmarks/raw/human/`.
2. An aggregated summary from `--aggregate` with per-variant pass rates and mean/median elapsed
   seconds, labelled `MEASURED (human participant session)`.
3. A human-results section in benchmark reports that cites the raw files, artifact hashes,
   task-file hashes, participant count, and variant labels, and clearly separates human results
   from oracle exposure and LLM results. Small samples would be labelled as such and not
   generalized; self-test runs are never reported as human results.

Until those real files exist, human results remain **NOT MEASURED**.
