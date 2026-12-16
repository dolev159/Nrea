# Offline / tool-assisted evaluation for AI Shield task suites

`scripts/evaluate-offline.py` scores **precomputed** reconstruction text against the existing
AI Shield task/case scoring. It is for local, authorized analysis artifacts such as decompiler or
disassembler output (`ILSpy`, `javap`, etc.), reconstructed source notes, or manual case answers
that were produced outside the LLM harness and transcribed into the harness answer format.

It is local-only and defensive-only:

- No network requests, no provider calls, no API keys, no spend (`reported_cost_usd: 0.0`).
- Precomputed answers and artifacts are treated as inert data: nothing is executed, imported,
  shelled out to, or sent to a model. No prompt injection, analyzer disruption, or hidden
  instructions are involved.
- It reuses the deterministic parser, normalizer, scorer, oracle, and failure classifier from
  `scripts/run-ai-benchmark.py`, so offline results are directly comparable to harness results
  for the same suite and fixture.

**What `MEASURED` means here:** the provided precomputed text was scored by a local run. It does
**not** prove real-world protection, resistance to any human, tool, or model, or that an artifact
cannot be reverse-engineered. Precomputed text quality depends entirely on how it was produced
(which tool, version, settings, and effort), which this script records as metadata but does not
audit or execute.

## Usage

Evaluate a JSON manifest of precomputed answers:

```sh
python scripts/evaluate-offline.py \
  --tasks benchmarks/tasks/dotnet-demo-reconstruction.json \
  --answers path/to/answers.json \
  --artifacts path/to/precomputed-decompiled-output \
  --release fixtures/dotnet-demo/artifacts/release \
  --variant baseline \
  --out benchmarks/raw/<fixture>/offline-baseline.json
```

`--release` is optional for `function_io` suites (ground truth for `function_io` is the reference
behavior, exactly as in the LLM harness). It is required when the suite contains verdict-style
tasks (`source_extension`, `file_glob`, `marker`, `constant`), because their ground truth is
computed by the deterministic information-exposure oracle on that release directory.

Alternatively, place one precomputed answer file per task id in a directory
(`<task_id>.txt`, `.md`, or `.json`; first match in that order wins):

```sh
python scripts/evaluate-offline.py \
  --tasks benchmarks/tasks/java-demo-reconstruction.json \
  --answers-dir path/to/precomputed-answers \
  --artifacts path/to/javap-output \
  --variant baseline \
  --out benchmarks/raw/<fixture>/offline-baseline.json
```

Summarize the raw JSON with the existing summarizer (directory, file, or glob input):

```sh
python scripts/summarize-ai-runs.py --input benchmarks/raw/<fixture>/offline-baseline.json \
  --json summary.json --markdown summary.md
```

## Answer manifest format

```json
{
  "schema_version": "1.0",
  "variant": "baseline",
  "tool": {
    "name": "ilspy",
    "version": "9.1",
    "mode": "decompile"
  },
  "answers": {
    "F1": "ANSWER q1: {\"SubtotalCents\":58800,\"DiscountRateBps\":1700,\"DiscountCents\":9996,\"TotalCents\":48804}\nANSWER q2: ...",
    "F2": "ANSWER e1: true\nANSWER e2: false\n"
  }
}
```

- `answers` maps each task id to precomputed answer text in the same format the LLM harness
  scores: `ANSWER <case_id>: <value>` lines, a JSON object mapping case ids to values, or
  `VERDICT: PRESENT|ABSENT` plus evidence for verdict tasks.
- An answer entry may also be `{"text": "...", "source": "relative/source-label.txt"}`; only the
  basename of `source` is recorded (no absolute paths).
- `variant`, `tool`, and `model` are optional metadata. `--variant`, `--tool`, and `--model` on
  the command line override/augment them. The recorded `model` label defaults to the tool name
  and version, or `precomputed-offline`.
- Precomputed answers are scored exactly like harness answers: missing cases and `UNKNOWN` fail;
  prose without the required format is ignored; JSON objects are canonicalized; scalar strings
  are compared case-insensitively; task success requires every case to match.

## Bounds and malformed input handling

All inputs are bounded so a malformed or oversized file cannot cause unbounded work or crash the
run:

| Input | Bound | Behavior beyond bound |
| --- | --- | --- |
| Per-task answer characters | `--max-answer-chars` (default `200000`) | Truncated deterministically; `answer_truncated: true` and `answer_chars` are recorded; scoring runs on the truncated text (usually `parse_error`). |
| Answer directory file read | 4,000,000 bytes read, then char bound | Invalid UTF-8 bytes are replaced deterministically; truncation is recorded. Symlinks are not followed. |
| Answers manifest | 4,000,000 bytes | Rejected with exit code 2 and a stderr error; no output file is written. |
| Tasks file | 2,000,000 bytes | Rejected with exit code 2; no output file is written. |
| Precomputed artifacts metadata | 500 files, 50 MB per file, 200 MB total hashed | Oversized files are listed with `sha256: null` and `skipped_reason`; remaining files past the file limit set `truncated: true`. Nothing is executed. |

Other malformed-input rules:

- Invalid JSON, a manifest without an `answers` object, missing task ids, duplicate task ids, or a
  verdict suite without `--release` fail cleanly (exit code 2, stderr message, no output file).
- A missing answer, a non-string answer value, an unreadable answer file, or an unsafe task id in
  `--answers-dir` mode is recorded per task as `error` (`missing_answer`,
  `invalid_answer_value`, `answer_read_error`, `unsafe_task_id`), `error_type:
  "OfflineInputError"`, `failure_class: "parse_error"`, `measurement: "ERROR"`, with empty
  answer text. Case rows are still emitted so task/case denominators stay explicit.
- Empty answer text that is present in the manifest/directory is scored normally as a
  `parse_error` with `measurement: "MEASURED"`.
- Output never includes absolute or personal filesystem paths: artifact entries use relative POSIX
  paths, and answer sources are basenames.

## Output and summarizer compatibility

The raw JSON keeps the harness schema (`schema_version: "1.0"`) and adds offline-specific
metadata:

- Top-level: `provider: "offline"`, `model` (tool/precomputed label), `observed_models: []`,
  `tool`, `mode: "offline-tool-assisted"`, `reported_cost_usd: 0.0`, `release`, optional
  `variant`, `suite_name`, `tasks_file_sha256`, `answers_manifest_sha256` (manifest mode),
  `artifact_text_sha256` (hash of the combined task answers scored), `precomputed_artifacts`
  (file paths, byte sizes, per-file SHA-256, aggregate SHA-256 over sorted
  `path\0size\0sha256\n` entries, truncation flag, limits), `budget` (`max_output_tokens: null`,
  `max_artifact_chars: --max-answer-chars`), `total_tasks`, `passed`, `success_rate`,
  `failure_summary`, `wall_clock_seconds`, `measurement: "MEASURED"`, `results`, `notes`.
- Per result: `id`, `description`, `task_type`, `task_sha256`, `ground_truth_present`,
  `verdict`, `success`, `expected_contains`, `answer`, `answer_sha256`, `answer_chars`,
  `answer_source`, `answer_truncated`, `error`, `error_type`, `finish_reason: null`,
  `failure_class`, `duration_ms: 0`, zeroed `usage`, `measurement`, plus
  `function_io_cases` / `parse_mode` for `function_io` tasks.
- Failure classes are the harness classes: `none`, `budget_exhausted`, `timeout`,
  `wrong_answer`, `parse_error`, `provider_error`, `other`. Offline runs do not call providers,
  so `timeout`, `budget_exhausted`, and `provider_error` should not occur for normal inputs.

`scripts/summarize-ai-runs.py` accepts these files unchanged and reports task-level and case-level
denominators, per-task breakdowns, failure-class counts, Clopper-Pearson intervals, groups keyed
by `variant` / `provider=offline` / `model` / `max_tokens=unknown`, and Markdown tables. Pass
`--variant` (or set `variant` in the manifest, or include a variant token in the output filename)
so the summarizer groups runs as intended.

## Local synthetic sample run

The following illustrative run used the existing `dotnet-demo-reconstruction` suite with
synthetically generated answers (copied from the task JSON expected values, with one case `e6`
intentionally changed to a wrong value) solely to exercise the evaluator and summarizer. It is
**not** a real decompiler result and **not** evidence about NREA protection.

```sh
python scripts/evaluate-offline.py \
  --tasks benchmarks/tasks/dotnet-demo-reconstruction.json \
  --answers <temp>/answers.json \
  --out <temp>/offline-baseline.json
# offline success_rate=1/2 written to <temp>/offline-baseline.json

python scripts/summarize-ai-runs.py --input <temp>/offline-baseline.json \
  --json <temp>/summary.json --markdown <temp>/summary.md
# summarized 1 run(s), 2 task(s), 0 skipped file(s)
```

Observed local output (synthetic):

- Raw JSON: `provider: offline`, `model: synthetic-local-example 0`, `measurement: MEASURED`,
  `reported_cost_usd: 0.0`.
- Summary: 1 run, 2 tasks, 1 passed, cases 10/11, failure counts `none=1`, `wrong_answer=1`;
  per task `F1` 5/5 cases passed, `F2` 5/6 cases passed.

## Limitations

- This tool only scores precomputed text supplied by the caller. It does not run a decompiler,
  disassembler, or model, and it cannot verify that the text faithfully represents the artifact.
- Truncation (`--max-answer-chars`) and strict answer formatting can turn a partially correct
  reconstruction into `parse_error` or `wrong_answer`; inspect raw `answer`, `answer_truncated`,
  `parse_mode`, and `function_io_cases`.
- Ground truth for verdict tasks comes from the deterministic information-exposure oracle on the
  supplied `--release` directory; for `function_io` it is the fixture's reference behavior, as in
  the LLM harness.
- Small synthetic suites and few cases are indicative, not statistical proof. A high or low
  offline score does not establish an absolute protection boundary, human reverse-engineering
  effort, or real-world security. Keep the same caveats as
  [ai-shield-reconstruction.md](ai-shield-reconstruction.md) and
  [benchmark-methodology.md](benchmark-methodology.md).
- The fixtures are public synthetic data; memorization cannot be fully excluded. Do not present
  offline tool-assisted results as proof of protection.

## Tests

No network or paid API calls are made by tests:

```sh
python scripts/test_offline_eval.py
python scripts/test_run_ai_benchmark.py
python scripts/test_summarize_ai_runs.py
```
