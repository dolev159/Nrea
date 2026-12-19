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
- It reuses the answer parser, normalizer, scorer, glob matcher and failure classifier from
  `scripts/run-ai-benchmark.py`. The **development** offline verdict oracle uses a stricter
  input scope. Do not pool verdict results across different scopes.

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

## Release inventory (development)

For verdict tasks, point `--release` at an isolated, immutable copy of exactly what the observer
receives. Keep answers, reports and server files outside it. Every regular file counts, even
root `nrea-*` files (including generated metadata). A marker is a case-sensitive contiguous UTF-8
byte sequence within one file. There is no decoding, newline conversion or joining across files.
Extensions and glob matching remain case insensitive. The same read supplies the content hash and
literal decisions. A hit is not evidence that an analyst inferred a rule.

The `release_inventory` field labels this scope `all-regular-files-utf8-literals-v1` and gives
`complete`, file and byte counts, limits and the aggregate SHA-256 using the sorted record format
below. It does not include file contents or paths. `--artifacts` is a separate optional record
of tool inputs, not proof of release coverage; passing the same directory reuses the inventory.
Pure `function_io` suites do not inspect release bytes. The paid harness and Rust oracle have
not changed. Older offline results lack this field and cannot establish equivalent coverage.

Use at most 128 distinct markers of 1–4,096 bytes. The file, byte and entry caps below apply to
release inventory too, but **any** skipped file, link, non-regular entry, read/listing error,
limit overrun or zero-byte inventory stops verdict scoring (exit 2). There is no new report;
use a fresh output path and check the exit code. This is not an atomic filesystem snapshot.
Keep the tree stable during measurement and use trusted, reviewed task definitions.

### Gate fixture expectations

Use `--require-match` with reviewed answers for regression testing. By default a successful
**evaluation** still exits 0 even when some answers are wrong. With the flag, failed tasks,
truncated answers or incomplete supplied `--artifacts` (empty, truncated, unreadable or only
partly hashed) return 1 **after** writing the report. Invalid release inventory still returns
2 before writing a report. Always use a fresh output path. Treat any nonzero status as failure.
A passing gate means agreement with the supplied expectations, not low exposure. Review the
tasks and pin the inputs separately; the generic flag does not restrict which files may ship.

```bash
python3 scripts/test_offline_eval.py ClientExposureRegression
```

The [first-party fixture comparison](archive/EVIDENCE-INDEX.md) checks exact input hashes, one
module per client, complete inventory, independent byte matches and the identities of exposed
markers. The [CI patch](proposals/offline-client-replay.patch) is proposed, not installed.

### Exact-byte regression

**MEASURED**, local synthetic controls: `python3 scripts/test_offline_eval.py OfflineEvaluationTests.test_exact_byte_controls`.
Each case starts with a separate input and marker `ABCDEF`. To compare the earlier behavior,
copy the current test file, `run-ai-benchmark.py` and `summarize-ai-runs.py` into a temporary
`scripts/` directory; put `git show 13a1c62:scripts/evaluate-offline.py` there as `evaluate-offline.py`
and run that test there. The historical script is expected to fail the controls.

| Input | Earlier verdict | Development result |
|---|---|---|
| 200,000 periods followed by marker | absent | present |
| `ABC`, byte `0xff`, `DEF` | present | absent |
| `nrea-app` containing marker | absent | present |
| Empty release directory | absent | rejected, no score |

These are regression cases, not a statistical sample. Functional reconstruction, time to recover
information and model resistance are **NOT MEASURED** by these controls.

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
| Precomputed artifacts metadata | 500 files, 50 MB per file, 200 MB total hashed, 100,000 directory entries visited | Oversized files are listed with `sha256: null` and `skipped_reason`; remaining files past the file limit or entries past the entry cap set `truncated: true`. Traversal is bounded top-down `os.scandir`; the entry cap is checked while enumerating a directory (before the retained entries are sorted/processed, so the retained subset at the cap boundary depends on filesystem enumeration order; the final file list is sorted). Symlinks and Windows junctions/reparse points are never followed (including a linked artifact root, which is rejected), file-open errors are recorded as `skipped_reason: "read_error"`, an unlistable directory sets `truncated: true` and increments `listing_errors`, and per-entry metadata/stat errors set `truncated: true` and increment `entry_errors`. Nothing is executed. |

Other malformed-input rules:

- Invalid JSON, duplicate object keys, a manifest without `answers`, invalid selectors, missing or duplicate task ids, or a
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
  `path\0size\0sha256\n` entries, truncation flag, `listing_errors`, `entry_errors`, limits including
  `max_entries`), `budget` (`max_output_tokens: null`,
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

## Checked-in synthetic demo run (MEASURED, synthetic)

`benchmarks/tasks/offline-eval-demo-answers.json` is a hand-written, clearly labelled synthetic
manifest for the existing `js-protect-demo` suite (`benchmarks/tasks/js-protect-demo.json`,
3 tasks / 12 cases). It exists only to exercise the evaluator and summarizer end to end:

- `F1` has all four correct answers.
- `F2` has three correct answers and one deliberately wrong value (`d4` is `1500` instead of
  `1600`) to exercise `wrong_answer`.
- `F3` is intentionally omitted to exercise `missing_answer` / `parse_error`.

`benchmarks/raw/offline-eval-demo/precomputed-artifacts/synthetic-answer-notes.txt` is a placeholder
text file used only to exercise `--artifacts` hashing. Neither the manifest nor the placeholder is
decompiler output, model output, or analysis of any real artifact.

```sh
python scripts/evaluate-offline.py \
  --tasks benchmarks/tasks/js-protect-demo.json \
  --answers benchmarks/tasks/offline-eval-demo-answers.json \
  --artifacts benchmarks/raw/offline-eval-demo/precomputed-artifacts \
  --out benchmarks/raw/offline-eval-demo/offline-demo.json \
  --variant synthetic-demo
# offline success_rate=1/3 written to benchmarks/raw/offline-eval-demo/offline-demo.json

python scripts/summarize-ai-runs.py \
  --input benchmarks/raw/offline-eval-demo/offline-demo.json \
  --json benchmarks/raw/offline-eval-demo/summary.json \
  --markdown benchmarks/raw/offline-eval-demo/summary.md
# summarized 1 run(s), 3 task(s), 0 skipped file(s)
```

Measured local output on 2026-12-16 (UTC), synthetic inputs only:

- Raw JSON `benchmarks/raw/offline-eval-demo/offline-demo.json`: `provider: offline`,
  `model: synthetic-local-demo 0`, `mode: offline-tool-assisted`, `measurement: MEASURED`,
  `reported_cost_usd: 0.0`, `passed: 1`, `total_tasks: 3`, `success_rate: 0.3333333333333333`.
- Per task: `F1` passed 4/4 cases (`none`); `F2` failed 3/4 cases (`wrong_answer`, `d4` wrong);
  `F3` failed 0/4 cases with `error: missing_answer`, `error_type: OfflineInputError`,
  `failure_class: parse_error`, `measurement: ERROR`. Total cases: 7/12.
- `failure_summary.counts`: `none=1`, `wrong_answer=1`, `parse_error=1`, all other classes 0.
- Artifact metadata: 1 file, 294 bytes, relative path `synthetic-answer-notes.txt`, aggregate
  SHA-256 `cf5d9851af4a68ee0193b4e65463a55e3b61d16b41528aad3fa9570d66f251c2`, `listing_errors: 0`,
  `entry_errors: 0`, `truncated: false`, `limits.max_entries: 100000`.
- Summary `benchmarks/raw/offline-eval-demo/summary.json` / `summary.md`: 1 run, 3 tasks, 1
  passed, 7/12 cases, task 95% CI `[0.0084, 0.9057]`, case 95% CI `[0.2767, 0.8483]`, failure
  classes `none=1, wrong_answer=1, parse_error=1`.
- Determinism: two runs were identical after dropping the volatile `generated_utc` and
  `wall_clock_seconds` fields (`normalized_outputs_equal: true`).
- Path hygiene: 0 hits for drive-letter/user-home/user-profile/repository-absolute patterns across
  the manifest, raw JSON, summary JSON, validation JSON, and summary Markdown.
- Validation record: `benchmarks/raw/offline-eval-demo/validation.json`. Tests:
  `python scripts/test_offline_eval.py` ran 11 tests, all passed (including unlistable-directory
  handling where ACL/chmod setup is available and a simulated per-entry stat error).

Honest limits: these answers are precomputed synthetic strings; no LLM, provider, decompiler, or
network call was involved, and the run does not measure protection or reverse-engineering effort.
The confidence intervals are produced by the summarizer for format/determinism demonstration only
and are not statistically meaningful for a single synthetic run.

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
