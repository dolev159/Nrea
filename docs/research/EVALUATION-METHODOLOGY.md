# Evaluation methodology (Wave 1D)

This document describes the Wave 1D measurement methods. Every number cited
here is **MEASURED** on this VM unless it is explicitly marked
**NOT_MEASURED**. Missing evidence is never classified as successful
protection.

Baseline scanner: `nrea 1.3.1` built from commit `537c16b`.
Host: Linux 6.12, CPython 3.12.3, 4 CPUs.

## Status taxonomy

| Status | Meaning |
|---|---|
| `EVALUATED` | A real run completed and was scored. |
| `MISSING_SUBMISSION` | An expected submission or artifact was absent. |
| `INVALID_SUBMISSION` | A submission was present but not scoreable. |
| `UNSUPPORTED` | The format or task is outside the measured tool's supported set. |
| `INFRASTRUCTURE_FAILURE` | The harness, compiler, or process failed before a score existed. |
| `NOT_MEASURED` | The run was not executed. This is not a pass and not a fail. |

Unsupported scanner cases are excluded from TP/FP/FN/TN. Incomplete scans
stay incomplete. They are not rewritten as clean.

## Scanner corpus

Generator: `benchmarks/scanner-corpus/generate.py`  
Policy: `benchmarks/scanner-corpus/labeling-policy.md`  
Runner: `benchmarks/scanner-corpus/run.py`  
Results: `benchmarks/results/scanner-corpus-summary.json`

The generator writes 60 synthetic release layouts: 10 technology categories
× 6 layouts, covering small, medium, and large profiles. Labels are assigned
from the independent policy, not from scanner output.

Scoring units:

- labeled case: one `(project, path, category)` ground-truth row
- unique finding: distinct `(rule_id, path)`
- raw finding count: every emitted finding
- unlabeled observation: a finding whose path has no ground-truth row

A positive case is a true positive only when the scanner emits a finding of
a compatible category on that path. `NREA-INT-001`, `NREA-ARCH-001`,
`NREA-NATIVE-006`, and `NREA-NATIVE-007` are recorded and excluded from
precision/recall.

Wilson 95% intervals are reported for precision and recall.

The corpus runner raises scan limits with
`benchmarks/scanner-corpus/scan-limits.policy.json` so large synthetic trees
are not truncated by the default 20,000-file cap. Default-limit behavior is
a separate product constraint and is not hidden.

### MEASURED scanner-corpus result

Generated `2026-12-20T01:27:12Z`.

- Projects: 60
- Labeled cases: 1,423 (817 positive / 602 negative / 4 unsupported)
- TP 780 / FP 0 / FN 37 / TN 602
- Precision 1.0 (Wilson 95% 0.995099–1.0)
- Recall 0.954712 (Wilson 95% 0.938201–0.966967)
- F1 0.976832
- FPR 0.0 / FNR 0.045288
- Complete scans: 56 / 60
- Raw findings 915 / unique findings 915 / duplicate findings 0
- Unlabeled observations: 0
- Scan time 0.27437 s, peak RSS 8,260 KiB
- Throughput 7,974.623 files/s, 0.882 MiB/s over 2,188 files / 253,649 bytes

All 37 false negatives are `source-exposure` misses:

| Count | Path | Why the independent policy labels it positive |
|---:|---|---|
| 10 | `dist/runtime.js` | Readable non-minified runtime JavaScript |
| 6 | `scripts/Main.gd` | Loose Godot script in the export directory |
| 6 | `resources/app/main.js` | Readable Electron main-process JavaScript |
| 5 | `lib/engine.js` | Readable JavaScript outside `src/` |
| 5 | `resources/app/debug.js` | Readable Electron debug helper |
| 5 | `assets/www/app.js` | Readable hybrid JavaScript in Android assets |

NREA `NREA-SRC-001` is scoped to configured source globs such as
`**/src/**/*.js`. The independent policy is stricter. These misses are
reported as losses, not rewritten as out of scope.

Unsupported / incomplete:

- WebAssembly version 13 (`bin/legacy-v13.wasm`) on `wasm-bravo`,
  `wasm-echo`, and `wasm-foxtrot`. Same class as the previously investigated
  MDN `other-examples/simple.wasm` case (`00 61 73 6d 0d 00 00 00`). NREA
  accepts only core v1 and fail-closes the scan as incomplete.
- Truncated WASM header on `wasm-delta`.

Previously investigated Phaser 3.80.1 result, documented from
`docs/COMPETITOR-COMPARISON.md` and not re-downloaded in this wave: default
`max_file_read_bytes` of 1 MiB skipped 28 files; raising the limit to 64 MiB
completed the scan with 2,085 findings, mostly `NREA-SRC-001`. Finding
counts are not precision or recall.

This corpus is first-party and synthetic. The scores are regression
evidence, not independent real-world accuracy.

## Scientific 100-program evaluation

Runner: `benchmarks/scientific-eval/run.py`  
External harness: `benchmarks/scientific-eval/external_harness.py`  
Results: `benchmarks/results/scientific-eval-summary.json`,
`benchmarks/results/external-model-eval.json`

The harness reuses the authorized generator families in
`scripts/generate_llm_re_suite.py` and the functional helpers in
`scripts/llm_re_lib.py`. It does not edit those scripts.

Design:

- seeds `20261220`, `20261221`, `20261222`
- 100 programs per seed
- 60 train / 20 dev / 20 held-out via `index % 5`
- SHA-256 duplicate detection within seed, across seeds, and held-out leak
  into train/dev
- functional oracle: `nrea vm eval`
- protect: `nrea protect --vm`
- static extractor: plaintext copy, tier-1 hex decode, and printable
  strings from sealed modules evaluated as candidate source
- runtime oracle: `nrea vm run` with the public key
- Wilson 95% intervals on every reported rate

### MEASURED scientific result

Generated `2026-12-20T01:23:30Z`. Duplicate detection clean: 300 unique
source hashes.

| Seed | Functional vectors | Protect s | Protect RSS KiB | Plaintext | Sealed static | Runtime | Static leaks |
|---|---:|---:|---:|---:|---:|---:|---:|
| 20261220 | 480 / 480 | 0.314799 | 9,272 | 100/100 | 0/100 | 100/100 | 0 |
| 20261221 | 480 / 480 | 0.320329 | 9,396 | 100/100 | 0/100 | 100/100 | 0 |
| 20261222 | 480 / 480 | 0.315500 | 9,240 | 100/100 | 0/100 | 100/100 | 0 |

Held-out plaintext and runtime rates are 20/20 on every seed (Wilson 95%
lower bound 0.838875). Held-out sealed static rate is 0/20 (Wilson 95%
upper bound 0.161125).

Interpretation limits:

- Plaintext extractor success is expected and is not a protection claim.
- Runtime oracle success is authorized execution, not attacker recovery.
- Sealed static 0/100 means this defined extractor recovered no executable
  source. It is not a proof that every analyst or model would fail.
- Family templates are shared across splits.
- Tier-1 is reversible hex encoding.
- External frontier LLMs are **NOT_MEASURED**.

## Competitor measurements

See `docs/research/COMPETITOR-MATRIX.md`. Shared-category scores and
overall-coverage scores are reported separately. Secret scanners are scored
only on secret categories. SCA tools are not given an exposure F1.

## Performance lab

Generator: `benchmarks/performance/generate_releases.py`  
Runner: `benchmarks/performance/run_scalability.py`  
Results: `benchmarks/results/performance-scalability.json`,
`benchmarks/performance/SCALABILITY-RESULTS.md`

The lab uses `raised-limits.policy.json` because the default scanner
`max_files` is 20,000. Repeated runs report median, IQR, stdev, and
variance. Regression ceilings are
`max(2.5 × median, median + 5 × IQR + 0.01)` from the MEASURED run.

Peak RSS is collected by a tiny wait4 helper. Direct `wait4` from the
Python parent on this kernel can report `max(child peak, parent high-water
mark)` and is not used.

Cold start is the first `--version` after process setup. Page cache was not
dropped, so true disk-cold start is **NOT_MEASURED**.

## Reproduce

```sh
cargo build --release --locked --bin nrea
python3 benchmarks/scanner-corpus/generate.py
python3 benchmarks/scanner-corpus/run.py --nrea ./target/release/nrea
python3 benchmarks/scientific-eval/run.py --nrea ./target/release/nrea
python3 benchmarks/scientific-eval/external_harness.py
python3 benchmarks/competitors/run.py --nrea ./target/release/nrea
python3 benchmarks/performance/run_scalability.py --nrea ./target/release/nrea
```

## Limits

- One Linux VM. Timings vary with load and filesystem cache.
- All labeled trees in this wave are author-written synthetic fixtures.
- No paid or frontier model was called.
- No commercial protector was installed or executed.
- Native handling in NREA remains stripping plus a signed integrity
  manifest, not native virtualization.
