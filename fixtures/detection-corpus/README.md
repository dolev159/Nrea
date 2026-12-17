# NREA built-in detection metrics corpus

This directory documents the deterministic, synthetic controlled corpus used by
`scripts/detection_metrics.py` to measure per-rule precision and recall for the
built-in NREA scan rules.

**Measurement label: `MEASURED` on a synthetic controlled corpus only.** These
numbers are a small regression signal for the stock `standard` profile. They are
not a real-world precision/recall estimate, not independent third-party ground
truth, and not evidence of protection. No 99%-style or production-validity claim
is made.

## What the script does

`scripts/detection_metrics.py`:

1. Materializes the fixed corpus below into a temporary directory named
   `detection-corpus` (UTF-8, LF line endings, no files written to the repo).
2. Runs the built CLI with:
   `nrea scan <temp>/detection-corpus --no-config --profile standard --json <temp>/scan-report.json`
   (`target/release/nrea.exe` or `target/debug/nrea.exe` by default; override
   with `--nrea PATH`). Exit codes 0 and 1 are accepted because NREA uses 1 for
   policy-gate findings; any other exit code is a benchmark error.
3. Keeps built-in findings (`origin == "builtin-scanner"`) whose `rule_id` is in
   `SCORED_RULES`. Findings are compared as a set of `(rule_id, path)` pairs.
4. Computes per-rule TP / FP / FN / precision / recall / F1, micro totals, and
   macro totals; prints JSON and optionally writes it with `--json-out PATH`.
5. Fails (exit 1) when configured thresholds are not met, the scan is marked
   incomplete, `files_scanned` differs from the corpus file count, or an
   unexpected built-in rule outside `SCORED_RULES` fires. Usage/CLI/JSON errors
   exit 2.

The corpus is defined in `scripts/detection_metrics.py` rather than as committed
secret-shaped fixture files, so the repository does not carry synthetic
key/token strings. The script reports the corpus SHA-256 fingerprint, file
count, and byte count in every JSON result.

### Scored rules

`NREA-ARCH-001`, `NREA-ASSET-001`, `NREA-CFG-001`, `NREA-DBG-001`,
`NREA-DOC-001`, `NREA-MAP-001`, `NREA-META-001`, `NREA-SEC-001` through
`NREA-SEC-005`, and `NREA-SRC-001`.

Out of scope and excluded from scoring:

- `NREA-INT-001` (missing repository integrity manifest at path `.`), recorded
  under `ignored_builtin_findings`.
- Optional external adapter findings (origin is not `builtin-scanner`).
- Archive/native/WebAssembly rules that require binary fixtures.

### Metric definitions

- **TP**: expected `(rule_id, path)` pair emitted.
- **FP**: emitted scored pair not expected.
- **FN**: expected pair not emitted.
- **Precision**: `TP / (TP + FP)`; `null` when the denominator is zero (never
  inflated to 1.0).
- **Recall**: `TP / (TP + FN)`; `null` when the denominator is zero.
- **F1**: `2TP / (2TP + FP + FN)`; `null` when the denominator is zero.
- **Micro**: sums TP/FP/FN across all scored rules, then computes precision,
  recall, and F1.
- **Macro**: arithmetic mean of each per-rule metric over rules where that
  metric is defined; counts of included rules are reported alongside.
- Duplicate identical built-in findings are deduplicated for scoring and listed
  in `duplicate_builtin_findings`.

### Thresholds and CLI

Defaults are `0.90` for micro precision/recall, macro precision/recall, and
per-rule precision/recall. All are configurable:

```text
python scripts/detection_metrics.py
python scripts/detection_metrics.py --nrea target/debug/nrea.exe --json-out metrics.json
python scripts/detection_metrics.py --min-precision 0.95 --min-recall 0.95
python scripts/detection_metrics.py --min-micro-precision 1.0 --min-micro-recall 1.0 \
  --min-macro-precision 1.0 --min-macro-recall 1.0 \
  --min-rule-precision 1.0 --min-rule-recall 1.0
```

Flags: `--nrea`, `--json-out`, `--min-precision`, `--min-recall`,
`--min-micro-precision`, `--min-micro-recall`, `--min-macro-precision`,
`--min-macro-recall`, `--min-rule-precision`, `--min-rule-recall`, `--timeout`.
Explicit micro/macro flags override the convenience aliases. A `.py` path passed
to `--nrea` is run with the current Python interpreter; this exists for the
hermetic fake-CLI unit tests.

## Corpus (37 files, 21 expected findings, 1,786 bytes)

Fingerprint from the script's `corpus.sha256`:
`6470e96faf6861b5c4ba71eb06475ff230677e7a48aa9d7abf1f54945c1ea56d`.

| Path | Kind | Expected built-in rule(s) | Why |
| --- | --- | --- | --- |
| `assets/proprietary-model.dat` | positive | `NREA-ASSET-001` | Sensitive asset glob matches `*proprietary*`. |
| `src/engine.ts` | positive | `NREA-SRC-001` | Denied source extension `.ts`. |
| `web/src/app.js` | positive | `NREA-SRC-001` | Matches `**/src/**/*.js`. |
| `debug/game.pdb` | positive | `NREA-DBG-001` | Debug symbol extension `.pdb`. |
| `symbols/app.debug` | positive | `NREA-DBG-001` | Debug symbol extension `.debug`. |
| `dist/app.js.map` | positive | `NREA-MAP-001` | JSON source map with embedded `sourcesContent`. |
| `dist/vendor.js.map` | positive | `NREA-MAP-001` | JSON source map without `sourcesContent`. |
| `dist/broken.js.map` | positive | `NREA-MAP-001` | Truncated JSON-like `.map`; rule fails closed. |
| `config/dev.json` | positive | `NREA-CFG-001` | Development config glob. |
| `config/application-dev.properties` | positive | `NREA-CFG-001` | Java/Spring-style dev config name. |
| `config/.env` | positive | `NREA-CFG-001` | Dotenv file with placeholder values only. |
| `config/.env.example` | positive | `NREA-CFG-001` | Hard negative for secret rules; stock policy globs `**/.env.*` as dev config. |
| `docs/design-notes.md` | positive | `NREA-DOC-001` | Internal documentation glob. |
| `web/.DS_Store` | positive | `NREA-META-001` | Sensitive metadata filename. |
| `src/app.csproj.user` | positive | `NREA-META-001` | Developer artifact `.user`. |
| `docs/key-example.txt` | positive | `NREA-SEC-001` | Synthetic private-key header only; no key material. |
| `config/cloud-example.txt` | positive | `NREA-SEC-002` | Synthetic cloud-key-shaped identifier; clearly fake. |
| `config/token-example.txt` | positive | `NREA-SEC-003` | Synthetic source-control-token shape; clearly fake. |
| `config/app-config.txt` | positive | `NREA-SEC-004` | Synthetic quoted secret-like assignment; clearly fake. |
| `config/session-example.txt` | positive | `NREA-SEC-005` | Synthetic JWT-shaped string; clearly fake. |
| `dist/entitlement-check.js` | positive | `NREA-ARCH-001` | Contains architecture keyword `isPremium`. |
| `vendor/MonoBleedingEdge/EmbedRuntime/settings.map` | hard negative | none | Legitimate XML runtime `settings.map` under vendor/MonoBleedingEdge. |
| `assets/lookup.map` | hard negative | none | Valid JSON `.map` that is not a source map. |
| `assets/plain.map` | hard negative | none | Non-JSON `.map` text, not a JSON source-map candidate. |
| `docs/env-placeholder.txt` | hard negative | none | Placeholder env example without `.env` glob match or quoted secret assignment. |
| `config/settings.example.json` | hard negative | none | Benign example config with placeholder value. |
| `config/prod.json` | negative | none | Production config name. |
| `config/application-prod.properties` | negative | none | Production Java properties name. |
| `.envrc` | hard negative | none | Env-like shell file that does not match `.env` / `.env.*` policy globs. |
| `README.md` | negative | none | Benign root documentation. |
| `docs/user-guide.md` | negative | none | Benign documentation. |
| `docs/security-notes.txt` | hard negative | none | Security guidance prose without a secret assignment pattern. |
| `assets/model.dat` | negative | none | Non-sensitive `.dat` asset. |
| `LICENSE` | negative | none | Benign root text file with no matched extension. |
| `dist/app.js` | hard negative | none | Bundled `.js` outside `src/` is not denied source by the standard profile. |
| `public/theme.css` | negative | none | Benign stylesheet. |
| `docs/symbols.txt` | hard negative | none | Text note about symbols, not a debug symbol file. |

All "sensitive-looking" values in the temp corpus are synthetic placeholders
assembled at runtime by the script; none are real credentials, keys, tokens, or
personal data.

## Latest local result

Command: `python scripts/detection_metrics.py --json-out <temp>/metrics.json`
against `target/release/nrea.exe` (tool version `0.9.0`, profile `standard`,
scan complete, 37 files scanned, scan exit code 1 because findings are present).

- **MEASURED synthetic controlled corpus result**: TP 21, FP 0, FN 0; micro
  precision/recall/F1 = 1.0/1.0/1.0; macro precision/recall/F1 = 1.0/1.0/1.0
  across 13 rules; passed = true.
- Per-rule support: `NREA-CFG-001` 4; `NREA-MAP-001` 3; `NREA-DBG-001` 2;
  `NREA-META-001` 2; `NREA-SRC-001` 2; the other eight rules 1 each.
- Ignored out-of-scope finding: `NREA-INT-001` at `.` (no integrity manifest in
  this synthetic corpus).

This 1.0 result only says the stock built-in rules matched these 37 hand-labeled
fixtures under the standard profile. It does not establish real-world precision,
recall, absence of false positives on other inputs, or protection.

## Limits

- The corpus is tiny, first-party, and synthetic; files are text placeholders,
  not real releases, binaries, archives, or vendor SDKs.
- Labels encode intended stock-policy behavior on these fixtures, not
  independent third-party ground truth.
- Only built-in file-level rules in `SCORED_RULES` are measured; repository
  integrity (`NREA-INT-001`), external adapters, and binary/archive rules are
  excluded.
- `.env.example` is intentionally a secret-rule hard negative but a
  `NREA-CFG-001` positive because the stock policy treats all `.env.*` names as
  development configuration; change the policy/labels deliberately if that
  behavior changes.
- Thresholds are configurable regression gates for this corpus, not a security
  certification.

## Tests

`python scripts/test_detection_metrics.py` runs 9 stdlib `unittest` cases using a
tiny fake CLI in a temporary directory (no network, no built binary required).
They cover deterministic corpus materialization, label coverage, hard
negatives, metric math including undefined values, perfect and imperfect
classifications, duplicate/external/unexpected findings, incomplete scans,
threshold overrides, JSON output, and CLI error handling.
