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

## Corpus (135 files, 54 expected findings, 5,443 bytes)

Fingerprint from the script's `corpus.sha256`:
`80afdf9680443475b9ded06a9b7e78db695b04b15255d912107ef5f02b1c00db`.

| Path | Kind | Expected built-in rule(s) | Why |
| --- | --- | --- | --- |
| `assets/proprietary-model.dat` | positive | `NREA-ASSET-001` | Sensitive asset glob matches *proprietary* in the path. |
| `src/engine.ts` | positive | `NREA-SRC-001` | Denied source extension .ts shipped in the tree. |
| `web/src/app.js` | positive | `NREA-SRC-001` | JavaScript under a src/ path matches **/src/**/*.js. |
| `debug/game.pdb` | positive | `NREA-DBG-001` | Debug symbol extension .pdb. |
| `symbols/app.debug` | positive | `NREA-DBG-001` | Debug symbol extension .debug. |
| `dist/app.js.map` | positive | `NREA-MAP-001` | JSON source map with embedded sourcesContent. |
| `dist/vendor.js.map` | positive | `NREA-MAP-001` | JSON source map without embedded sourcesContent. |
| `dist/broken.js.map` | positive | `NREA-MAP-001` | Truncated JSON-like .map; built-in rule fails closed. |
| `config/dev.json` | positive | `NREA-CFG-001` | Development configuration glob config/dev.json. |
| `config/application-dev.properties` | positive | `NREA-CFG-001` | Java/Spring-style development config name. |
| `config/.env` | positive | `NREA-CFG-001` | Dotenv file; placeholder value is not a secret match. |
| `config/.env.example` | positive | `NREA-CFG-001` | Hard negative for secret rules, but stock standard policy globs **/.env.* as NREA-CFG-001. |
| `docs/design-notes.md` | positive | `NREA-DOC-001` | Internal documentation glob docs/design-notes.md. |
| `web/.DS_Store` | positive | `NREA-META-001` | Sensitive metadata filename .DS_Store. |
| `src/app.csproj.user` | positive | `NREA-META-001` | Developer artifact extension .user. |
| `docs/key-example.txt` | positive | `NREA-SEC-001` | Synthetic private-key header only; not key material. |
| `config/cloud-example.txt` | positive | `NREA-SEC-002` | Synthetic cloud access key identifier; clearly fake. |
| `config/token-example.txt` | positive | `NREA-SEC-003` | Synthetic source-control token shape; clearly fake. |
| `config/app-config.txt` | positive | `NREA-SEC-004` | Synthetic secret-like assignment; not a credential. |
| `config/db-settings.ini` | positive | `NREA-SEC-004` | Synthetic INI-style secret-like assignment; not a credential. |
| `config/session-example.txt` | positive | `NREA-SEC-005` | Synthetic JWT shape; clearly fake. |
| `dist/entitlement-check.js` | positive | `NREA-ARCH-001` | Architecture keyword isPremium in a bundled JS file. |
| `assets/private-design.secret.dat` | positive | `NREA-ASSET-001` | Sensitive asset globs **/*private*, **/private-design*, **/*secret*, and **/*.secret.dat. |
| `src/core/engine.rs` | positive | `NREA-SRC-001` | Denied source extension .rs in a nested src path. |
| `src/runtime.mjs` | positive | `NREA-SRC-001` | Matches denied source glob **/src/**/*.mjs. |
| `symbols/Game.dSYM/Contents/Info.plist` | positive | `NREA-DBG-001` | Matches debug symbol glob **/*.dSYM/**. |
| `debug/game.sym` | positive | `NREA-DBG-001` | Debug symbol extension .sym. |
| `dist/index.js.map` | positive | `NREA-MAP-001` | Valid index source map with sections and no top-level sources. |
| `dist/duplicate-keys.js.map` | positive | `NREA-MAP-001` | Source map JSON with duplicate object keys; strict parse fails closed. |
| `web/appsettings.Development.json` | positive | `NREA-CFG-001` | Development config glob **/appsettings.Development.json. |
| `services/appsettings.Payments.Development.json` | positive | `NREA-CFG-001` | Development config glob **/appsettings.*.Development.json. |
| `config/dev.properties` | positive | `NREA-CFG-001` | Java/Spring-style config/dev.properties heuristic. |
| `docs/architecture-internal.md` | positive | `NREA-DOC-001` | Internal documentation glob **/*-internal.md. |
| `assets/Thumbs.db` | positive | `NREA-META-001` | Sensitive metadata filename Thumbs.db. |
| `config/db-settings.json` | hard-negative | none | Quoted JSON key does not match SEC-004, which requires the key word directly followed by : or =. |
| `dist/license-helper.js` | positive | `NREA-ARCH-001` | Architecture keyword checkLicense in a bundled JS file. |
| `data/private-customers.json` | positive | `NREA-ASSET-001` | Sensitive asset glob **/*private* matches the filename. |
| `models/proprietary-weights.onnx` | positive | `NREA-ASSET-001` | Sensitive asset glob **/*proprietary* matches the filename. |
| `src/player.cjs` | positive | `NREA-SRC-001` | Matches denied source glob **/src/**/*.cjs. |
| `src/ui/widget.tsx` | positive | `NREA-SRC-001` | Denied source extension .tsx in a nested src path. |
| `debug/app.dbg` | positive | `NREA-DBG-001` | Debug symbol extension .dbg. |
| `dist/bom.js.map` | positive | `NREA-MAP-001` | Valid source map with a UTF-8 BOM before the JSON object. |
| `dist/mappings-only.map` | positive | `NREA-MAP-001` | Valid JSON source map with a mappings key and no sources key. |
| `config/development.json` | positive | `NREA-CFG-001` | Development configuration glob **/config/development.json. |
| `config/application-development.properties` | positive | `NREA-CFG-001` | Java/Spring-style development config name application-development.properties. |
| `config/settings.dev.json` | positive | `NREA-CFG-001` | Development configuration glob **/*.dev.json. |
| `internal/pricing.md` | positive | `NREA-DOC-001` | Internal documentation glob **/internal/**. |
| `web/.gitignore` | positive | `NREA-META-001` | Sensitive metadata glob **/.gitignore. |
| `docs/key-rsa-example.txt` | positive | `NREA-SEC-001` | Synthetic RSA private-key header only; not key material. |
| `config/cloud-asia-example.txt` | positive | `NREA-SEC-002` | Synthetic temporary cloud access key identifier; clearly fake. |
| `config/github-pat-example.txt` | positive | `NREA-SEC-003` | Synthetic fine-grained source-control token shape; clearly fake. |
| `config/passwd-assignment.ini` | positive | `NREA-SEC-004` | Synthetic passwd assignment using single quotes; not a credential. |
| `config/session-jwt-example.txt` | positive | `NREA-SEC-005` | Second synthetic JWT shape; clearly fake. |
| `dist/account.js` | positive | `NREA-ARCH-001` | Architecture keyword isEntitled in a bundled JS file. |
| `vendor/MonoBleedingEdge/EmbedRuntime/settings.map` | hard-negative | none | Legitimate XML runtime settings.map under a vendor/MonoBleedingEdge path. |
| `assets/lookup.map` | hard-negative | none | Valid JSON .map that is not a source map (no sources/mappings/sections). |
| `assets/plain.map` | hard-negative | none | Non-JSON .map text; not a JSON source-map candidate. |
| `docs/env-placeholder.txt` | hard-negative | none | Placeholder env example with no secret-like quoted assignment and no .env glob match. |
| `config/settings.example.json` | hard-negative | none | Benign example config, not a development config name. |
| `config/prod.json` | negative | none | Production config name. |
| `config/application-prod.properties` | negative | none | Production Java properties name. |
| `.envrc` | positive | `NREA-CFG-001` | direnv file; shipped `.envrc` is development configuration (rule added in `04682f1`, relabelled 2026-12-19). |
| `README.md` | negative | none | Benign root documentation. |
| `docs/user-guide.md` | negative | none | Benign documentation with a non-internal filename. |
| `docs/security-notes.txt` | hard-negative | none | Security guidance prose with no secret assignment pattern. |
| `assets/model.dat` | negative | none | Non-sensitive .dat asset (internal classification only). |
| `LICENSE` | negative | none | Benign root text file with no matched extension. |
| `dist/app.js` | hard-negative | none | Bundled .js outside src/ is not denied source code by the standard profile. |
| `public/theme.css` | negative | none | Benign stylesheet. |
| `docs/symbols.txt` | hard-negative | none | Text note about symbols; not a debug symbol file. |
| `config/appsettings.Production.json` | negative | none | Production appsettings name does not match the Development config glob. |
| `config/settings.Development.json.example` | hard-negative | none | Example suffix prevents matching **/settings.Development.json. |
| `config/prod.properties` | negative | none | Production Java properties name. |
| `config/feature.dev.json.bak` | hard-negative | none | .bak suffix prevents matching **/*.dev.json. |
| `config/appsettings.json` | negative | none | Base appsettings name without Development. |
| `config/development-notes.md` | hard-negative | none | Filename contains development but matches no internal-doc or dev-config glob. |
| `docs/developer-notes.md` | negative | none | Benign developer documentation that is not dev-notes.md or *-internal.md. |
| `internal-notes/readme.txt` | hard-negative | none | Directory name contains internal but is not the internal/ path segment. |
| `docs/design-notes.txt` | hard-negative | none | Internal doc glob requires .md, not .txt. |
| `docs/security-guidance.md` | hard-negative | none | Security prose with no secret assignment pattern or architecture keyword. |
| `docs/key-policy.md` | hard-negative | none | Mentions private keys in prose without a PEM header. |
| `config/short-value.txt` | hard-negative | none | Quoted secret-like value shorter than the 12-character minimum. |
| `config/unquoted-value.txt` | hard-negative | none | Secret-like assignment without quotes does not match SEC-004. |
| `config/template-value.txt` | hard-negative | none | Template placeholder value is excluded by the secret-assignment regex. |
| `config/cloud-lower.txt` | hard-negative | none | Lowercase cloud-key-like text does not match the uppercase key prefix. |
| `config/token-short.txt` | hard-negative | none | Source-control token prefix with too few characters. |
| `config/jwt-short.txt` | hard-negative | none | JWT-like shape with segments below the minimum length. |
| `assets/array.map` | hard-negative | none | Valid JSON .map array, not a JSON object source map. |
| `assets/empty.map` | hard-negative | none | Empty .map file is not JSON-like and is not flagged. |
| `assets/source-map.json` | hard-negative | none | Source-map-shaped JSON with a .json extension, not .map. |
| `dist/app.js.map.txt` | hard-negative | none | .txt suffix prevents matching the .map source-map extension. |
| `packages/readme.nupkg.txt` | hard-negative | none | Filename mentions nupkg but extension is .txt. |
| `debug/readme.md` | hard-negative | none | Markdown note in a debug directory is not a symbol file. |
| `src/engine.ts.bak` | hard-negative | none | .bak suffix prevents matching denied source extensions. |
| `public/vendor.min.js` | hard-negative | none | Minified .js outside src/ is not denied source by the standard profile. |
| `dist/license.js` | hard-negative | none | Filename contains license but content has no architecture keyword. |
| `docs/architecture.md` | negative | none | Benign architecture documentation without entitlement keywords. |
| `assets/hero-banner.png` | negative | none | Non-sensitive public image asset. |
| `config/application-staging.properties` | hard-negative | none | Staging properties name does not match Java dev-config heuristics. |
| `config/dev.json.example` | hard-negative | none | Example suffix prevents matching the config/dev.json dev-config glob. |
| `config/not-dev.properties` | hard-negative | none | Hyphenated not-dev.properties does not end with .dev.properties. |
| `config/settings.Production.json` | negative | none | Production settings name does not match Development config globs. |
| `config/appsettings.Development.json.txt` | hard-negative | none | .txt suffix prevents matching the Development appsettings glob. |
| `config/dev.yaml` | hard-negative | none | YAML dev file matches no JSON-only dev-config glob. |
| `docs/design-notes.md.bak` | hard-negative | none | .bak suffix prevents matching the design-notes.md internal-doc glob. |
| `docs/internal-guide.md` | hard-negative | none | Filename contains internal but is not the internal/ path segment or *-internal.md. |
| `notes/internal-notes.txt` | hard-negative | none | Filename mentions internal but is not an internal-doc glob match. |
| `docs/entitlement-notes.md` | hard-negative | none | Filename mentions a keyword word, but architecture keywords are content-only. |
| `docs/pricing-overview.md` | hard-negative | none | Benign prose without any exact architecture keyword. |
| `web/.gitignore.bak` | hard-negative | none | .bak suffix prevents matching the .gitignore metadata glob. |
| `packages/app.nupkg.sha512` | hard-negative | none | Package hash sidecar is not a .nupkg metadata artifact. |
| `src/app.user.txt` | hard-negative | none | Filename contains .user but the final extension is .txt. |
| `private/readme.txt` | hard-negative | none | Directory name private does not match sensitive asset filename globs. |
| `assets/proprietor-model.dat` | hard-negative | none | Filename contains proprietor, not proprietary; .dat is internal only. |
| `assets/public-poster.png` | negative | none | Non-sensitive public image asset. |
| `tools/src/helper.cjs.bak` | hard-negative | none | .bak suffix prevents matching the **/src/**/*.cjs source glob. |
| `src/player.mjs.bak` | hard-negative | none | .bak suffix prevents matching the **/src/**/*.mjs source glob. |
| `docs/example.go.txt` | hard-negative | none | Filename contains .go but the final extension is .txt. |
| `vendor/third_party/main.pyc` | hard-negative | none | Compiled .pyc is not a denied .py source extension. |
| `symbols/game.pdb.txt` | hard-negative | none | .txt suffix prevents matching the .pdb debug symbol extension. |
| `symbols/app.dSYM.txt` | hard-negative | none | Filename mentions .dSYM but is not a file inside a .dSYM bundle. |
| `assets/empty-object.map` | hard-negative | none | Valid empty JSON object has no sources, mappings, or sections keys. |
| `assets/bad-array.map` | hard-negative | none | Malformed JSON-like .map array does not start with { and is not flagged. |
| `assets/null.map` | hard-negative | none | Valid JSON null is not a JSON object source map. |
| `assets/whitespace.map` | hard-negative | none | Whitespace-only .map is not JSON-like and is not flagged. |
| `config/cloud-long.txt` | hard-negative | none | Cloud-key-like shape is one character too long for the exact key pattern. |
| `config/ghp-29.txt` | hard-negative | none | Source-control token prefix with 29 body characters is below the minimum. |
| `config/space-value.txt` | hard-negative | none | Quoted secret-like value containing a space is excluded by the regex. |
| `config/my-key-value.txt` | hard-negative | none | Underscore prefix means secret has no word boundary at the key start. |
| `config/angle-value.txt` | hard-negative | none | Angle-bracket placeholder characters are excluded by the regex. |
| `config/jwt-not-eyj.txt` | hard-negative | none | JWT-like shape whose second segment does not start with the required prefix. |
| `docs/key-lower-example.txt` | hard-negative | none | Lowercase private-key wording does not match the case-sensitive header pattern. |
| `docs/pgp-block-example.txt` | hard-negative | none | PGP block header wording does not match the private-key header pattern. |
| `assets/icon.bin` | hard-negative | none | Binary-like .bin is not text-like, so content keywords are not scanned. |
| `docs/plan-rules.txt` | hard-negative | none | Prose mentions premium but not the exact isPremium architecture keyword. |

All "sensitive-looking" values in the temp corpus are synthetic placeholders
assembled at runtime by the script; none are real credentials, keys, tokens, or
personal data.

## Latest local result

Command:

```text
python scripts/detection_metrics.py --nrea target/release/nrea.exe \
  --json-out <temp>/nrea-detection-metrics.json \
  --min-micro-precision 1.0 --min-micro-recall 1.0 \
  --min-macro-precision 1.0 --min-macro-recall 1.0 \
  --min-rule-precision 1.0 --min-rule-recall 1.0
```

Against `target/release/nrea.exe` (tool version `1.0.0`, development build 2026-12-19, profile `standard`,
scan complete, 135 files scanned, scan exit code 1 because findings are present).

- **MEASURED synthetic controlled corpus result**: TP 54, FP 0, FN 0; micro
  precision/recall/F1 = 1.0/1.0/1.0; macro precision/recall/F1 = 1.0/1.0/1.0
  across 13 rules; passed = true; threshold failures = none.
- Per-rule support: `NREA-CFG-001` 11; `NREA-MAP-001` 7; `NREA-SRC-001` 6;
  `NREA-DBG-001` 5; `NREA-ASSET-001` 4; `NREA-META-001` 4; `NREA-ARCH-001` 3;
  `NREA-DOC-001` 3; `NREA-SEC-004` 3; `NREA-SEC-001` 2; `NREA-SEC-002` 2;
  `NREA-SEC-003` 2; `NREA-SEC-005` 2.
- Ignored out-of-scope finding: `NREA-INT-001` at `.` (no integrity manifest in
  this synthetic corpus).

This 1.0 result only says the stock built-in rules matched these 135 hand-labeled
fixtures under the standard profile. It does not establish real-world precision,
recall, absence of false positives on other inputs, or protection.

## Limits

- The corpus is small, first-party, and synthetic; files are tiny text
  placeholders, not real releases, binaries, archives, or vendor SDKs.
- Labels encode intended stock-policy behavior on these fixtures, not
  independent third-party ground truth.
- Only built-in file-level rules in `SCORED_RULES` are measured; repository
  integrity (`NREA-INT-001`), external adapters, and binary/archive rules are
  excluded.
- `.env.example` is intentionally a secret-rule hard negative but a
  `NREA-CFG-001` positive because the stock policy treats all `.env.*` names as
  development configuration; change the policy/labels deliberately if that
  behavior changes.
- `config/db-settings.json` is a hard negative because the stock `NREA-SEC-004`
  regex requires the secret-like key word directly followed by `:` or `=`;
  quoted JSON keys (`"password": "..."`) do not match, while the unquoted INI
  fixture `config/db-settings.ini` does. Change labels deliberately if that
  regex changes.
- Additional hard negatives document current stock boundaries: secret-assignment
  word boundaries and excluded placeholder characters (`config/my-key-value.txt`,
  `config/space-value.txt`, `config/angle-value.txt`), content-only architecture
  keyword matching (`docs/entitlement-notes.md`), text-like content scanning
  (`assets/icon.bin`), filename-based sensitive-asset globs (`private/readme.txt`
  does not match, while `data/private-customers.json` does), and fail-closed
  source-map handling (`assets/empty-object.map` and `assets/bad-array.map` are
  not flagged).
- Thresholds are configurable regression gates for this corpus, not a security
  certification.

## Tests

`python scripts/test_detection_metrics.py` runs 12 stdlib `unittest` cases using
a tiny fake CLI in a temporary directory (no network, no built binary required).
They cover deterministic corpus materialization and the 135-file/53-finding
fingerprint, label and per-rule support counts, expanded category coverage and
kind consistency, hard negatives, metric math including undefined values,
perfect and imperfect classifications, duplicate/external/unexpected findings,
incomplete scans, threshold overrides, JSON output, CLI error handling, and the repository-derived real-code corpus (deterministic materialization, 37 files / 33 expected findings / 8 exercised rules, source-path validation and fake-CLI scope checks, plus external manifest ingestion and fail-closed validation tests).

## Repository-derived real-code corpus (`--corpus real-world-derived`)

To complement the synthetic placeholders, `scripts/detection_metrics.py
--corpus real-world-derived` materializes 37 **tracked first-party repository
files** (real source, configs, docs, manifests and source maps; no third-party
files are vendored) into realistic release paths in a temporary directory. It
has 28 positive files / 33 expected findings across 8 built-in rules and 5 hard
negatives + 4 negatives (real JS runtime, Cargo manifest, package manifest,
security-review prose, JSON schema and benign assets/configs). Measured result (stock `standard`
profile, `target/release/nrea.exe`): TP 33 / FP 0 / FN 0, micro/macro 1.0; raw
evidence in `benchmarks/raw/detection-metrics/real-world-derived.json`. This is
still first-party and not independent third-party real-world ground truth; the
repository-derived corpus does not exercise all 13 scored rules (rules with no
support are skipped by per-rule thresholds), and external adapter findings
(such as gitleaks) are excluded from scoring.

## External labeled corpus ingestion (`--corpus external`)

No third-party corpus is vendored in this repository. To run the same benchmark on an
independently sourced labeled corpus, supply a strict `nrea-detection-external-manifest-v1` JSON
manifest plus a root directory:

```json
{
  "schema": "nrea-detection-external-manifest-v1",
  "name": "external-corpus-name",
  "source": "https://example.invalid/pinned-source-commit-or-archive",
  "license": "MIT",
  "notes": "caller-attested labeling protocol",
  "files": [
    {"path": "config/dev.json", "expected": ["NREA-CFG-001"], "kind": "positive", "note": "label reason", "sha256": "<optional 64 lowercase hex>"},
    {"path": "docs/guide.md", "expected": [], "kind": "hard-negative"}
  ]
}
```

```bash
python scripts/detection_metrics.py --nrea target/release/nrea.exe \
  --corpus external --external-manifest /path/to/manifest.json --external-root /path/to/corpus-root \
  --json-out /path/to/external-result.json
```

The manifest must contain exactly `schema`, `name`, `source`, optional `license`/`notes` and
`files`; each file entry has `path`, `expected` rule IDs (all in `SCORED_RULES`), `kind`
(`positive`/`negative`/`hard-negative`), optional `note` and optional `sha256` (verified when
present). The loader rejects duplicate JSON keys, unknown fields, duplicate/unsafe paths,
symlink/reparse components, missing/non-regular files, positive entries without labels,
non-positive entries with labels, SHA-256 mismatches, and oversized manifests or corpora (4 MiB
manifest, 100,000 files, 512 MiB total). Files are copied byte-for-byte into a temporary corpus;
the result reports `scope: external-labeled-corpus`, corpus name, manifest SHA-256, source and
license. Labels/provenance are caller-attested and not independently verified by NREA; rules with
no labels/predictions are skipped by per-rule thresholds.

Committed third-party provenance samples under `benchmarks/raw/detection-metrics/` record 45
files from four MIT packages with per-file SHA-256 hashes but **without vendoring the third-party
files**: `openclaw@2026.4.2` (29 files / 19 expected findings / 9 rules -> TP 19),
`firebase-tools@15.9.1` (14 files / 13 expected findings / 6 rules -> TP 13), `litellm@1.91.0`
(1 file / 1 expected `NREA-META-001` -> TP 1) and `anthropics/claude-code-action@1fc5034` (1 file /
2 expected `NREA-SEC-003` + `NREA-SRC-001` -> TP 2); combined FP 0 / FN 0, micro/macro 1.0, all 13
scored rules exercised. Labels are caller-attested; independent human-labeled real-world
precision/recall remains **NOT MEASURED**.
