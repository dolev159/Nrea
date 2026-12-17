# Unity Addressables release auditing (experimental)

Status: **experimental, synthetic-fixture-validated only.** `integrations/unity/scan-addressables.mjs`
is an optional Node 22+ stdlib adapter for Unity Addressables release artifacts. It has been tested
only against the synthetic JSON/text fixtures under `fixtures/unity-demo/addressables/`; it has not
been validated against a real Unity Addressables build, binary catalog data, AssetBundle contents or
Unity serialization formats. No base64/binary catalog payload is decoded or extracted.

## What it audits

- `catalog.json` and `settings.json` via a bounded strict JSON parser (duplicate keys, invalid UTF-8,
  BOMs, trailing data, comments, malformed numbers/escapes, deep nesting and oversized nodes/strings
  fail closed).
- Optional `catalog.hash` and `link.xml` presence/validity checks.
- Local build/source paths (redacted), remote URL/load-path configuration (sanitized, credentials and
  query secrets redacted), shipped source maps/dev configs/internal docs, and secret-like markers
  (values never logged).
- Directory and file/byte/entry bounds; malformed, oversized, truncated or unreadable inputs fail
  closed with a high finding and nonzero exit at the default threshold.

It never executes, extracts, decompresses, decrypts, evaluates or rewrites inspected artifacts. The
only file it writes is the explicit `--json` report.

## Rules

`NREA-ADDR-001` through `NREA-ADDR-009` cover local path exposure, remote/load configuration, shipped
source/map/dev artifacts, internal docs, redacted secret-like markers and fail-closed coverage gaps.
See the adapter source and tests for exact severity and evidence wording.

## Usage and tests

```sh
node integrations/unity/scan-addressables.mjs fixtures/unity-demo/addressables/leaky --fail-on high
node --test integrations/unity/scan-addressables.test.mjs
powershell -ExecutionPolicy Bypass -File scripts/unity-addressables-e2e.ps1
```

Exit codes: `0` pass, `1` findings at/above threshold, `2` usage or IO error. The synthetic leaky
fixture is expected to fail at `high`; the clean fixture passes.

## Limits

- Synthetic fixtures only; real Addressables/editor/device behavior is NOT MEASURED.
- Heuristic path/field/pattern checks, not proof of exploitation or secrecy.
- Binary/encoded catalog payloads, AssetBundles and runtime loading are not inspected.
- Keep authoritative game logic, pricing and secrets on a server you control.

## Evidence

`scripts/unity-addressables-e2e.ps1` runs the adapter tests and clean/leaky fixture scans and writes
path-hygienic raw evidence under `benchmarks/raw/unity-addressables-demo/` (`summary.json`,
`clean-scan.json`, `leaky-scan.json`, output logs, adapter test log). Measured synthetic fixture
results: clean 4/4 artifacts, 5 findings (0 high), exit 0; leaky 4/4 artifacts / 7 files, 14 findings
(4 high, 6 medium, 4 info), exit 1; path hygiene passed.
