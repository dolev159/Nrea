# Unity Addressables release auditing (experimental)

Status: **experimental.** `integrations/unity/scan-addressables.mjs` is an optional Node 22+
stdlib adapter for Unity Addressables release artifacts. It is validated against the synthetic
JSON/text fixtures under `fixtures/unity-demo/addressables/` and against a real Unity 6000.7.0f1
Addressables 4.2.0 JSON-catalog build (`scripts/unity-addressables-real-e2e.ps1`, evidence under
`benchmarks/raw/unity-addressables-real/`, see
[unity-addressables-real-validation.md](unity-addressables-real-validation.md)). Binary catalogs
(Addressables 4.2.0's default), AssetBundle payload contents, other Addressables versions and
Unity serialization formats beyond the validated runtime settings JSON are **NOT MEASURED**. No
base64/binary catalog payload is decoded or extracted.

## What it audits

- `catalog.json` and `settings.json` via a bounded strict JSON parser (duplicate keys, invalid UTF-8,
  BOMs, trailing data, comments, malformed numbers/escapes, deep nesting and oversized nodes/strings
  fail closed).
- Two `settings.json` shapes:
  - the legacy editor-shaped settings used by the synthetic fixtures; and
  - the real Addressables 4.x runtime `ResourceManagerRuntimeData` shape emitted by a content build
    (`m_buildTarget`, `m_SettingsHash`, `m_CatalogLocations`, `m_LogResourceManagerExceptions`,
    `m_ExtraInitializationData`, `m_DisableCatalogUpdateOnStart`, `m_IsLocalCatalogInBundle`,
    `m_CertificateHandlerType`, `m_AddressablesVersion`, `m_maxConcurrentWebRequests`,
    `m_CatalogRequestsTimeout`; optional `m_CcdManagedData`). Runtime settings must be a supported
    Addressables `4.x.y` version with the expected required/allowed keys and field types (including
    each `m_CatalogLocations` entry and `SerializedData` byte array). Unknown keys, missing fields,
    wrong types, unsupported versions and malformed/duplicate/oversized JSON fail closed with a high
    finding.
- Runtime catalog location `m_InternalId` values are recorded as `CatalogLocation.InternalId`
  load-path configuration and inspected like other config values: local paths are redacted and
  reported (`NREA-ADDR-002`), remote URLs are sanitized/reported (`NREA-ADDR-003`, high on insecure
  HTTP, credentials or secret-like components), and secret-like markers are redacted
  (`NREA-ADDR-007`). `SerializedData` byte arrays are shape-validated only and not decoded.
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
powershell -ExecutionPolicy Bypass -File scripts/unity-addressables-real-e2e.ps1
```

Exit codes: `0` pass, `1` findings at/above threshold, `2` usage or IO error. The synthetic leaky
fixture is expected to fail at `high`; the clean fixture passes. The node test suite (18 tests) covers
the legacy synthetic fixtures plus sanitized real-shape runtime settings, remote catalog URL and
local path exposure/redaction, secret-like runtime values, and fail-closed unknown/malformed/
wrong-type/duplicate/oversized runtime settings.

## Limits

- Real-build validation covers only a Unity 6000.7.0f1 / Addressables 4.2.0 StandaloneWindows64 build
  with `EnableJsonCatalog = true`; other versions, platforms and build modes are NOT MEASURED.
- Binary catalogs (`catalog.bin`, Addressables 4.2.0's default) are not audited; no JSON catalog is
  present in that mode.
- Real `.bundle` files are non-text and receive only path-policy checks; their contents are not
  opened or parsed, and no extraction/decompression/rewriting is performed.
- Runtime `settings.json` `SerializedData` byte arrays are validated but not decoded.
- Heuristic path/field/pattern checks, not proof of exploitation or secrecy.
- Keep authoritative game logic, pricing and secrets on a server you control.

## Evidence

`scripts/unity-addressables-e2e.ps1` runs the adapter tests and clean/leaky fixture scans and writes
path-hygienic raw evidence under `benchmarks/raw/unity-addressables-demo/` (`summary.json`,
`clean-scan.json`, `leaky-scan.json`, output logs, adapter test log). Measured synthetic fixture
results: clean 4/4 artifacts, 5 findings (0 high), exit 0; leaky 4/4 artifacts / 7 files, 14 findings
(4 high, 6 medium, 4 info), exit 1; path hygiene passed.

`scripts/unity-addressables-real-e2e.ps1` builds real Addressables content in a temporary copy of
`fixtures/unity-demo` using the Editor-bundled Addressables 4.2.0 package and writes path-hygienic
evidence under `benchmarks/raw/unity-addressables-real/`. Measured final run: 4/4 artifacts and 7/7
files scanned (3 non-text bundles path-policy only), 4 info findings (0 high), `scan_complete=true`,
exit 0 at `--fail-on high`; real runtime `settings.json` audited via `settings_schema=runtime` with
1 catalog location recorded as `CatalogLocation.InternalId` (runtime placeholder, not remote), 0 local
paths, 0 remote URLs, 0 secret-like markers. Binary catalogs and bundle contents were NOT audited.
