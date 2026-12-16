# Secure Architecture assessment (experimental)

> **Status: Experimental.** The optional Secure Architecture static-assessment adapter
> (`integrations/architecture/scan-architecture.mjs`) was tested on the first-party synthetic
> fixture `fixtures/architecture-demo/` (Node 24.14.1, `nrea` 0.3.0) and on temporary synthetic
> files in its `node:test` suite. It has **not** been validated against a real production client
> codebase, framework or language toolchain. The Rust core scanner is unchanged by this work.

The adapter assesses whether sensitive authority (pricing/business calculation,
licensing/entitlement decisions, feature gating/role checks and secret-like material) is embedded
in client-side source code. It is a bounded, heuristic, in-memory static assessment: it never
executes, imports, fetches, extracts, rewrites or obfuscates scanned files, and it never writes
matched secret values into its report or CLI output.

## 1. Why client-side authority matters

Anything shipped to a client can be read, copied and modified by the user. That includes
JavaScript bundles, mobile app code, desktop app code and embedded configuration:

- pricing, discount, tax and quote formulas can be inspected and bypassed;
- license validation, entitlement tiers, seat limits and expiry decisions can be patched;
- feature gates and role/admin checks can be bypassed unless the server enforces them;
- API keys, signing keys, encryption keys, tokens and hardcoded admin/backdoor passwords embedded
  in client code are readable by every user and must be treated as compromised.

Minification and obfuscation are not secrecy: client code can be reformatted, instrumented and
analyzed. Authoritative decisions, secrets and enforcement belong on a trusted server you control.
The client should be a thin presentation/API layer whose checks are UX hints or tamper evidence
only, never the trust boundary.

The Rust core scanner has a generic keyword-based advisory (`NREA-ARCH-001`). This adapter adds a
deeper, language-aware, bounded heuristic assessment and server/client architecture evidence
without changing the core scanner.

## 2. What the adapter scans

`integrations/architecture/scan-architecture.mjs` is an optional Node 22+ adapter using only the
Node standard library. It accepts a source/release directory and audits files bounded by the
limits in section 5.

### Language and file coverage

| Language / family | Extensions | Coverage |
|---|---|---|
| JavaScript / TypeScript | `.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.tsx`, `.vue`, `.svelte` | Function/arrow/method definitions, constants, arithmetic, feature gates, role checks, secrets, minification/obfuscation shape |
| Python | `.py` | `def` functions, constants/assignments, arithmetic, gates, roles, secrets |
| Java / Kotlin | `.java`, `.kt`, `.kts` | Methods/functions (`fun`/method signatures), constants, comparisons, gates, roles, secrets |
| C# / .NET | `.cs` | Methods (block and expression-bodied), constants, comparisons, gates, roles, secrets |
| Swift | `.swift` | `func` functions, `let` constants, comparisons, gates, roles, secrets |
| C / C++ / Go / Rust (basic) | `.c`, `.h`, `.cc`, `.cpp`, `.cxx`, `.hpp`, `.go`, `.rs` | Generic function/constant/comparison/secret patterns only; no dedicated syntax validation or dedicated multi-language tests |
| Client configuration (secrets only) | `.json`, `.yaml`, `.yml`, `.env`, `.properties`, `.plist`, `.xml`, `.toml`, `.ini`, `.conf`, `.config` | Secret-like assignments/patterns only; no logic heuristics |

Unrecognized extensions are counted as audited files but not content-scanned. Symlinks and `.git`
directories are skipped. Binary/NUL, oversized, over-budget and unreadable files are skipped
gracefully with counters and notes; skipped files are not claimed clean.

### Client vs server roles

- Paths under a leading `client/`, `clients/`, `frontend/`, `front-end/`, `web/`, `mobile/`,
  `app/`, `apps/`, `src/`, `lib/` or `packages/` directory are **client** code.
- Paths under `server/`, `servers/`, `api/`, `backend/` or `functions/` directories (when not
  already under a leading client directory) are **server** components.
- Root-level source files default to **client** (the adapter is aimed at client/release source
  directories). A file named `api-client.js` at the root is still client code; only directory
  names decide server role.
- Server source files are counted as architecture evidence and are **not** reported as client-side
  logic findings. They are also not content-scanned for server secrets in this version.

### Architecture evidence

- When `server/` or `api/` (or `backend/`/`functions/`) source files are present alongside client
  code, the adapter emits informational `NREA-ARCHA-006` and positive architecture notes. It
  counts client API-call markers (`fetch`, `axios`, `XMLHttpRequest`, `requests.*`, `httpx`,
  `urllib.request`, `HttpClient`, `OkHttpClient`, `Retrofit`, `HttpURLConnection`, `URLSession`,
  `Alamofire`, and `"/api/..."` path literals; markers are approximate and capped).
- A thin client (client source files, at least one API-call marker, no client-side findings in
  rules 001–004) is recorded as `architecture.thin_client: true`.
- Sensitive client logic with no server/api components sets
  `architecture.client_only_sensitive_logic: true` and adds a note that authoritative decisions
  appear to live in client code only.
- Server presence is **static architecture evidence only**. It does not prove the server actually
  enforces pricing, entitlement, authorization or secret handling; verify endpoints separately.

## 3. Heuristics and rules

Heuristics are deliberately split between high-confidence structural patterns and weaker advisory
signals. Matched values and source snippets are never copied into findings; evidence contains only
signal labels, counts and a heuristic disclaimer.

| Rule | Severity | Category | Trigger (heuristic) |
|---|---|---|---|
| `NREA-ARCHA-001` | `high` (numeric pricing constant or pricing arithmetic present); `medium` (pricing function definition alone) | `client-side-business-logic` | Client source matches pricing function names (`computeQuote`, `calculatePrice`, `applyDiscount`, `computeTax`, … in camelCase/snake_case/PascalCase), numeric pricing/tax/discount/rate constants (`TAX_RATE`, `DISCOUNT_BPS`, `PRICE_PER_SEAT_CENTS`, `PLAN_PRICES`, …), or arithmetic/assignment with pricing identifiers (`priceCents`, `subtotalCents`, `discountBps`, `taxRate`, `totalCents`, …) |
| `NREA-ARCHA-002` | `high` (license/entitlement function, license-key validation logic or tier matrix); `medium` (plan/tier comparison, seat-limit or expiry check alone) | `client-side-licensing-authority` | Client source defines `validateLicense`/`isEntitled`/`hasEntitlement`/… functions; compares/tests `licenseKey`/`license_key`; declares `LICENSE_TIERS`/`ENTITLEMENTS`/… matrices; compares plan/tier against `free`/`pro`/`enterprise`/…; checks seat limits or expiry |
| `NREA-ARCHA-003` | `critical` (PEM private-key header, cloud access key, payment live secret key); `high` (Google/GitHub/Slack/JWT/Bearer patterns and hardcoded secret-like assignments) | `embedded-secret-material` | Client source or client config matches built-in credential patterns or a hardcoded literal assignment to a secret-like name (API key, secret, password/passwd/pwd, token, credential, private/signing/encryption/AES/HMAC/master key, admin/backdoor credential). Labels only; values redacted |
| `NREA-ARCHA-004` | `high` (role/admin authorization check or admin function); `medium` (feature gate function or feature matrix) | `client-side-feature-gating` | Client source checks `role`/`permissions` against `admin`/`root`/`superuser`/…, defines `isAdmin`/`requireAdmin`/…, or calls/defines `hasFeature`/`canAccessFeature`/`featureGate`/… or declares `FEATURE_MATRIX`/`FEATURE_FLAGS`/… |
| `NREA-ARCHA-005` | `low` (advisory) | `client-side-obfuscation-note` | JavaScript/TypeScript client file is minified (longest line ≥ 500 chars) or obfuscation-like (≥ 8 `_0x…` hex identifiers or ≥ 50 `\xNN`/`\uNNNN` escapes). Notes that heuristic markers may be incomplete and obfuscation is not secrecy |
| `NREA-ARCHA-006` | `info` (positive signal) | `server-authority-evidence` | Paired server-side source component(s) found under `server/`/`api/`/`backend/`/`functions/`; evidence records server file count and client API-call markers |

### False-positive and false-negative controls

- **Field mapping is not logic.** A thin client such as `const priceCents = quote.priceCents;` does
  not trigger `NREA-ARCHA-001`; pricing identifiers must participate in arithmetic, a numeric
  assignment, a pricing constant declaration or a pricing function.
- **Plain plan words are not authority.** Words such as `pro`, `enterprise` or `price` in comments,
  labels or response-field names do not trigger alone; plan/tier comparisons need an explicit
  conditional/comparison against a known plan word.
- **Environment lookups are not hardcoded secrets.** Values read from `process.env`, `os.environ`,
  `System.getenv`, `Environment.GetEnvironmentVariable`, interpolation (`${…}`, `{{…}}`), `$VAR`
  references or `<placeholder>` forms are excluded from secret-assignment detection.
- **Non-secret name suffixes are excluded.** Names ending in `Header`, `Name`, `Label`, `Field`,
  `Env`, `Url`, `Path`, `Type`, `Length`, `Count`, `Limit`, `Policy`, `Placeholder`, `Regex`, … are
  not treated as secret assignments (for example `apiKeyHeader = "X-API-Key"`).
- **Assignment operators are strict.** `===`, `==`, `=>` and comparisons are not treated as secret
  assignments; only `=`/`:=` (and `:` in config files) with a hardcoded string literal count.
- **Assignments and provider patterns are bounded.** Assignment scans inspect at most 200 matches
  per pattern per file; marker counts are capped; matched values are never stored.

## 4. CLI, report and integration

```text
node integrations/architecture/scan-architecture.mjs <source-dir> [options]

  --json <file>                  Write the JSON report to this path
  --fail-on <level>              info | low | medium | high | critical | none (default: high)
  --max-dir-files <n>            default 5000
  --max-search-depth <n>         default 8
  --max-text-files <n>           default 500
  --max-text-bytes <n>           default 524288 (512 KiB per text file)
  --max-total-text-bytes <n>     default 4194304 (4 MiB per tree)
```

Exit codes: `0` pass, `1` findings at or above `--fail-on`, `2` usage or IO error. Stdout prints a
bounded summary, one line per finding (rule ID, sanitized relative path, title; no secret values)
and notes. `--json` writes the report only to the requested path.

The JSON report is an NREA-style subset with `schema_version`, `tool`, `generated_utc`,
`experimental: true`, `root_label` (basename only), `target_kind: "source-directory"`, `limits`,
`files` (file/source/client/server/config/text counters and skipped counters), `languages`
(per-language files/bytes scanned), `architecture` (client/server counts, server component paths,
client API-call markers, `server_authority_evidence`, `client_only_sensitive_logic`, `thin_client`),
`findings` (`id`, `rule_id`, `title`, `severity`, `category`, `path`, `origin`, `evidence`,
`remediation`), `summary` and `notes`.

Reported paths are relative to the target and sanitized: backslashes become `/`, drive prefixes
are stripped, control characters become `?`, `.`/`..` segments are dropped and `:` becomes `_`.
No absolute local paths or matched secret values are written to the report.

### Integration with NREA core

The adapter is separate from the Rust core scanner and is not required to build or use NREA.
Recommended CI flow for a client release:

1. Run the adapter gate on the client/release source directory:
   `node integrations/architecture/scan-architecture.mjs client-src --json architecture-report.json --fail-on high`
2. Optionally run the core scanner on the same tree and render a dashboard:
   `nrea scan client-src --json scan.json`, then
   `nrea report --input scan.json --format html --output architecture-dashboard.html`.
3. Move authoritative pricing, licensing, entitlement, feature-gate and secret handling server-side;
   keep client checks as UX hints only and verify server enforcement with separate API tests.

On the insecure fixture, core `nrea scan` reports **2 low findings** (keyword advisory
`NREA-ARCH-001` on `client/licensing.js` and missing-manifest `NREA-INT-001`), while the adapter
reports **4 high findings** (`NREA-ARCHA-001` to `NREA-ARCHA-004`). Core `NREA-ARCH-001` is a
single-keyword advisory; the adapter distinguishes pricing, licensing/entitlement, secrets,
feature gating/roles and architecture evidence with different severities.

## 5. Exact limits

| Limit | Default | Behavior when reached |
|---|---|---|
| Files audited under directory | 5,000 | Extra files skipped; `files_truncated: true` and a note |
| Directory recursion depth | 8 | Deeper directories are not discovered |
| Text files extracted in memory | 500 | Extra files counted in `skipped_file_budget` and noted |
| Bytes per text file | 524,288 (512 KiB) | Larger files counted in `skipped_size_limit` and noted; not inspected |
| Total text bytes per tree | 4,194,304 (4 MiB) | Further files counted in `skipped_byte_budget` and noted |
| Binary/NUL scannable file | — | Counted in `skipped_binary` and noted; not inspected |
| Read error | — | Counted in `skipped_read_error` and noted; not inspected |
| Assignment matches per pattern per file | 200 | Remaining matches ignored; scan stays bounded |
| Marker counts per pattern | 1,000 (API markers capped at 10,000 total) | Counts capped |
| JS minified line threshold | 500 chars | Advisory `NREA-ARCHA-005` |
| JS obfuscation thresholds | ≥ 8 `_0x…` identifiers or ≥ 50 hex/unicode escapes | Advisory `NREA-ARCHA-005` |

Additional safety properties:

- The adapter never writes extracted text to disk, never executes or imports scanned files, and
  makes no network calls.
- Traversal order is sorted for deterministic findings/report ordering; symlinks and `.git` are
  skipped.
- All temp directories created by adapter tests and the e2e script are removed after use
  (asserted); the e2e script checks every evidence file for local user-profile/drive/temp/repo
  paths and the synthetic placeholder values.

## 6. Measured fixture results (MEASURED)

All numbers below were measured on the first-party synthetic fixture on 2026-12-16 UTC
(Node 24.14.1, `nrea` 0.3.0). No real application, network or paid service was involved; the
adapter never executes scanned files. Raw evidence is under `benchmarks/raw/architecture-demo/`.

### Fixture

- `fixtures/architecture-demo/` contains **6 source files / 4,844 bytes** (`insecure/` 4 files,
  2,696 bytes; `secure/` 2 files, 2,148 bytes). Rebuilding with
  `node fixtures/architecture-demo/build-fixture.mjs` is idempotent: the fixture tree SHA-256
  stayed `a5a6126fbc2a88c4fda9701bbef6ed8945a5a81ba778a6f71d4b4da44444a37a`
  (`rebuild_idempotent: true`).
- `insecure/`: `client/pricing.js` (791 bytes, SHA-256
  `23b272e6abbd8e5d75a105e7dcfadb0dbc43544f34f96fa8347a5ec102669c31`),
  `client/licensing.js` (927 bytes, SHA-256
  `7a40d6c1e0e75d6e0d9284bb79b2568a4fbb3960637c9c7dfe6997da7ca6ee5d`),
  `client/feature-gate.js` (556 bytes, SHA-256
  `42e7be4b1759f1d33511da3c6096c5b6b7142acf553886e48bd4cd7fad2864b4`),
  `client/config.js` (422 bytes, SHA-256
  `509cd3182c21b9be0bd6484a49743486d2bdc785627928dd2fa3a9823ffb3bb1`).
- `secure/`: `client/api-client.js` (839 bytes, thin client calling `/api/quote` and
  `/api/entitlement`) and `server/quote-server.js` (1,309 bytes, server-side pricing/licensing/
  entitlement authority).
- Fixture self-test (`node fixtures/architecture-demo/fixture-self-test.mjs`): **9/9 checks passed**
  (`benchmarks/raw/architecture-demo/fixture-self-test.txt`).

### Adapter tests

- `node --test integrations/architecture/scan-architecture.test.mjs`: **13 passed, 0 failed**
  (`benchmarks/raw/architecture-demo/adapter-test.txt`). Coverage: classifiers/path normalization/
  code shape/summary helpers, insecure fixture findings, secure fixture thin client/server
  evidence, secret redaction in JSON and CLI stdout, multi-language cases (Python, Java, Kotlin,
  C#, Swift), clean-control false-positive checks, minified/obfuscated advisory, binary/oversized/
  budget/truncation handling, CLI flags/exit codes/errors, report determinism and path hygiene,
  paired client/server architecture, multi-provider credential/config redaction, and temp cleanup.

### Adapter on `fixtures/architecture-demo/insecure`

- **4 files / 4 source files / 4 text files / 2,696 text bytes** scanned, no skipped files;
  `client_source_files: 4`, `server_source_files: 0`.
- **4 findings** — critical 0, high 4, medium 0, low 0, info 0:
  `NREA-ARCHA-001` ×1 (`client/pricing.js`), `NREA-ARCHA-002` ×1 (`client/licensing.js`),
  `NREA-ARCHA-003` ×1 (`client/config.js`, values redacted), `NREA-ARCHA-004` ×1
  (`client/feature-gate.js`).
- Architecture assessment: `server_authority_evidence: false`,
  `client_only_sensitive_logic: true`, `thin_client: false`, `client_api_call_markers: 0`.
- Gate: exit code **1** at `--fail-on high`; exit code **0** at `--fail-on critical` or `none`.
- Raw evidence: `benchmarks/raw/architecture-demo/insecure-scan.json` (4,839 bytes).

### Adapter on `fixtures/architecture-demo/secure`

- **2 files / 2 source files / 2 text files / 2,148 text bytes** scanned, no skipped files;
  `client_source_files: 1`, `server_source_files: 1`; `languages.javascript` 1 file / 839 bytes.
- **1 finding** — critical 0, high 0, medium 0, low 0, info 1: `NREA-ARCHA-006` ×1 on
  `server/quote-server.js` (positive server-authority signal).
- Architecture assessment: `server_authority_evidence: true`, `server_components:
  ["server/quote-server.js"]`, `client_api_call_markers: 4`, `thin_client: true`,
  `client_only_sensitive_logic: false`. Notes record the paired server-side component, the thin
  client delegation, and that server-side enforcement still requires separate verification.
- Gate: exit code **0** at `--fail-on high` and `--fail-on low`.
- Raw evidence: `benchmarks/raw/architecture-demo/secure-scan.json` (2,587 bytes).

### Core scanner and dashboard

- `nrea scan fixtures/architecture-demo/insecure --json benchmarks/raw/architecture-demo/core-scan-insecure.json`:
  **4 files / 2,696 bytes**, **2 findings** — low 2 (`NREA-INT-001` ×1, `NREA-ARCH-001` ×1);
  exit code **0** (no high findings). Raw evidence: `core-scan-insecure.json` (7,889 bytes).
- `nrea report --input benchmarks/raw/architecture-demo/core-scan-insecure.json --format html --output benchmarks/results/architecture-demo-dashboard.html`:
  wrote **28,963 bytes** (`architecture-demo-dashboard.html`).
- Summary: `benchmarks/raw/architecture-demo/summary.json` (labeled `MEASURED`).
- Path/value hygiene: the e2e script checked all **12 evidence files** (11 raw files totaling
  27,537 bytes + dashboard) for local user-profile/drive/temp/repo paths and synthetic secret
  values (`DEMO_ONLY_...`) and found none; the temp directory was removed
  (`temp_dirs_removed: true`).

## 7. Limitations

- **Heuristic pattern analysis, not semantic proof.** Rules are bounded regular-expression and
  shape heuristics. They can miss obfuscated, generated, split, encoded, concatenated or
  dynamically constructed logic/secrets, and can flag legitimate code (for example a client-side
  price preview calculator, feature-flag UI helper or synthetic test fixture). Absence of a
  finding is not proof that no sensitive logic or secret exists.
- **False positives.** A legitimate client calculator, UI feature gate, role display check,
  hardcoded example string or comment containing a matching identifier can trigger findings.
  Conversely, environment-fallback secrets (`getEnv() || "literal"`), secrets assembled from parts,
  values shorter than 8 characters, and secrets hidden in unrecognized file types are missed.
- **Obfuscated/minified code.** Minified bundles with long lines can hide identifiers from
  heuristics or trigger `NREA-ARCHA-005`; obfuscation is not secrecy and can be reversed. The
  adapter does not deobfuscate or rewrite code.
- **Language coverage is not uniform.** JavaScript/TypeScript, Python, Java/Kotlin, C#/.NET and
  Swift have dedicated function/constant patterns. C/C++/Go/Rust are only scanned with generic
  patterns and are not covered by dedicated multi-language tests. Framework-specific patterns
  (for example Kotlin `mapOf`, decorators, generated code) may not match matrix/constant regexes.
  Client configuration files are scanned for secret patterns only, not business logic.
- **Server evidence is static.** Detecting `server/`/`api/` files and client API-call markers does
  not prove the server enforces pricing, licensing, authorization or secret handling, nor that
  endpoints authenticate requests. Server-side enforcement and access control must be verified
  separately.
- **No runtime analysis, no network, no rewriting.** The adapter does not execute code, call
  endpoints, inspect runtime behavior, validate tokens/licenses, test authorization, or rewrite/
  obfuscate/encrypt client code. It also does not remove secrets or rotate keys.
- **Bounds are not fail-closed for skipped files.** Binary, oversized, over-budget, unreadable,
  symlinked or deep files are skipped with counters/notes and are not claimed clean. Do not treat
  truncated or skipped scans as a clean result.
- **Secret handling.** Matched values are never echoed, but a real secret found by the adapter
  should be treated as compromised: remove it from the client and rotate it. Public client-side
  secrets are never secret.
- **Synthetic testing only.** The adapter was tested on the synthetic fixture and temporary
  synthetic files; it has not been validated against a real production client codebase or
  framework build output. No third-party dependency was added and the Rust core is unchanged.

## 8. Recommended secure architecture patterns

- **Server-side pricing/business logic:** keep prices, discounts, tax rates, quotes, invoices and
  totals on the server; accept only product/seat/plan identifiers from the client and return
  server-computed amounts. Recompute and validate every amount before charging or fulfilling.
- **Server-side licensing/entitlement:** validate license keys and seat/expiry rules on the server;
  issue short-lived signed entitlements (for example JWT/JWS with rotation and revocation) and
  verify signature, audience, expiry and revocation on every protected endpoint.
- **Server-side feature gating and authorization:** enforce feature/role/admin checks in server
  middleware or per-handler policy; client checks are UX hints only. Never ship admin/backdoor
  passwords or client-side authorization tables.
- **Secrets off the client:** keep API keys, signing/encryption keys, tokens and credentials in
  environment variables, a secret manager or KMS/HSM; use short-lived scoped tokens for clients and
  perform signing/encryption server-side. Rotate anything that was ever embedded.
- **Thin client:** have client code call authenticated API endpoints, render server responses and
  avoid embedding authority constants, entitlement matrices or secret-like literals.
- **CI usage:** run the adapter gate (`--fail-on high`) on client/release source directories, run
  core `nrea scan` plus `nrea report` for evidence, and pair static findings with server-side
  integration/authorization tests. Use `NREA-ARCHA-005` as a prompt to review minified/obfuscated
  bundles, not as protection.

## 9. Reproduction

From the repository root (Windows PowerShell):

```powershell
node fixtures/architecture-demo/build-fixture.mjs
node fixtures/architecture-demo/fixture-self-test.mjs
node --test integrations/architecture/scan-architecture.test.mjs
node integrations/architecture/scan-architecture.mjs fixtures/architecture-demo/insecure --json benchmarks/raw/architecture-demo/insecure-scan.json --fail-on high
node integrations/architecture/scan-architecture.mjs fixtures/architecture-demo/secure --json benchmarks/raw/architecture-demo/secure-scan.json --fail-on high
target\release\nrea.exe scan fixtures/architecture-demo/insecure --json benchmarks/raw/architecture-demo/core-scan-insecure.json
target\release\nrea.exe report --input benchmarks/raw/architecture-demo/core-scan-insecure.json --format html --output benchmarks/results/architecture-demo-dashboard.html
powershell -ExecutionPolicy Bypass -File scripts/architecture-e2e.ps1
```

The end-to-end script runs the deterministic fixture build/idempotence check, fixture self-test,
adapter tests, both adapter scans, core scan/report, summary evidence and path/value hygiene, and
asserts the temporary directory was removed.
