# Web release-bundle auditing (experimental)

> **Status: Experimental.** The optional web release-bundle adapter was tested on the first-party
> synthetic fixture `fixtures/web-demo/` (Node 24.14.1, `nrea` 0.2.0) and on temporary synthetic
> bundles in its `node:test` suite. The development checkout also covers real esbuild output
> from first-party TypeScript. No production application, SPA framework or live site was tested.
> The Rust core scanner is unchanged by this work.

## 1. Web release exposure model

A modern static/SPA release is a directory of HTML, JavaScript bundles, CSS, assets and sometimes
stray build output. Everything in that directory is readable by every visitor:

- source maps (`.map`) and `//# sourceMappingURL=` comments can reveal original file names,
  structure and, when `sourcesContent` is embedded, the original source itself; remote map URLs
  and inline `data:` maps also advertise build/debug paths;
- shipped sources (`.ts`, `.tsx`, `.jsx`, `.vue`, `.svelte`, `.scss`, `.less`), development
  configuration, `.env` files, VCS metadata (`.git*`), tests/specs, internal notes and READMEs can
  reveal business rules, endpoints and expected behavior;
- development builds and HMR/dev-server markers expose warnings, internals and debugging hooks;
- keys or credential-like assignments in shipped text are directly readable by anyone;
- HTML that loads third-party scripts/stylesheets/preloads without Subresource Integrity (SRI),
  omits `crossorigin` on SRI-tagged cross-origin tags, lacks a Content-Security-Policy (CSP) or
  ships a weak CSP meta policy is easier to tamper with or inject into (advisory checks only;
  HTTP security headers such as HSTS, `X-Content-Type-Options: nosniff` and `Referrer-Policy`
  cannot be checked from static files and are reported as guidance);
- `eval()`, `new Function()`, `debugger` statements and internal TODO/FIXME comments are useful
  reverse-engineering hints;
- large bundles increase download/parse cost, and obfuscation adds size/runtime cost while
  remaining friction rather than secrecy; the adapter reports size buckets and a heuristic
  obfuscation-cost tier from the bundle bytes;
- client-side pricing, discount, entitlement, seat or license decisions can be inspected and
  modified by the visitor. Authoritative decisions and secrets belong on a trusted server you
  control. Minification and obfuscation are not secrecy: bundled JavaScript remains readable and
  can be reformatted or analyzed.

The Rust core scanner (`nrea scan`) walks directories and has generic source/config/doc/secret/
architecture rules. The adapter below adds web-specific release checks without changing the core
scanner.

## 2. What the adapter audits

`integrations/web/scan-web.mjs` is an optional Node 22+ adapter using only the Node standard
library. It accepts a release directory or a single JavaScript bundle file (`.js`, `.mjs`, `.cjs`)
and never executes, imports, fetches, extracts, rewrites or obfuscates the files it scans. All text
inspection happens in memory within the limits below.

1. **Directory scan** (bounded recursion; skips symlinks and `.git` directories; audits at most
   `maxDirFiles` files):
   - applies path rules to every audited file (sanitized relative forward-slash paths);
   - extracts text-like files in memory only and scans them for secrets, source-map references,
     development markers, HTML advisories, source-map metadata and JavaScript bundle heuristics;
   - records file/bundle/source-map/text counters and bounded skip counters.
2. **Single bundle scan** (`.js`/`.mjs`/`.cjs`):
   - scans the one bundle with the same path/content checks; if it cannot be read, exceeds
     `maxTextBytes`/text budgets or contains binary/NUL data, emits a high `NREA-WEB-016`
     audit-coverage finding instead of claiming it clean.
3. **No execution, no network, no writes to scanned directories.** The adapter writes only the
   optional `--json` report path.

### Production bundle checks

- **Source maps**
  - `.map` files: `NREA-WEB-001`, severity `high` when parsed `sourcesContent` has at least one
    string entry (count and total bytes recorded, never the content); `medium` for maps without
    embedded `sourcesContent`, unparseable/non-source-map JSON, or maps skipped by text bounds.
    Index maps with `sections[].map` are inspected up to depth 2 and 1,000 sections.
  - `sourceMappingURL` comments in JS/CSS: `NREA-WEB-002`, `medium` for local or remote URLs and
    `high` for `data:` URI maps. The URL itself is never echoed. Local and remote references
    are classified, not resolved. See [inline inspection](#inline-map-replay) for data URIs.
- **Shipped source/dev files** (path rules)
  - `NREA-WEB-003` (`high`): `.ts`, `.tsx`, `.jsx`, `.vue`, `.svelte`, `.scss`, `.less` sources.
  - `NREA-WEB-004`: `.env` / `*.env` / `.env.*` (`high`); `config/dev.*` (and
    dev/development/local/staging/test config names) and `.git*` VCS metadata (`medium`).
  - `NREA-WEB-005` (`medium`): README* files, `docs/`/`doc/`/`internal/` paths and internal-note
    names.
  - `NREA-WEB-006` (`medium`): `tests/`, `test/`, `__tests__/`, `spec/`, `specs/`, `__mocks__/`
    paths and `*.test.*` / `*.spec.*` files.
  - `NREA-WEB-007` (`medium`): development build/HMR markers by filename (`*.development.js`) or
    content: `webpack-dev-server`, `__webpack_hmr`/`[HMR]`/`webpackHotUpdate`,
    `react-dom.development.js`/`react.development.js`, `Vue.config.development` and
    `__VUE_DEVTOOLS_GLOBAL_HOOK__`. Plain `NODE_ENV` strings are intentionally not matched because
    they are common in production bundles.
- **Secrets/credentials** (`NREA-WEB-008`, `critical`/`high`, values redacted)
  - Built-in pattern labels: PEM private-key header (`critical`), AWS access-key ID (`critical`),
    Google API key (`high`), GitHub token (`high`), Stripe live secret key (`critical`), and
    secret-like assignments (quoted property assignments or unquoted `.env`-style uppercase
    assignments, `high`). Only pattern labels and counts are written; matched values are never
    copied into the report or CLI output.
  - `NREA-WEB-015` (`info`): synthetic fixture placeholder
    `DEMO_ONLY_NOT_A_REAL_SECRET_####`; fixture verification only, not a credential.
- **HTML static advisories** (bounded tag scan, no browser/network/header inspection)
  - `NREA-WEB-009` (`low`): external `<script src="http(s)://…">` / protocol-relative tags without
    a non-empty `integrity` attribute. SRI presence is checked, not cryptographic validity.
  - `NREA-WEB-017` (`low`): external `<link rel="stylesheet|preload|modulepreload" href="http(s)://…">`
    / protocol-relative tags without a non-empty `integrity` attribute.
  - `NREA-WEB-018` (`low`): cross-origin `<script>`/`<link>` tag with a non-empty `integrity`
    attribute but no `crossorigin` attribute; cross-origin SRI is only enforced with CORS.
  - `NREA-WEB-010` (`low`): HTML document without a non-empty Content-Security-Policy `<meta>`
    tag. Evidence/remediation include static security-header guidance (serve CSP and companion
    headers from the server/CDN; HTTP response headers are not inspected).
  - `NREA-WEB-019` (`low`): CSP `<meta>` tag present but containing weak source tokens
    (`'unsafe-inline'`, `'unsafe-eval'` or wildcard `*`). Static heuristic; policy content is not
    echoed and HTTP response headers are not inspected.
  - `NREA-WEB-011` (`info`): inline `<script>` block(s) present in HTML (advisory).
- **Bundled JavaScript classification and markers**
  - Bundle classification: `minified` when the longest line is at least 500 characters, otherwise
    `readable` (empty files are `empty`). Records bytes, SHA-256, line count, maximum line length,
    whitespace ratio, marker counts, and derived `size_bucket` (`small` <100 KiB, `medium`
    <256 KiB, `large` <1 MiB, `very-large` ≥1 MiB) plus a heuristic `obfuscation_cost_tier`
    (`low`/`moderate`/`high`, derived from the same byte thresholds).
  - `NREA-WEB-020` (`info`): shipped JavaScript bundle is at least 256 KiB (`large` or
    `very-large` bucket); evidence reports bytes, KiB, size bucket, obfuscation-cost tier and line
    shape; remediation suggests splitting/tree-shaking/compression and notes obfuscation is cost,
    not secrecy.
  - `NREA-WEB-012` (`info`): `eval(` or `new Function(` occurrences (bounded static heuristic,
    never executed).
  - `NREA-WEB-013` (`low`): `debugger` statements.
  - `NREA-WEB-014` (`low`): `//` or `/* */` comments containing TODO/FIXME/HACK/XXX/INTERNAL
    NOTE/INTERNAL ONLY markers; comment text is not echoed.
  - `NREA-WEB-016` (`high`): a JavaScript bundle could not be audited (binary/NUL data, read error,
    or a single-bundle target skipped by text bounds). Directory-mode JS files skipped only by
    budgets are recorded as `status: "skipped"` with counters/notes instead of a high finding.
- **Architecture advisory** (`NREA-WEB-ARCH-001`, `low`, category `architecture-advisory`)
  - Emitted when client-side JavaScript matches a conservative static heuristic signal:
    pricing calculation (named pricing/quote/discount functions or arithmetic/comparison on
    `priceCents`, `subtotalCents`, `discountBps`, `totalCents`, …), entitlement decision
    (`isEntitled(`, `hasEntitlement(`, `checkEntitlement(`, `entitlement: "pro"`, an `if` over
    entitlement/paywall, …), license decision (`validateLicense(`, `verifyLicense(`, `licenseKey`
    comparison/assignment, …), explicit plan/tier comparison against `free`/`starter`/`basic`/
    `pro`/`professional`/`team`/`business`/`enterprise`/`premium`/`ultimate`, or seat-limit logic
    (the last is weak and only contributes alongside a strong signal).
  - Plain plan words (`pro`, `enterprise`) alone, API-client code that merely maps response fields
    (`const priceCents = quote.priceCents;`) and fetch calls to `/api/entitlement` do not trigger.
  - Evidence contains only signal labels and a heuristic disclaimer, never source snippets.
  - This is a pattern heuristic, **not semantic proof**; it can miss obfuscated/dynamic logic and
    can flag legitimate client-side calculators. Move authoritative pricing, discount, seat,
    entitlement and license decisions server-side.

### Rules

| Rule | Severity | Trigger | Evidence |
|---|---|---|---|
| `NREA-WEB-001` | `high` when `sourcesContent` has string entries; otherwise `medium` | `.map` file shipped | Source count, embedded content entry count and bytes (never content) |
| `NREA-WEB-002` | `medium` (local/remote); `high` (data URI) | `sourceMappingURL` comment in JS/CSS | Map reference type(s); URL not echoed |
| `NREA-WEB-003` | `high` | Shipped `.ts`/`.tsx`/`.jsx`/`.vue`/`.svelte`/`.scss`/`.less` | File size |
| `NREA-WEB-004` | `high` for `.env`; `medium` for dev config/`.git*` | Environment/dev config/VCS metadata | Policy kind and size |
| `NREA-WEB-005` | `medium` | README*, `docs/`/`internal/` or internal-note file | File size |
| `NREA-WEB-006` | `medium` | Test/spec/mocks path or `*.test.*`/`*.spec.*` | File size |
| `NREA-WEB-007` | `medium` | Dev build filename or HMR/React/Vue dev marker content | Marker labels and size |
| `NREA-WEB-008` | `critical` (PEM/AWS/Stripe) or `high` (Google/GitHub/assignment) | Credential pattern in bounded text | Pattern labels only; value redacted |
| `NREA-WEB-009` | `low` | External script tag without non-empty `integrity` | Counts of external/no-integrity scripts |
| `NREA-WEB-017` | `low` | External stylesheet/preload/modulepreload link tag without non-empty `integrity` | Counts of external/no-integrity links |
| `NREA-WEB-018` | `low` | Cross-origin `integrity` tag without `crossorigin` | Script/link counts; CORS guidance |
| `NREA-WEB-010` | `low` | HTML has no non-empty CSP `<meta>` tag | Advisory static check note + security-header guidance |
| `NREA-WEB-019` | `low` | CSP `<meta>` contains `'unsafe-inline'`, `'unsafe-eval'` or wildcard `*` | Weak-token advisory; policy not echoed |
| `NREA-WEB-011` | `info` | Inline `<script>` block(s) in HTML | Inline block count |
| `NREA-WEB-012` | `info` | `eval(` / `new Function(` | Occurrence count |
| `NREA-WEB-013` | `low` | `debugger` statement | Occurrence count |
| `NREA-WEB-014` | `low` | TODO/FIXME/HACK/XXX/INTERNAL comment | Comment count; text not copied |
| `NREA-WEB-015` | `info` | Synthetic placeholder `DEMO_ONLY_NOT_A_REAL_SECRET_####` | Fixture verification only |
| `NREA-WEB-016` | `high` | JavaScript bundle could not be audited (binary/read error/single-target bounds) | Safe reason string; not claimed clean |
| `NREA-WEB-020` | `info` | Large JavaScript bundle (≥256 KiB) | Bytes, KiB, size bucket, obfuscation-cost tier, line shape |
| `NREA-WEB-ARCH-001` | `low` | Client-side pricing/entitlement/license heuristic signal | Signal labels only; heuristic disclaimer |

### CLI and report

```text
node integrations/web/scan-web.mjs <release-dir|bundle.js> [options]

  --json <file>                  Write the JSON report to this path
  --fail-on <level>              info | low | medium | high | critical | none (default: high)
  --max-dir-files <n>            default 5000
  --max-search-depth <n>         default 8
  --max-text-files <n>           default 500
  --max-text-bytes <n>           default 524288 (512 KiB per text file)
  --max-total-text-bytes <n>     default 4194304 (4 MiB per tree)
```

Exit codes: `0` pass, `1` findings at or above `--fail-on`, `2` usage or IO error. The JSON report
is a NREA-style subset with `schema_version`, `tool`, `generated_utc`, `experimental: true`,
`root_label` (basename only), `target_kind` (`release-directory` or `js-bundle`), `limits`, `files`
(file, JS bundle, source-map, HTML and text counters), `bundles` (per-JS metadata and marker
counts), `source_maps` (per-map metadata and bounded `sourcesContent` counts/bytes), `html` (per-HTML
script/link/CSP/SRI/crossorigin counts plus `csp_meta_weak`), `findings` (`id`, `rule_id`, `title`,
`severity`, `category`, `path`, `origin`, `evidence`, `remediation`), `summary`, and `notes`.
Bundle records additionally carry `size_bucket` and `obfuscation_cost_tier` derived from `bytes`;
`html` records additionally carry `external_scripts_missing_crossorigin`, `link_tags`,
`external_links`, `external_links_without_integrity`, `external_links_missing_crossorigin` and
`csp_meta_weak`. Adapter 0.2.0 adds `inline_source_maps`; `schema_version` remains `"1.0"`.

Reported paths are relative to the target and sanitized: backslashes become `/`, drive prefixes
are stripped, control characters become `?`, `.`/`..` segments are dropped and `:` becomes `_`.
No absolute local paths, matched secret values, source-map content or source-map URLs are written
to the report.

### Bounds and limits

| Limit | Default | Behavior when reached |
|---|---|---|
| Files audited under directory | 5,000 | Extra files skipped; `files_truncated: true` and a note |
| Directory recursion depth | 8 | Deeper files/directories are not discovered |
| Text files extracted | 500 | Extra text-like files counted in `skipped_file_budget` and noted |
| Bytes per text file | 524,288 (512 KiB) | Larger files counted in `skipped_size_limit`; maps become `medium` not-inspected; directory JS gets `status: "skipped"`; single JS gets `NREA-WEB-016` high |
| Total text bytes per tree | 4,194,304 (4 MiB) | Further files counted in `skipped_byte_budget` and noted |
| Binary/NUL text-like file | — | Counted in `skipped_binary`; JS gets `NREA-WEB-016` high; maps get `medium` not-inspected |
| Read error | — | Counted in `skipped_read_error`; JS gets `NREA-WEB-016` high; maps get `medium` not-inspected |
| Counts per JS marker | 1,000 per marker kind | Counts are capped; scans remain bounded |

Additional safety properties:

- The adapter never writes extracted text to disk and never executes or imports scanned files.
- Traversal order is sorted for deterministic findings/report ordering; symlinks and `.git`
  directories are skipped.
- All temp directories created by adapter tests and the e2e script are removed after use
  (asserted); the e2e script checks every evidence file for local user-profile/drive/temp/repo
  paths, the synthetic placeholder and the synthetic source-map content sentinel.

## 3. Integration with NREA core

The adapter is separate from the Rust core scanner and is not required to build or use NREA.
Recommended CI flow for a web release:

1. Run the adapter gate on the release directory:
   `node integrations/web/scan-web.mjs dist/web --json web-report.json --fail-on high`
2. Optionally run the core scanner on the same release tree and render a dashboard:
   `nrea scan dist/web --json scan-release.json`, then
   `nrea report --input scan-release.json --format html --output dashboard.html`.
3. Remove source maps, shipped sources/dev config/docs/tests, `.env`/`.git*`, dev vendor bundles
   and internal comments from the release staging output; configure the bundler to emit production
   builds only and upload source maps privately to access-controlled error monitoring. Move
   authoritative pricing/entitlement/license logic server-side and add CSP/SRI/crossorigin and
   companion security-header defenses (CSP, HSTS, `X-Content-Type-Options: nosniff`,
   `Referrer-Policy`).

Core and adapter findings are complementary: on the fixture, core `nrea scan` reports 12 findings
(5 high, 7 low), while the adapter reports 21 findings (5 high, 7 medium, 6 low, 3 info). Core
`NREA-ARCH-001` is a keyword rule that also matches `isEntitled`/`entitlement` in the map, docs and
HTML; adapter `NREA-WEB-ARCH-001` only matches JavaScript logic signals.

`scripts/web-e2e.ps1` performs this flow on the synthetic fixture, adds a single-minified-bundle
scan and a clean temp control scan, and writes evidence.

## 4. Measured fixture results (MEASURED)

All numbers below were measured on the first-party synthetic fixture on 2026-12-16 UTC
(Node 24.14.1, `nrea` 0.2.0). No real web application, bundler, network or paid service was
involved; the adapter never executes scanned files. Raw evidence is under
`benchmarks/raw/web-demo/`.

### Fixture

- `fixtures/web-demo/build-fixture.mjs` writes the ignored `release/.env` placeholder
  deterministically (fixed LF-only content; synthetic marker only); the other 12 files are small
  static text files. Rebuilding produced the same release tree SHA-256
  `b522bbb25f5000d1467989038e468da1f178f4674e23a3d5211d15de11327d2b`
  (`rebuild_idempotent: true`). The release has **13 files / 4,135 bytes**.
- `index.html`: **495 bytes**, SHA-256
  `c4d804dff8b1307fcfb0d8626f5d6708957e42e216d0a138c640254eb36cf063`.
- Minified bundle `assets/app.3f9a2c7b.js`: **751 bytes**, SHA-256
  `0d2afe115372a98024582425a2e5108cccf11f9b01ef8cf6b6b29fb8bc0d8e3d`; classified
  **minified** (2 lines, longest line **709** characters, whitespace ratio `0.0226`), local
  `sourceMappingURL`, 2 dynamic-code matches, 1 `debugger`, synthetic pricing/entitlement logic.
- Readable bundle `assets/app.7c1d9e42.js`: **856 bytes**, SHA-256
  `61e28a22e6b0e09e35e40faca2cd5a297aa90979367768c5630f5abe1adeaa3b`; classified
  **readable** (21 lines, longest line **86** characters, whitespace ratio `0.139`), remote
  `sourceMappingURL`, 1 TODO comment, synthetic pricing/entitlement logic.
- Source map `assets/app.3f9a2c7b.js.map`: **544 bytes**, SHA-256
  `f750e947b5e6ae279a535340ffda3dd95364aaed5b303cceb1e1e160ba74503b`; 2 source references and
  **2 embedded `sourcesContent` entries / 321 bytes** (content is never copied into the report).
- `assets/vendor.development.js`: **375 bytes**; `sw.js`: **130 bytes**; generated `.env`:
  **136 bytes** (SHA-256
  `d51474f25c78799f915939008f01f9a09d326162bc47f57ab7ed260a3e18a21c`).
- Fixture self-test (`node fixtures/web-demo/fixture-self-test.mjs`): **12/12 checks passed**
  (`benchmarks/raw/web-demo/fixture-self-test.txt`).

### Adapter

- Adapter tests: **18 passed, 0 failed** (`benchmarks/raw/web-demo/adapter-test.txt`; e2e refreshed
  after adding 3 tests for link SRI/crossorigin, weak CSP/header guidance and bundle-size /
  obfuscation-cost reporting). Coverage includes classifiers/normalization,
  fixture findings, clean release, sourceMappingURL local/remote/data detection, source-map
  `sourcesContent`/sections/redaction/bounds, dev markers, secret redaction, architecture
  positive/negative cases, HTML SRI/link/crossorigin/CSP/inline checks, dynamic/debugger/TODO
  heuristics, bundle-size reporting, binary/oversized/skipped handling, text/directory/depth
  bounds, CLI exit codes and flags, report path hygiene, limit validation and temp cleanup.
- Adapter on `fixtures/web-demo/release`: **13 files**, **4 JS bundles** inspected (1 minified,
  3 readable; 2,112 JS bytes), **1/1 source map** inspected, **12 text files** scanned
  (4,115 text bytes), **21 findings** — critical 0, high 5, medium 7, low 6, info 3. Breakdown:
  `NREA-WEB-001` ×1 (high), `002` ×2, `003` ×2 (high), `004` ×3 (1 high `.env`, 2 medium),
  `005` ×1, `006` ×1, `007` ×1, `008` ×1 (high, redacted), `009` ×1, `010` ×1, `011` ×1, `012` ×1,
  `013` ×1, `014` ×1, `015` ×1, `NREA-WEB-ARCH-001` ×2, `016` ×0. Exit code **1** at
  `--fail-on high`; exit 0 at `--fail-on critical` or `none`.
- Adapter on the single minified bundle `fixtures/web-demo/release/assets/app.3f9a2c7b.js`:
  target kind `js-bundle`, root label `app.3f9a2c7b.js`, **4 findings** — medium 1
  (`NREA-WEB-002`), low 2 (`NREA-WEB-013`, `NREA-WEB-ARCH-001`), info 1 (`NREA-WEB-012`). Exit
  code **1** at `--fail-on medium`, **0** at `--fail-on high`.
- Adapter on a clean temporary control release (CSP meta + external script with SRI + clean API
  client bundle): 2 files scanned, **0 findings**, exit code **0** at `--fail-on low`.
- Core `nrea scan` on `fixtures/web-demo/release`: 13 files (4,135 bytes), **12 findings** — high
  5 (`NREA-CFG-001` ×2, `NREA-MAP-001` ×1, `NREA-SRC-001` ×2), medium 0, low 7
  (`NREA-ARCH-001` ×5, `NREA-INT-001` ×1, `NREA-META-001` ×1); exit code 1.
- Dashboard: `benchmarks/results/web-demo-dashboard.html` (38,626 bytes), generated by
  `nrea report` from the core scan report.
- Summary: `benchmarks/raw/web-demo/summary.json` (labeled `MEASURED`).
- Path/value hygiene: the e2e script checked all **14 evidence files** (13 raw files + dashboard;
  55,862 raw bytes) for local user-profile/drive/temp/repo paths, the synthetic placeholder and
  the synthetic source-map content sentinel and found none; the temp directory was removed
  (`temp_dirs_removed: true`).

## 5. Limitations

- **Pattern and heuristic checks, not semantic proof.** `NREA-WEB-ARCH-001`, dynamic-code,
  debugger, TODO and development-marker checks are static pattern matches. They can miss
  obfuscated, generated, split or dynamically constructed logic and can flag legitimate code.
  Absence of a finding is not proof that no sensitive logic or secret exists.
- **Minification/obfuscation is not secrecy.** Shipped JavaScript is readable by every visitor and
  can be reformatted, analyzed and modified. The adapter does not rewrite, obfuscate or encrypt
  code and does not claim that doing so would make client-side logic secret.
- **Source maps.** When a map is present with `sourcesContent`, the adapter reports counts/bytes
  only and never copies source content into its report; the map file itself is still shipped and
  readable by visitors. Source maps should be uploaded privately to access-controlled error
  monitoring, not shipped in the release directory. Maps skipped by `maxTextBytes`/budgets are
  reported as `medium` not-inspected, so `sourcesContent` can be missed for maps above the text
  limit.
- **Server-side isolation.** Pricing, discount, seat, entitlement and license decisions enforced
  only in client bundles can be inspected and bypassed. Treat `NREA-WEB-ARCH-001` as a prompt to
  move authoritative decisions and secrets to a server you control; client checks are UX hints or
  tamper evidence at best.
- **CSP/SRI/security-header guidance is static and advisory.** The adapter checks HTML tags/meta
  only; it does not fetch pages, inspect HTTP headers, validate SRI hashes, evaluate CSP, or
  detect scripts injected at runtime. Serve a restrictive CSP header (preferred) or meta tag with
  companion headers (HSTS, `X-Content-Type-Options: nosniff`, `Referrer-Policy`), avoid inline
  scripts or use nonces/hashes, and add `integrity` + `crossorigin` to pinned third-party scripts
  and stylesheet/preload/modulepreload links (or self-host reviewed assets). SRI protects only
  pinned external resources, and cross-origin SRI requires CORS.
- **Bundle size / obfuscation-cost tiers are heuristic.** `size_bucket` and
  `obfuscation_cost_tier` are derived only from the measured byte count thresholds (100 KiB /
  256 KiB / 1 MiB); no obfuscator was run and no runtime/parse cost was measured. A small bundle
  is not automatically safe, and obfuscation is not secrecy.
- **Secret patterns.** Credential detection is regex-based and bounded. Encoded, split,
  concatenated, minified-away or runtime-fetched secrets can be missed; test values can produce
  false positives. Matched values are never echoed, but a real secret found by the adapter should
  be treated as compromised: remove it from the release and rotate it. Public client-side secrets
  are never secret.
- **Path/HTML heuristics.** `README*`, `docs/`, `config/dev.*`, `.git*` and test rules can produce
  false positives (for example a public documentation folder shipped intentionally) and false
  negatives (renamed/embedded files, files above budgets, symlinks skipped, nested `.git`
  directories skipped). HTML tag parsing is regex-based and bounded (500 script tags, 500 link
  tags, 200 meta tags) and does not handle malformed HTML like a browser. Link SRI checks apply to
  remote `stylesheet`, `preload` and `modulepreload` relations; other relations are ignored.
- **Directory bounds are not fail-closed for skipped JS.** In directory mode, JS files skipped only
  by `maxTextBytes`/`maxTextFiles`/`maxTotalTextBytes` are recorded as `status: "skipped"` with
  counters and notes, not as a high finding; a single-bundle target skipped by bounds, binary JS
  and unreadable JS fail closed with `NREA-WEB-016` high. Files skipped by `maxDirFiles` or depth
  are not inspected and are reported via `files_truncated`/notes. Do not treat truncated or
  skipped scans as clean.
- **Archive/format coverage.** `.zip`, `.gz`, `.br`, `.tar` and other archives are not unpacked or
  inspected; `.wasm`, `.css` (except `sourceMappingURL` and secret text scanning), images and
  non-text assets are not deeply analyzed. Only `.js`/`.mjs`/`.cjs` single files are accepted as
  bundle targets. The adapter does not validate source-map `mappings`/VLQ or resolve remote maps.
- **Synthetic testing only.** The adapter was tested on the synthetic fixture and temporary
  synthetic files, including an esbuild replay; no real production application, service worker
  or obfuscation toolchain is covered by that replay. The generated fixture `.env` is
  ignored by the repository root `.gitignore` and recreated deterministically by
  `fixtures/web-demo/build-fixture.mjs` (the fixture self-test also ensures it exists).
- **No third-party dependency.** Adapter and fixture use Node stdlib only; no npm package was
  added and the Rust core is unchanged.

### Offline SRI stamping and verification

**Experimental, unreleased; separate from the advisory scanner.** Use the optional Node 22+
helper on an immutable, trusted production build before signing its inventory. It reads the
actual local bytes for script `src`, stylesheet and modulepreload links, and script/style
preloads. It inserts a single SHA-384 integrity value where missing, without reserializing the
HTML. Existing values must match exactly; a stale pin is never silently refreshed. This strict
policy is narrower than browser SRI syntax. No server or external requests are involved.

```sh
work=$(mktemp -d)
cp integrations/web/sri/* "$work/"
npm ci --prefix "$work" --ignore-scripts --no-audit --no-fund
node "$work/sri.mjs" stamp dist/index.html dist/stamped.html
node "$work/sri.mjs" check dist/stamped.html
```

Use a complete UTF-8 document with a doctype, served as UTF-8 at the site root. The HTML's
parent is the root for both relative and `/` references. Only simple local ASCII paths are
supported. Remote URLs, queries, fragments, percent escapes, dot segments other than an initial
`./`, symlinked asset components, `<base>`, parser errors and no eligible references fail the gate.
Keep the build root and ancestors trusted; this is not race-safe against concurrent writers.
Limits: 1 MiB HTML, 512 references, 32 MiB per file, 128 MiB total distinct asset bytes.

`stamp` requires a new sibling HTML file; `check` writes nothing. Exit 0 means success with
JSON counts; 1 means policy or I/O failure; 2 means usage error. Promote only a successful,
checked file as your final entry point, not the original unpinned page. Keep the HTML trusted
using separate signed release verification. The helper does not protect against changes to both
HTML and assets, cover inline or dynamically imported code, or check HTTP behavior or browser
enforcement. Recheck after any bundling or CDN transformations.

**Replay:** run `npm test --prefix "$work"`, then with a trusted Vite installation run
`python "$work/replay_vite.py" /path/to/vite/bin/vite.js`. The replay creates first-party input
in temporary directories and checks both pins using Python's independent HTML parser and
`hashlib`. [MEASURED on Linux](../benchmarks/raw/web-demo/sri-vite.json): Vite 7.3.8 and Node
24.22.3 produced matching stamped HTML in two builds, 203 bytes before and 371 after. In each
build, changing either JS or CSS by one byte independently failed verification; restoring both
passed. Browser runtime and network behavior: NOT MEASURED.

## Inline map replay

In the development adapter, `inline_source_maps` is separate from `.map` file counts. Each record
identifies the containing file and zero-based inline index. For `inspected` records, the counts are
source references, string entries in `sourcesContent` (empty strings count, nulls do not), and
UTF-8 bytes in those strings. Unsupported or malformed data, incomplete indexed sections and
oversized maps are `uninspected` with null counts, not evidence of absence. The high reference
finding remains even without embedded strings. No external references are loaded.

Within existing text budgets the adapter inspects up to 20 data URIs per JS/CSS file, each up to
256 KiB decoded. Further inline references are counted in a note. It recognizes `application/json`
with optional UTF-8 charset and standard base64 or percent encoding. It uses comment patterns and
JSON.parse, not a language parser or source-map validator: strings may resemble directives, duplicate
JSON keys use the last value and skipped files remain out of scope. No recursive URL retrieval.

To replay on Linux with Node and npm, run from the checkout:

```bash
(
  set -eu
  tools=$(mktemp -d)
  trap 'rm -rf "$tools"' EXIT
  npm install --prefix "$tools" --ignore-scripts --no-audit --no-fund esbuild@0.28.2
  PATH="$tools/node_modules/.bin:$PATH" node scripts/web-esbuild-check.mjs
  node --test integrations/web/scan-web.test.mjs
)
```

Only this opt-in harness runs the generated first-party function. It compares executable text
before the directive, checks the result and report redaction, then removes the temporary build.
[Raw measurements](../benchmarks/raw/web-demo/esbuild.json) include full bundle hashes; byte sizes
exclude sidecars. No browser execution, reconstruction score or runtime overhead claim.

## 6. Reproduction

From the repository root (Windows PowerShell):

```powershell
node fixtures/web-demo/build-fixture.mjs
node fixtures/web-demo/fixture-self-test.mjs
node --test integrations/web/scan-web.test.mjs
node integrations/web/scan-web.mjs fixtures/web-demo/release --json benchmarks/raw/web-demo/adapter-scan.json --fail-on high
node integrations/web/scan-web.mjs fixtures/web-demo/release/assets/app.3f9a2c7b.js --fail-on medium
powershell -ExecutionPolicy Bypass -File scripts/web-e2e.ps1
```

The adapter command exits `1` on the fixture because it contains high-severity findings. To run
the core scan and dashboard manually:

```powershell
target\release\nrea.exe scan fixtures/web-demo/release --json benchmarks/raw/web-demo/scan-release.json
target\release\nrea.exe report --input benchmarks/raw/web-demo/scan-release.json --format html --output benchmarks/results/web-demo-dashboard.html
```

## 7. Evidence

Raw evidence under `benchmarks/raw/web-demo/`:

- `build-idempotence.txt` — deterministic `.env` rebuild and full release tree hash;
- `fixture-self-test.txt` — 12/12 fixture checks;
- `adapter-test.txt` - 18/18 `node:test` adapter tests;
- `adapter-scan.json` / `adapter-scan-output.txt` — fixture release adapter report (21 findings);
- `bundle-scan.json` / `adapter-bundle-scan-output.txt` — single minified bundle report (4 findings);
- `clean-scan.json` / `clean-scan-output.txt` — clean temp control report (0 findings, exit 0);
- `scan-release.json` / `core-scan-output.txt` — core `nrea scan` report (12 findings);
- `report-output.txt` — `nrea report` output;
- `summary.json` — measured summary (`MEASURED`);
- `benchmarks/results/web-demo-dashboard.html` — HTML dashboard from the core scan.
