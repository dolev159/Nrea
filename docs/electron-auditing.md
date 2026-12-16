# Electron/ASAR release auditing (experimental)

> **Status: Experimental.** The optional ASAR adapter was tested on the first-party synthetic
> fixture `fixtures/electron-demo/` (Node 24, `@electron/asar` 4.3.4) and on temporary synthetic
> archives in its `node:test` suite. It has **not** been run against a real Electron application or
> an Electron runtime; no Electron binary is installed in this environment. The Rust core scanner
> is unchanged by this work.

## 1. Electron/ASAR exposure model

Electron apps usually ship their JavaScript, HTML, CSS and assets inside `resources/app.asar`
(or an unpacked `resources/app` directory). An ASAR file is a simple archive format:

- an 8-byte size prefix, then a JSON header describing the directory tree, file sizes, offsets and
  SHA-256 integrity hashes;
- followed by the concatenated contents of the packed files.

ASAR is an archive, **not encryption, signing, or DRM**. Electron reads it transparently at runtime,
and any user can list or extract it with `@electron/asar`, `npx asar extract`, or a short header
parser. Everything packed into the archive ships to every user:

- source maps (`*.map`) with embedded `sourcesContent` expose original source code;
- shipped source files (`.java`, `src/**/*.js`, `.ts`, `.cs`, `.py`, and similar) reveal business
  rules and implementation details;
- development configuration (`config/dev.json`, `.env`-like files) can leak internal endpoints,
  feature flags, or placeholder/real credentials;
- internal notes (`docs/dev-notes.md`) give human and AI analysts a map of the app;
- accidental keys or private-key material inside text entries are directly readable.

Files excluded from the archive through `asarUnpack` live as plain files in `app.asar.unpacked/`
next to the archive and are equally readable. Client-side pricing, licensing and entitlement checks
can be inspected and modified; authoritative decisions and secrets belong on a trusted server.

The Rust core scanner (`nrea scan`) walks directories and reads files. To it, `app.asar` is an
opaque binary: it does not parse the ASAR header or scan packed entries. The adapter below bridges
that gap without changing the core scanner.

## 2. What the adapter audits

`integrations/electron/scan-asar.mjs` is an optional Node 22+ adapter:

1. Finds `*.asar` files under a release directory (bounded recursion; skips `.git`,
   `node_modules`, and symlinks), or accepts a single `.asar` file.
2. Lists entries with `@electron/asar` (`listPackage`, `statFile`), normalizes entry labels to
   forward slashes, and records archive size, SHA-256, file-entry counts and truncation flags.
3. Applies path rules to each audited file entry (paths are reported as
   `<relative-archive-path>!<entry>`, for example `resources/app.asar!app.js.map`).
4. Extracts text-like entries **in memory only**, within the limits below, and scans the text for
   credential/private-key patterns and the synthetic fixture marker. Matched secret values are
   redacted and never written to the report.

### Rules

| Rule | Severity | Trigger | Evidence |
|---|---|---|---|
| `NREA-ASAR-001` | `high` when a JSON source map has `sources` + `sourcesContent`; otherwise `medium` | Entry ends with `.map` | `sourcesContent` count or entry size |
| `NREA-ASAR-002` | `high` | Entry matches shipped-source policy: `src/**/*.{js,mjs,cjs}` or a source extension (`.java`, `.cs`, `.ts`, `.tsx`, `.jsx`, `.py`, `.rs`, `.go`, `.c`, `.h`, `.cpp`, `.kt`, `.swift`, `.rb`, `.php`, `.scala`, `.m`, `.mm`, `.vue`, `.svelte`, …) | Entry size |
| `NREA-ASAR-003` | `high` | `.env`, `*.env`, `.env.*`, or development JSON (`config/dev.json`, `config/development.json`, `settings.Development.json`, `*dev*.json` patterns) | Entry size |
| `NREA-ASAR-004` | `medium` | `dev-notes.md`, `design-notes.md`, `*-internal.md`, or anything under `internal/` | Entry size |
| `NREA-ASAR-005` | `critical` for PEM private-key header or cloud access-key pattern; `high` for secret-like assignment | Bounded text extraction matches a credential pattern | Pattern label only; value redacted |
| `NREA-ASAR-006` | `info` | Bounded text extraction finds the synthetic placeholder `DEMO_ONLY_NOT_A_REAL_SECRET_####` | Fixture-verification only; not a credential |

`NREA-ASAR-006` exists only to prove that bounded text extraction ran on the synthetic fixture. It
is informational and never causes a gate failure at the default threshold.

### CLI and report

```text
node integrations/electron/scan-asar.mjs <release-dir|archive.asar> [options]

  --json <file>                  Write the JSON report to this path
  --fail-on <level>              info | low | medium | high | critical | none (default: high)
  --max-archives <n>             default 16
  --max-search-depth <n>         default 4
  --max-entries <n>              default 20000
  --max-text-files <n>           default 200
  --max-text-bytes <n>           default 262144 (256 KiB per entry)
  --max-total-text-bytes <n>     default 2097152 (2 MiB per archive)
  --max-archive-bytes <n>        default 67108864 (64 MiB; larger archives skipped before hashing)
  --asar-module <path>           @electron/asar lib/asar.js or package directory
```

`NREA_ASAR_MODULE` can point at `@electron/asar` instead of the default
`tools/electron-asar/node_modules/@electron/asar/lib/asar.js`. Exit codes: `0` pass, `1` findings
at or above `--fail-on`, `2` usage or IO error. The JSON report is a NREA-style subset with
`schema_version`, `tool`, `generated_utc`, `experimental: true`, `root_label` (basename only),
`target_kind`, `asar_module` (`@electron/asar` version/license/resolution), `limits`, `archives`
(size, SHA-256, entry counts, text-extraction counters), `findings` (with `id`, `rule_id`, `title`,
`severity`, `category`, `path`, `origin`, `evidence`, `remediation`), `summary`, and `notes`.
Archive paths are relative to the target and no absolute local paths are written.

## 3. Bounds and limits

| Limit | Default | Behavior when reached |
|---|---|---|
| Archives scanned | 16 | Extra archives skipped; `archives_truncated: true` and a note |
| Directory recursion depth | 4 | Deeper `*.asar` files are not discovered |
| File entries audited per archive | 20,000 | Extra entries skipped; `entries_truncated: true` and a note |
| Archive file size | 67,108,864 (64 MiB) | Archive skipped before hashing; `error` + note, no entries inspected |
| Text entries extracted per archive | 200 | Extra text entries counted in `skipped_file_budget` |
| Bytes per text entry | 262,144 | Larger entries counted in `skipped_size_limit` |
| Total text bytes per archive | 2,097,152 | Further entries counted in `skipped_byte_budget` |
| Read/extract error | — | Entry counted in `skipped_read_error` |

Additional safety properties:

- The adapter never writes extracted archive contents to disk and never executes archive code.
- Directory listings and header parsing are performed by `@electron/asar`; the adapter bounds the
  entries it audits, the text entries it extracts, and the bytes it reads.
- The `tools/electron-asar/asar-cli.mjs extract` wrapper refuses a non-empty destination directory
  and archives above `--max-bytes` (default 256 MiB), and relies on `@electron/asar`'s
  `ensureWithin` check to keep extracted paths inside the destination.
- Findings never echo matched secret values; evidence contains only pattern labels and counts.
- All temp directories created by the fixture test, adapter tests, and e2e script are removed after
  use; the e2e script checks that evidence files contain no local user-profile or temp paths.

## 4. Integration with NREA core

The adapter is separate from the Rust core scanner and is not required to build or use NREA.
Recommended CI flow for an Electron release:

1. Run the adapter gate on the packaged release directory:
   `node integrations/electron/scan-asar.mjs dist/electron-release --json asar-report.json --fail-on high`
2. Optionally extract `app.asar` into an ephemeral temp directory and run the real core scanner on
   that extracted tree:
   `nrea scan <temp-dir> --json scan-extracted.json`, then
   `nrea report --input scan-extracted.json --format html --output <dashboard.html>`.
3. Delete the temp tree. Do not ship the extracted tree.

`scripts/electron-e2e.ps1` performs this flow on the synthetic fixture. On the current fixture it
measured:

- adapter on `fixtures/electron-demo`: 1 archive, 9 file entries, 9 text entries (4,692 bytes),
  **9 findings** — high 5 (`NREA-ASAR-001` ×1, `NREA-ASAR-002` ×2, `NREA-ASAR-003` ×2),
  medium 1 (`NREA-ASAR-004` ×1), info 3 (`NREA-ASAR-006` ×3); exit code 1 at `--fail-on high`;
- core `nrea scan` on the extracted temp tree (`electron-demo-extracted`): 9 files (4,692 bytes),
  **10 findings** — high 5 (`NREA-MAP-001` ×1, `NREA-CFG-001` ×2, `NREA-SRC-001` ×2), medium 1
  (`NREA-DOC-001` ×1), low 4 (`NREA-INT-001` ×1, `NREA-ARCH-001` ×3); exit code 1 at the default
  policy gate;
- HTML dashboard generated by `nrea report` from the extracted-tree scan.

## 5. Limitations

- **ASAR is not protection.** It is an archive format; anyone can list, extract, or repack it.
  Never rely on ASAR for secrecy, licensing enforcement, or DRM.
- **Electron binaries and runtime are not analyzed.** The adapter does not inspect `electron.exe`,
  V8 snapshots/bytecode, native `.node` modules, or code signing. Runtime behavior was not tested:
  Electron is not installed here, and the fixture runs under plain Node.
- **`app.asar.unpacked` is not scanned by the adapter.** Those files are plain files on disk next
  to the archive; scan the release directory with `nrea scan` (or extract) to cover them.
- **Synthetic testing only.** The adapter was tested on the synthetic fixture and temporary
  synthetic archives in `node:test`; it has not been validated on a real Electron app. Heuristics
  can produce false positives (for example a non-source-map `.map` entry) and false negatives
  (binary files, files above the size budget, obfuscated or split secrets, nested archives).
- **Bounded text scan only.** Content checks apply only to text-like extensions under the size and
  budget limits; they are pattern checks, not entropy analysis or secret validation.
- **Optional external tooling.** The adapter requires Node >= 22.12 and `@electron/asar` installed
  under `tools/electron-asar/` (`npm ci --prefix tools/electron-asar`; `node_modules/` is
  git-ignored). It is not vendored into the Rust workspace.
- **Upstream parser.** ASAR header parsing, listing, and extraction are performed by
  `@electron/asar` 4.3.4 (MIT); its behavior and path checks govern those operations.
- **Unreadable archives** are recorded as an archive `error` note rather than a finding.
- **Root notices.** `THIRD_PARTY_NOTICES.md` includes the `@electron/asar` entry (MIT) described below.

## 6. Dependency and license

Verified with `npm view @electron/asar version license` on 2026-12-16 (UTC):

- `@electron/asar` **4.3.4**, license **MIT** (https://github.com/electron/asar).
- Locked transitive dependencies in `tools/electron-asar/package-lock.json`:
  - BlueOak-1.0.0: `@isaacs/nonrecursive-glob-match` 1.1.0, `glob` 14.0.9, `lru-cache` 11.6.0,
    `minimatch` 11.0.13, `minipass` 7.1.3, `path-scurry` 3.0.3;
  - MIT: `balanced-match` 4.0.4, `brace-expansion` 5.1.5.

`tools/electron-asar/package.json`, `package-lock.json`, and `asar-cli.mjs` are committed;
`tools/electron-asar/node_modules/` is git-ignored.

## 7. Reproduction

From the repository root (Windows PowerShell):

```powershell
npm ci --prefix tools/electron-asar
node tools/electron-asar/asar-cli.mjs version
powershell -ExecutionPolicy Bypass -File fixtures/electron-demo/build-asar.ps1
node --test fixtures/electron-demo/test-fixture.mjs
node --test integrations/electron/scan-asar.test.mjs
node integrations/electron/scan-asar.mjs fixtures/electron-demo --json benchmarks/raw/electron-demo/asar-scan.json --fail-on high
powershell -ExecutionPolicy Bypass -File scripts/electron-e2e.ps1
```

The adapter command exits `1` on the fixture because it contains high-severity findings. To run
only the core scan on an extracted copy manually:

```powershell
$tmp = Join-Path $env:TEMP ("nrea-electron-extract-" + [guid]::NewGuid().ToString("N"))
node tools/electron-asar/asar-cli.mjs extract fixtures/electron-demo/resources/app.asar $tmp
target\release\nrea.exe scan $tmp --json benchmarks/raw/electron-demo/scan-extracted.json
Remove-Item -Recurse -Force $tmp
```

## 8. Evidence (MEASURED)

All numbers below are measured on the synthetic fixture (2026-12-16 UTC); no real Electron app or
runtime was involved.

- `fixtures/electron-demo/resources/app.asar`: 7,048 bytes, SHA-256
  `d3018371a4874f49871d14c335cbd7a1be51a11eaaf96d0c0cafd2765a604e2f`; deterministic rebuild
  reproduces the same bytes; 13 listed entries (9 files + 4 directories); no local absolute paths.
- Fixture tests: 5 passed (`benchmarks/raw/electron-demo/fixture-test.txt`).
- Adapter tests: 12 passed (`benchmarks/raw/electron-demo/adapter-test.txt`), covering fixture
  findings, clean archive, redaction of synthetic credential patterns, entry/text/archive/depth
  bounds, hostile entry-name sanitization, archive-size skip before hashing, entry-flood truncation,
  CLI exit codes, report path hygiene, and temp cleanup.
- Adapter report: `benchmarks/raw/electron-demo/asar-scan.json` (9 findings; gate exit 1).
- Core scan report on extracted temp tree: `benchmarks/raw/electron-demo/scan-extracted.json`
  (10 findings; gate exit 1); output log `benchmarks/raw/electron-demo/core-scan-output.txt`.
- Summary: `benchmarks/raw/electron-demo/summary.json` (labeled `MEASURED`).
- Dashboard: `benchmarks/results/electron-demo-dashboard.html`.
- Path hygiene: the e2e script checked all 8 evidence files for local user-profile/temp paths and
  found none; the temp extraction directory was removed.
