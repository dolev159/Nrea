# Electron/ASAR and fuse auditing (experimental)

> **Status: Experimental.** The optional ASAR adapter and the optional Electron fuse adapter were
> tested on the first-party synthetic fixture `fixtures/electron-demo/` (Node 24, `@electron/asar`
> 4.3.4) and on temporary synthetic archives/binaries in their `node:test` suites. The fuse adapter
> was tested on synthetic plain-ASCII files that embed valid Electron fuse sentinel/wire bytes; they
> are **not** real executables. Neither adapter has been run against a real Electron application, a
> real Electron binary, or an Electron runtime; no real Electron binary is installed in this
> environment. The Rust core scanner is unchanged by this work.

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

## 2. ASAR adapter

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

### ASAR rules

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

### ASAR CLI and report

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

## 3. Electron fuse model

Electron fuses are **package-time feature toggles** embedded in the Electron binary itself. They
are "magic bits" that can be flipped while packaging an app so unused powerful features are
disabled. Fuses are **not encryption, signing, or DRM**: the bytes are readable and writable by
anyone who has the binary. What protects them from being flipped back is **OS-level code signing**
(for example Gatekeeper/notarization on macOS or AppLocker/authenticode checks on Windows): fuses
are flipped before signing, and the OS validates the signature afterwards. An unsigned or
self-signed binary can be edited and the fuse bytes changed back.

The official Electron fuses documentation and the `@electron/fuses` source were checked on
2026-12-16 (UTC). The wire layout in the binary is:

```text
| sentinel_bytes (32 ASCII bytes) | fuse_version (1 byte) | fuse_wire_length (1 byte) | fuse_wire (N bytes) |
```

- `sentinel_bytes` is always the exact 32-byte ASCII string
  `dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX`.
- `fuse_version` is a single unsigned byte; schema version `1` is the current schema.
- `fuse_wire_length` is a single unsigned byte giving the number of fuse state bytes that follow
  (so the wire length can never exceed 255).
- Each `fuse_wire` byte is one fuse state:
  - `0x30` (`"0"`) = disabled;
  - `0x31` (`"1"`) = enabled;
  - `0x72` (`"r"`) = removed (changing it to `0`/`1` has no effect).
  - `0x90` (`INHERIT` in `@electron/fuses`) is a package-tool configuration value and is not a
    valid wire state; any byte other than `0x30`/`0x31`/`0x72` is reported as unknown.

Schema v1 fuse order (index in the wire is part of the format), with documented defaults and the
hardening recommendation used by the adapter:

| Index | Fuse key | `@electron/fuses` option | Default | Recommended | Rule / severity |
|---|---|---|---|---|---|
| 0 | `runAsNode` | `FuseV1Options.RunAsNode` | enabled | disabled | `NREA-EFUSE-001` / high |
| 1 | `cookieEncryption` | `FuseV1Options.EnableCookieEncryption` | disabled | enabled | `NREA-EFUSE-002` / medium |
| 2 | `nodeOptions` | `FuseV1Options.EnableNodeOptionsEnvironmentVariable` | enabled | disabled | `NREA-EFUSE-003` / high |
| 3 | `nodeCliInspect` | `FuseV1Options.EnableNodeCliInspectArguments` | enabled | disabled | `NREA-EFUSE-004` / high |
| 4 | `embeddedAsarIntegrityValidation` | `FuseV1Options.EnableEmbeddedAsarIntegrityValidation` | disabled | enabled | `NREA-EFUSE-005` / medium |
| 5 | `onlyLoadAppFromAsar` | `FuseV1Options.OnlyLoadAppFromAsar` | disabled | enabled | `NREA-EFUSE-006` / medium |
| 6 | `loadBrowserProcessSpecificV8Snapshot` | `FuseV1Options.LoadBrowserProcessSpecificV8Snapshot` | disabled | enabled | `NREA-EFUSE-007` / low |
| 7 | `grantFileProtocolExtraPrivileges` | `FuseV1Options.GrantFileProtocolExtraPrivileges` | enabled | disabled | `NREA-EFUSE-008` / low |
| 8 | `wasmTrapHandlers` | `FuseV1Options.WasmTrapHandlers` | enabled | — (not scored) | none |

Why the scored states matter:

- `runAsNode` enabled accepts `ELECTRON_RUN_AS_NODE` and is a "living off the land" risk;
- `cookieEncryption` disabled stores Chromium cookies without OS-level encryption;
- `nodeOptions` enabled respects `NODE_OPTIONS` / `NODE_EXTRA_CA_CERTS` from the environment;
- `nodeCliInspect` enabled respects `--inspect` / `--inspect-brk` and the inspector signal;
- `embeddedAsarIntegrityValidation` disabled skips `app.asar` content validation on load;
- `onlyLoadAppFromAsar` disabled lets Electron fall back to `app/` or `default_app.asar` when
  `app.asar` is missing;
- `loadBrowserProcessSpecificV8Snapshot` disabled uses a shared V8 snapshot file;
- `grantFileProtocolExtraPrivileges` enabled gives `file://` pages extra privileges;
- `wasmTrapHandlers` is reported in the parsed fuse list but is not scored.

## 4. Electron fuse adapter

`integrations/electron/scan-fuses.mjs` is an optional Node 22+ read-only adapter (Node standard
library only; no npm dependency). It never writes to or executes the inspected binary.

1. **Bounded binary discovery.** Accepts a single binary file or walks a release directory
   (bounded depth, skips `.git`, `node_modules`, and symlinks). Candidates are strong Electron
   names (`electron`, `electron.exe`, macOS `*.app/Contents/MacOS/*`, or
   `*.app/Contents/Frameworks/Electron Framework.framework/Electron Framework`) and weak generic
   `*.exe` files. Strong candidates are selected first when `--max-binaries` is reached; explicit
   single-file targets are always inspected.
2. **Bounded streaming sentinel search.** Reads the file in `--chunk-bytes` chunks, carries a
   31-byte overlap so a sentinel straddling a chunk boundary is found, hashes the whole file with
   SHA-256, and stops searching after more than `--max-sentinels` copies. Files larger than
   `--max-binary-bytes` are skipped **before hashing or reading**.
3. **Wire parsing.** For each sentinel copy, reads at most `2 + 255` bytes after the sentinel,
   records `fuse_version`, declared `fuse_wire_length`, bytes actually available, truncation, and
   maps version-1 state bytes to fuse keys using the schema above. Extra wire slots beyond the
   known 9 fuses are counted but not interpreted. Non-v1 versions are flagged and their bounded
   wire bytes are kept as hex only.
4. **Findings and notes.** Insecure fuse states produce `NREA-EFUSE-001..008`; structural problems
   produce `NREA-EFUSE-009..014`. A binary that is not an Electron candidate and has no sentinel is
   reported as `not-electron` with a note (not clean); an Electron candidate/explicit binary that
   cannot be inspected is a high `NREA-EFUSE-013` finding plus a note, never silently clean.
   `removed` states and two identical sentinel copies (universal macOS binary layout) are reported
   as parsed/notes without findings.
5. **Report hygiene.** Paths in the report are relative forward-slash labels with drive prefixes,
   traversal segments, control characters and colons stripped/replaced. Findings never contain
   absolute local paths.

### Fuse rules

| Rule | Severity | Trigger |
|---|---|---|
| `NREA-EFUSE-001` | high | `runAsNode` is enabled (default Electron state) |
| `NREA-EFUSE-002` | medium | `cookieEncryption` is disabled (default Electron state) |
| `NREA-EFUSE-003` | high | `nodeOptions` is enabled (default Electron state) |
| `NREA-EFUSE-004` | high | `nodeCliInspect` is enabled (default Electron state) |
| `NREA-EFUSE-005` | medium | `embeddedAsarIntegrityValidation` is disabled (default Electron state) |
| `NREA-EFUSE-006` | medium | `onlyLoadAppFromAsar` is disabled (default Electron state) |
| `NREA-EFUSE-007` | low | `loadBrowserProcessSpecificV8Snapshot` is disabled (default Electron state) |
| `NREA-EFUSE-008` | low | `grantFileProtocolExtraPrivileges` is enabled (default Electron state) |
| `NREA-EFUSE-009` | medium | Fuse wire contains an unrecognized state byte (not `0x30`/`0x31`/`0x72`) |
| `NREA-EFUSE-010` | high | Fuse wire is truncated or corrupt: header after sentinel is truncated, declared length is 0, or declared length exceeds bytes available before end of file |
| `NREA-EFUSE-011` | high | More than 2 sentinel copies, more than `--max-sentinels` copies, or two sentinel copies that disagree on version/length/states |
| `NREA-EFUSE-012` | high | Unsupported fuse wire version (adapter maps schema version 1 only) |
| `NREA-EFUSE-013` | high | Electron candidate or explicit binary could not be inspected: missing sentinel, size above `--max-binary-bytes`, stat/read error |
| `NREA-EFUSE-014` | low | Version-1 fuse wire is shorter than the known 9-fuse schema |

Additional notes (not findings): `not an Electron binary (no fuse sentinel)` for weak non-Electron
candidates, `binary skipped (... exceeds maxBinaryBytes ...)` for oversized weak candidates,
`two identical sentinel copies observed` for universal-binary layout, and
`fuse wire ... has N slot(s) beyond the known v1 schema; extra slots were not interpreted`.

### Fuse CLI and report

```text
node integrations/electron/scan-fuses.mjs <release-dir|binary> [options]

  --json <file>                  Write the JSON report to this path
  --fail-on <level>              info | low | medium | high | critical | none (default: high)
  --max-binaries <n>             default 8
  --max-search-depth <n>         default 5 (0 = target directory files only)
  --max-binary-bytes <n>         default 536870912 (512 MiB; larger binaries skipped before reading)
  --chunk-bytes <n>              default 4194304 (4 MiB streaming read chunk)
  --max-sentinels <n>            default 8 (search stops after more than this many copies)
  -h, --help                     Show help
```

Exit codes: `0` pass, `1` findings at or above `--fail-on`, `2` usage or IO error. The JSON report
is a NREA-style subset with `schema_version`, `tool` (`nrea-electron-fuse-adapter` 0.1.0),
`generated_utc`, `experimental: true`, `root_label` (basename only), `target_kind`
(`release-directory` or `binary`), `fuse_schema` (version, sentinel, state bytes, mapped fuses),
`limits`, `binaries_found`, `binaries_scanned`, `binaries_truncated`, `binaries_inspected`,
`status_counts`, `binaries` (path label, candidate strength, explicit flag, bytes, SHA-256, status,
sentinel count, copies with parsed fuses/states/state bytes and truncation info), `findings`
(`id`, `rule_id`, `title`, `severity`, `category: "electron-fuse"`, `path`, `origin`, `evidence`,
`remediation`), `summary`, and `notes`.

## 5. Bounds and limits

### ASAR adapter bounds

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

### Fuse adapter bounds

| Limit | Default | Behavior when reached |
|---|---|---|
| Candidate binaries scanned | 8 | Extra candidates skipped; `binaries_truncated: true` and a note (strong names selected first) |
| Directory recursion depth | 5 | Deeper candidate binaries are not discovered |
| Binary file size | 536,870,912 (512 MiB) | Skipped before hashing/reading; weak candidates get a note, strong/explicit candidates get `NREA-EFUSE-013` |
| Streaming read chunk | 4,194,304 (4 MiB) | Read in chunks with 31-byte overlap; memory stays bounded regardless of binary size |
| Sentinel copies searched | 8 | Search stops after finding more than the limit; `sentinel_scan_truncated: true`, `NREA-EFUSE-011` |
| Wire bytes read per sentinel | 2 + 255 bytes | Never reads more than 257 bytes after a sentinel; declared length is bounded to 255 by the 1-byte field |
| Path label sanitization | — | Drive prefixes, `..`/`.` segments, control characters and colons are removed/replaced |

Additional safety properties:

- Neither adapter executes inspected code or writes extracted contents to disk.
- Directory listings and header parsing for ASAR are performed by `@electron/asar`; the adapter
  bounds the entries it audits, the text entries it extracts, and the bytes it reads.
- The `tools/electron-asar/asar-cli.mjs extract` wrapper refuses a non-empty destination directory
  and archives above `--max-bytes` (default 256 MiB), and relies on `@electron/asar`'s
  `ensureWithin` check to keep extracted paths inside the destination.
- Findings never echo matched secret values; ASAR evidence contains only pattern labels and counts.
- Fuse scanning is strictly read-only (`open(..., "r")`), uses Node standard library only, and
  never modifies the binary.
- All temp directories created by the fixture tests, adapter tests, and e2e script are removed after
  use; the e2e script checks that evidence files contain no local user-profile or temp paths.

## 6. Integration with NREA core

The adapters are separate from the Rust core scanner and are not required to build or use NREA.
Recommended CI flow for an Electron release:

1. Run the fuse adapter gate on the packaged release directory:
   `node integrations/electron/scan-fuses.mjs dist/electron-release --json fuse-report.json --fail-on high`
2. Run the ASAR adapter gate on the same release directory:
   `node integrations/electron/scan-asar.mjs dist/electron-release --json asar-report.json --fail-on high`
3. Optionally extract `app.asar` into an ephemeral temp directory and run the real core scanner on
   that extracted tree:
   `nrea scan <temp-dir> --json scan-extracted.json`, then
   `nrea report --input scan-extracted.json --format html --output <dashboard.html>`.
4. Delete the temp tree. Do not ship the extracted tree.

`scripts/electron-e2e.ps1` performs this flow on the synthetic fixture, including fuse build
idempotence checks, all three test suites, both adapters, the core scan, and the dashboard. On the
current fixture it measured:

- ASAR adapter on `fixtures/electron-demo`: 1 archive, 9 file entries, 9 text entries (4,692 bytes),
  **9 findings** — high 5 (`NREA-ASAR-001` ×1, `NREA-ASAR-002` ×2, `NREA-ASAR-003` ×2),
  medium 1 (`NREA-ASAR-004` ×1), info 3 (`NREA-ASAR-006` ×3); exit code 1 at `--fail-on high`;
- fuse adapter on `fixtures/electron-demo`: 2/2 candidate binaries inspected (2 scanned),
  **8 findings** all on `resources/electron.exe` — high 3 (`NREA-EFUSE-001`, `003`, `004`),
  medium 3 (`NREA-EFUSE-002`, `005`, `006`), low 2 (`NREA-EFUSE-007`, `008`); exit code 1 at
  `--fail-on high`. `resources/electron-hardened.exe` produced **0 findings** and exit code 0 at
  `--fail-on high`;
- core `nrea scan` on the extracted temp tree (`electron-demo-extracted`): 9 files (4,692 bytes),
  **10 findings** — high 5 (`NREA-MAP-001` ×1, `NREA-CFG-001` ×2, `NREA-SRC-001` ×2), medium 1
  (`NREA-DOC-001` ×1), low 4 (`NREA-INT-001` ×1, `NREA-ARCH-001` ×3); exit code 1 at the default
  policy gate;
- HTML dashboard generated by `nrea report` from the extracted-tree scan, with a synthetic
  fuse-scan summary section appended by the e2e script.

## 7. Limitations

- **Fuses are not encryption or signing.** They are package-time flags stored as plain bytes in the
  Electron binary. Anyone can read or flip them in an unsigned binary; **OS code signing** is what
  protects them from being flipped back. NREA reports the observed fuse bytes and does not verify
  code signatures, notarization, or runtime enforcement.
- **ASAR is not protection.** It is an archive format; anyone can list, extract, or repack it.
  Never rely on ASAR for secrecy, licensing enforcement, or DRM.
- **Synthetic fuse fixture only.** `fixtures/electron-demo/resources/electron.exe` and
  `electron-hardened.exe` are deterministic plain-ASCII test files with a synthetic banner and
  valid sentinel/wire bytes. They are not real executables and contain no real Electron code. The
  fuse adapter has **not** been run against a real Electron binary or Electron runtime; no real
  Electron binary is installed in this environment.
- **Electron runtime behavior is not analyzed.** The adapters do not run Electron, do not inspect
  V8 snapshots/bytecode, native `.node` modules, or code signing, and do not verify whether a
  disabled feature is actually blocked at runtime. The fixture app logic runs under plain Node.
- **Fuse schema coverage.** The adapter maps fuse schema version 1 (the current documented schema,
  9 fuses). Unknown wire versions are flagged (`NREA-EFUSE-012`) rather than guessed; extra wire
  slots beyond 9 are counted but not interpreted. Future Electron versions that add fuses may
  require updating the schema table.
- **Sentinel heuristic.** Discovery relies on the official 32-byte sentinel string and candidate
  file names. A binary with a corrupted/stripped sentinel is reported uninspected (not clean) for
  strong/explicit candidates; the sentinel bytes could theoretically appear in unrelated embedded
  data, which would be reported as sentinel-copy findings. Two sentinel copies are treated as a
  universal macOS layout and must agree.
- **Bounded inspection only.** Files above the 512 MiB default binary cap are skipped before
  reading (note for weak candidates, high finding for strong/explicit candidates); only candidates
  within `--max-binaries`/`--max-search-depth` are considered. Files with custom names that are not
  `electron`/`electron.exe`/macOS app binaries/`*.exe` are not auto-discovered; pass them
  explicitly.
- **`app.asar.unpacked` is not scanned by the ASAR adapter.** Those files are plain files on disk
  next to the archive; scan the release directory with `nrea scan` (or extract) to cover them.
- **Synthetic ASAR testing only.** The ASAR adapter was tested on the synthetic fixture and
  temporary synthetic archives in `node:test`; it has not been validated on a real Electron app.
  Heuristics can produce false positives (for example a non-source-map `.map` entry) and false
  negatives (binary files, files above the size budget, obfuscated or split secrets, nested
  archives).
- **Bounded ASAR text scan only.** Content checks apply only to text-like extensions under the
  size and budget limits; they are pattern checks, not entropy analysis or secret validation.
- **Optional external tooling.** The ASAR adapter requires Node >= 22.12 and `@electron/asar`
  installed under `tools/electron-asar/` (`npm ci --prefix tools/electron-asar`; `node_modules/`
  is git-ignored). The fuse adapter needs only Node >= 22 standard library. Neither is vendored
  into the Rust workspace.
- **Upstream parser.** ASAR header parsing, listing, and extraction are performed by
  `@electron/asar` 4.3.4 (MIT); its behavior and path checks govern those operations.
- **Unreadable archives** are recorded as an archive `error` note rather than a finding. Unreadable
  or uninspectable Electron candidates are recorded as an error/skip note and, for strong/explicit
  candidates, a high `NREA-EFUSE-013` finding.
- **Root notices.** `THIRD_PARTY_NOTICES.md` includes the `@electron/asar` entry (MIT) described
  below.

## 8. Dependencies and licenses

Verified with `npm view @electron/asar version license` on 2026-12-16 (UTC):

- `@electron/asar` **4.3.4**, license **MIT** (https://github.com/electron/asar).
- Locked transitive dependencies in `tools/electron-asar/package-lock.json`:
  - BlueOak-1.0.0: `@isaacs/nonrecursive-glob-match` 1.1.0, `glob` 14.0.9, `lru-cache` 11.6.0,
    `minimatch` 11.0.13, `minipass` 7.1.3, `path-scurry` 3.0.3;
  - MIT: `balanced-match` 4.0.4, `brace-expansion` 5.1.5.

`tools/electron-asar/package.json`, `package-lock.json`, and `asar-cli.mjs` are committed;
`tools/electron-asar/node_modules/` is git-ignored.

The fuse adapter adds **no npm dependency**: it uses Node standard library modules only. The fuse
sentinel, wire format, and schema v1 order/constants were verified on 2026-12-16 (UTC) from the
official Electron Fuses documentation
(https://www.electronjs.org/docs/latest/tutorial/fuses) and the `@electron/fuses` source
(`src/constants.ts`, `src/config.ts`, `src/index.ts`; MIT, https://github.com/electron/fuses).

## 9. Reproduction

From the repository root (Windows PowerShell):

```powershell
npm ci --prefix tools/electron-asar
node tools/electron-asar/asar-cli.mjs version
powershell -ExecutionPolicy Bypass -File fixtures/electron-demo/build-asar.ps1
node fixtures/electron-demo/build-fuses.mjs --check
node --test fixtures/electron-demo/test-fixture.mjs
node --test integrations/electron/scan-asar.test.mjs
node --test integrations/electron/scan-fuses.test.mjs
node integrations/electron/scan-asar.mjs fixtures/electron-demo --json benchmarks/raw/electron-demo/asar-scan.json --fail-on high
node integrations/electron/scan-fuses.mjs fixtures/electron-demo --json benchmarks/raw/electron-demo/fuse-scan.json --fail-on high
node integrations/electron/scan-fuses.mjs fixtures/electron-demo/resources/electron-hardened.exe --json benchmarks/raw/electron-demo/fuse-scan-hardened.json --fail-on high
powershell -ExecutionPolicy Bypass -File scripts/electron-e2e.ps1
```

The adapter commands exit `1` on the default-insecure fixture (both contain high-severity
findings); the hardened binary scan exits `0`. To run only the core scan on an extracted copy
manually:

```powershell
$tmp = Join-Path $env:TEMP ("nrea-electron-extract-" + [guid]::NewGuid().ToString("N"))
node tools/electron-asar/asar-cli.mjs extract fixtures/electron-demo/resources/app.asar $tmp
target\release\nrea.exe scan $tmp --json benchmarks/raw/electron-demo/scan-extracted.json
Remove-Item -Recurse -Force $tmp
```

## 10. Evidence (MEASURED)

All numbers below are measured on the synthetic fixture (2026-12-16 UTC); no real Electron app,
binary, or runtime was involved.

- `fixtures/electron-demo/resources/app.asar`: 7,048 bytes, SHA-256
  `d3018371a4874f49871d14c335cbd7a1be51a11eaaf96d0c0cafd2765a604e2f`; deterministic rebuild
  reproduces the same bytes; 13 listed entries (9 files + 4 directories); no local absolute paths.
- `fixtures/electron-demo/resources/electron.exe` (synthetic default-insecure fuse fixture):
  330 bytes, SHA-256
  `34cff13912a6fafed433c3290995f5ba36ec3ef1e260d5563f52a83a9de95f6b`; deterministic rebuild
  reproduces the same bytes; synthetic ASCII banner, sentinel, version 1, length 9, wire
  `101100011`.
- `fixtures/electron-demo/resources/electron-hardened.exe` (synthetic hardened fuse fixture):
  322 bytes, SHA-256
  `6792fb5b51ad1a75c5d6dfab3362ecd8e3d275510df1ba56a2abdb452c7ef733`; deterministic rebuild
  reproduces the same bytes; synthetic ASCII banner, sentinel, version 1, length 9, wire
  `010011101`.
- Fixture tests: 7 passed (`benchmarks/raw/electron-demo/fixture-test.txt`), including the original
  5 ASAR fixture tests plus 2 fuse-fixture self-tests (deterministic rebuild, synthetic banner/no
  `MZ` header, sentinel/wire bytes, `build-fuses.mjs --check`).
- ASAR adapter tests: 12 passed (`benchmarks/raw/electron-demo/adapter-test.txt`), covering fixture
  findings, clean archive, redaction of synthetic credential patterns, entry/text/archive/depth
  bounds, hostile entry-name sanitization, archive-size skip before hashing, entry-flood truncation,
  CLI exit codes, report path hygiene, and temp cleanup.
- Fuse adapter tests: 12 passed (`benchmarks/raw/electron-demo/fuse-adapter-test.txt`), covering
  insecure/hardened fixture findings and schema defaults, missing sentinel (uninspected vs
  not-electron note), truncated header/wire, zero length, unsupported version, unknown state byte,
  short wire, extra slots, removed state, multiple/disagreeing sentinel copies, sentinel-flood and
  `maxSentinels` bounds, chunk-boundary detection, binary-size/count/depth/wire-length bounds,
  traversal/nested report hygiene, CLI exit codes, and temp cleanup.
- ASAR adapter report: `benchmarks/raw/electron-demo/asar-scan.json` (9 findings; gate exit 1).
- Fuse adapter report: `benchmarks/raw/electron-demo/fuse-scan.json` (2/2 inspected; 8 findings;
  gate exit 1). Hardened single-binary report: `benchmarks/raw/electron-demo/fuse-scan-hardened.json`
  (1/1 inspected; 0 findings; gate exit 0).
- Core scan report on extracted temp tree: `benchmarks/raw/electron-demo/scan-extracted.json`
  (10 findings; gate exit 1); output log `benchmarks/raw/electron-demo/core-scan-output.txt`.
- Summary: `benchmarks/raw/electron-demo/summary.json` (labeled `MEASURED`, includes ASAR fixture,
  fuse fixture hashes/idempotence, ASAR adapter, fuse adapter, hardened single-binary gate, and
  extracted-tree core scan).
- Dashboard: `benchmarks/results/electron-demo-dashboard.html` (core `nrea report` HTML plus
  appended synthetic fuse-scan summary section).
- Path hygiene: the e2e script checked all 13 evidence files for local user-profile/temp/drive
  paths and found none; the temp extraction directory was removed.
