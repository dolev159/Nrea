# Android APK release auditing (experimental)

> **Status: Experimental.** The optional Android adapter was tested on the first-party synthetic
> fixture `fixtures/android-demo/` (Node 24, no external dependencies) and on temporary synthetic
> ZIP/APK archives in its `node:test` suite. It has **not** been run against a real APK/AAB produced
> by Gradle/Android SDK, a real aapt2-compiled manifest, or a device. The Rust core scanner is
> unchanged by this work.

## 1. Android packaging exposure model

An Android release APK is a ZIP archive (stored/deflated entries) containing compiled `classes*.dex`,
`resources.arsc`, a binary `AndroidManifest.xml` (AXML), resources, `assets/`, and optionally native
`lib/<abi>/*.so` libraries. Like any client artifact it is readable by every user: an APK is
**not encryption, signing, or DRM** with respect to inspection. Signing (APK Signature Scheme
v1/v2/v3/v4, Play App Signing) proves integrity/authenticity to Android; it does not hide contents
from analysts.

Common accidental exposures in Android releases:

- shipped source files under `assets/` or raw resources (`.java`, `.kt`, `.kts`, `.scala`, `.py`,
  `.js`/`.ts` under `src/`, …) and JavaScript source maps (`.map`, especially with `sourcesContent`);
- ProGuard/R8 deobfuscation mappings (`proguard/mapping.txt`) and debug symbol files
  (`.pdb`, `.sym`, `.debug`);
- `.env` files (`*.env`, `.env.*`) and development/staging configuration
  (`application-dev.properties`, `dev.json`, …), plus advisory `google-services.json` (often
  runtime-required but exposes project/app identifiers);
- internal developer notes (`dev-notes.md`, `design-notes.md`, `*-internal.md`, `internal-*`,
  `internal/…`);
- credential-like text patterns embedded in assets/config text files;
- risky release manifest settings: `android:debuggable="true"`, `android:usesCleartextTraffic="true"`,
  `android:allowBackup="true"` (advisory), and exported components (`android:exported="true"`);
- unsafe ZIP entry names (traversal, absolute, drive-qualified, control characters, backslashes);
- unstripped native libraries (`.so` files with debug sections).

Everything inside an APK ships to every user. Client-side pricing, licensing, and entitlement checks
can be inspected and modified; authoritative decisions and secrets belong on a trusted server.

The Rust core scanner (`nrea scan`) walks directories and reads files. To it, an `.apk` file is an
opaque binary. This adapter bridges that gap without changing the core scanner.

## 2. What the adapter audits

`integrations/android/scan-apk.mjs` is an optional Node 22+ adapter using only the Node standard
library (`node:zlib` for raw DEFLATE inflation):

1. Accepts a release directory (discovers `*.apk` and `*.aab` bounded by recursion depth, skipping
   `.git` and symlinks) or a single `.apk` / `.aab` file.
2. Reads the classic ZIP end-of-central-directory record and central directory **in memory** (no
   extraction to disk): validates bounds, single-disk, non-ZIP64 layout, entry count, entry name
   length, and lists entries (bounded), sanitizing entry paths to forward-slash relative labels.
3. Applies path rules to every audited entry (reported as `<relative-archive-path>!<entry>`, for
   example `nrea-android-demo.apk!assets/src/PricingEngine.java`). Unsafe raw entry names are
   sanitized and additionally reported with `NREA-APK-012`.
4. For stored (method 0) and deflated (method 8) entries within the size/ratio/byte budgets, reads
   the entry bytes in memory, inflates bounded (`maxOutputLength`), verifies the declared
   uncompressed size and **CRC-32**, and scans text-like entries for credential patterns and the
   synthetic fixture marker. Matched secret values are redacted; only pattern labels are reported.
   Source maps are parsed to detect embedded `sourcesContent`.
5. Parses `AndroidManifest.xml` conservatively (binary AXML or plain-text XML, bounded) and reports
   `android:debuggable`, `android:usesCleartextTraffic`, `android:allowBackup` and exported
   components.
6. Records native `lib/<abi>/*.so` metadata (count, ABIs, bytes, ELF magic, `.debug_info` /
   `.debug_line` / `.symtab` marker strings) and emits one informational finding.
7. Encrypted entries, unsupported compression methods, entries above the per-entry size or
   compression-ratio cap, entries beyond the total inspected byte budget, duplicate entry names,
   CRC-32/read errors and entries beyond `maxEntries` are counted and reported as
   uninspected/limited (`NREA-APK-011` + notes). Path rules still apply to listed entries; their
   contents are never claimed clean. Archives that cannot be parsed at all fail closed with
   `NREA-APK-009`.

### Supported ZIP layout and fail-closed behavior

The adapter implements a bounded classic ZIP reader (single disk, stored + deflated entries,
CRC-32 check, UTF-8 names; no data descriptors needed because sizes come from the central
directory). The following fail closed with an archive `error`, a note, a `NREA-APK-009` finding of
severity `high`, and zero audited entries (never a silent clean result):

- archive size above `maxArchiveBytes` (skipped **before hashing**; `sha256` stays `null`);
- file too small / EOCD signature not found / truncated central directory / invalid central
  directory signature / entry name or extra data truncated;
- central directory outside archive bounds or above `maxCentralDirectoryBytes`;
- multi-disk archives (disk numbers or entry counts mismatch);
- ZIP64 archives (EOCD sentinel values or ZIP64 entry fields);
- empty entry name or entry name above `maxPathLength * 4` bytes;
- archive could not be stat'ed, hashed, opened or read.

Entry-level problems (local header signature mismatch, data outside bounds, inflate failure/size
mismatch, CRC-32 mismatch) do not fail the whole archive; the entry is counted in
`entries_read_errors`, `entries_uninspected` and reported via `NREA-APK-011` and notes.

### AndroidManifest.xml parsing (AXML)

Binary AXML support is deliberately conservative:

- Parses the XML file header (`RES_XML_TYPE`), the string pool chunk (UTF-8 and UTF-16, bounded to
  100,000 strings and 4,096-character decoded strings; longer strings are skipped, not decoded),
  the resource-map chunk (`RES_XML_RESOURCE_MAP_TYPE`), and start-element chunks
  (`RES_XML_START_ELEMENT_TYPE`). Namespace and end-element chunks are skipped with bounds checks.
- Attribute names are resolved first through the resource map (`android:debuggable` =
  `0x0101000F`, `android:allowBackup` = `0x01010280`, `android:usesCleartextTraffic` = `0x010104EC`,
  `android:name` = `0x01010003`, `android:exported` = `0x01010010`), falling back to the string pool
  name (`debuggable`, `allowBackup`, `usesCleartextTraffic`, `name`, `exported`, `package`).
- Attribute values come from typed values (`TYPE_INT_BOOLEAN`, `TYPE_STRING`) or the raw string
  reference. Namespaces are not validated; attributes are matched by name/resource id only.
- Only the first `application` attributes, `manifest@package`, and exported
  `activity` / `activity-alias` / `service` / `receiver` / `provider` components (up to 64,
  truncation flagged) are collected. No other manifest semantics, resource references, intent
  filters, permissions, or `resources.arsc` resolution are parsed.
- If `AndroidManifest.xml` starts with `<` (after optional BOM), a plain-text XML fallback uses
  bounded regular expressions for the same attributes. If the bytes are neither binary AXML nor
  plain XML, or parsing fails, the report records `manifest.parsed: false`, an `error`, a note and a
  `NREA-APK-016` finding (severity `medium`) — never clean. A missing `AndroidManifest.xml` also
  produces `NREA-APK-016`; for `.aab` files (protobuf manifests under `base/manifest/`) this is
  expected and documented.

### Rules

| Rule | Severity | Trigger | Evidence |
|---|---|---|---|
| `NREA-APK-001` | `high` | Shipped source: `.java`, `.kt`, `.kts`, `.scala`, `.py`, `.ts`, `.tsx`, `.jsx`, `.dart`, `.swift`, `.go`, `.rs`, `.c`, `.cc`, `.cpp`, `.cxx`, `.h`, `.hpp`, `.hh`, `.hxx`, `.inl`, `.ipp`, `.cs`, `.rb`, `.php`, `.vue`, `.svelte`, `.m`, `.mm`; plus `.js`/`.mjs`/`.cjs` under `src/` or `assets/src/` (plain runtime JS elsewhere is not flagged) | Entry size |
| `NREA-APK-002` | `high` when `.map` embeds `sourcesContent`; `medium` otherwise | Source map shipped | Parsed map info or entry size |
| `NREA-APK-003` | `high` for `mapping.txt` (e.g. `proguard/mapping.txt`) and `.pdb`; `medium` for `.sym`, `.debug`, `.dbg` | ProGuard/R8 mapping or debug symbol shipped | Entry size |
| `NREA-APK-004` | `high` | `.env`, `*.env`, `.env.*` (e.g. `assets/config/local.env`) | Entry size |
| `NREA-APK-005` | `medium` | Dev config (`application-dev.properties`, `dev.json`, `*dev*`/`*staging*`/`*test*`/`*local*` configs with json/properties/yml/xml/ini/conf) or advisory `google-services.json` | Entry size |
| `NREA-APK-006` | `medium` | `dev-notes.md`, `design-notes.md`, `*-internal.md`, `*.internal.md`, `internal-*`, or anything under `internal/` | Entry size |
| `NREA-APK-007` | `critical` for PEM private-key header or cloud access-key pattern; `high` for Google API key pattern or secret-like assignment | Bounded text extraction matches a credential pattern | Pattern label only; value redacted |
| `NREA-APK-008` | `high` | Manifest `application` has `android:debuggable="true"` | Manifest path |
| `NREA-APK-009` | `high` | Archive could not be audited (corrupt/truncated/ZIP64/multi-disk/size/central-directory/IO) | Safe reason string (no local paths) |
| `NREA-APK-010` | `info` | Bounded text extraction finds synthetic placeholder `DEMO_ONLY_NOT_A_REAL_SECRET_####` | Fixture-verification only |
| `NREA-APK-011` | `medium` | Archive coverage limited: entry limit, duplicate names, encrypted, unsupported compression, ratio/size/total-byte limits, read/CRC errors, text extraction skips | Counter list |
| `NREA-APK-012` | `medium` | Unsafe raw entry path (traversal `..`, absolute `/`, drive `C:`, control chars, backslash, or over-length) | Sanitized label + size |
| `NREA-APK-013` | `medium` | Manifest `android:usesCleartextTraffic="true"` | Manifest path |
| `NREA-APK-014` | `medium` (advisory) | Manifest `android:allowBackup="true"` | Manifest path |
| `NREA-APK-015` | `medium` (advisory) | Manifest component (`activity`, `activity-alias`, `service`, `receiver`, `provider`) with `android:exported="true"` | Manifest path + `#type:name` |
| `NREA-APK-016` | `medium` | `AndroidManifest.xml` missing, unparseable, encrypted/uninspected, above `maxManifestBytes`, or skipped due to byte budget | Safe reason string |
| `NREA-APK-017` | `info` | Native `lib/<abi>/*.so` libraries present (count, ABIs, ELF magic, debug marker strings) | Archive metadata |

`NREA-APK-010` exists only to prove bounded in-memory text extraction ran on the synthetic fixture.
It is informational and never fails the default gate.

### CLI and report

```text
node integrations/android/scan-apk.mjs <release-dir|app.apk|app.aab> [options]

  --json <file>                    Write the JSON report to this path
  --fail-on <level>                info | low | medium | high | critical | none (default: high)
  --max-archives <n>               default 16
  --max-search-depth <n>           default 4
  --max-entries <n>                default 50000
  --max-entry-bytes <n>            default 16777216 (16 MiB uncompressed per entry)
  --max-total-inspected-bytes <n>  default 67108864 (64 MiB decompressed per archive)
  --max-compression-ratio <n>      default 100 (uncompressed / compressed)
  --max-text-files <n>             default 200
  --max-text-bytes <n>             default 262144 (256 KiB per text entry)
  --max-total-text-bytes <n>       default 2097152 (2 MiB per archive)
  --max-manifest-bytes <n>         default 2097152 (2 MiB)
  --max-archive-bytes <n>          default 268435456 (256 MiB; larger archives skipped before hashing)
  --max-central-directory-bytes <n> default 67108864 (64 MiB)
  --max-path-length <n>            default 512 characters per entry path label
```

Exit codes: `0` pass, `1` findings at or above `--fail-on`, `2` usage or IO error. The JSON report
is a NREA-style subset with `schema_version`, `tool`, `generated_utc`, `experimental: true`,
`root_label` (basename only), `target_kind` (`release-directory`, `apk-archive` or `aab-archive`),
`limits`, `archives_found`, `archives_scanned`, `archives_truncated`, `archives` (path, bytes,
SHA-256, entry counts and counters, `manifest` record, `native_libs` metadata, text counters,
optional `error`), `findings` (`id`, `rule_id`, `title`, `severity`, `category`, `path`, `origin`,
`evidence`, `remediation`), `summary`, and `notes`. Archive and entry paths are relative labels; no
absolute local paths are written.

### Bounds and limits

| Limit | Default | Behavior when reached |
|---|---|---|
| Archives scanned | 16 | Extra archives skipped; `archives_truncated: true` and a note |
| Directory recursion depth | 4 | Deeper `*.apk`/`*.aab` files are not discovered |
| ZIP entries audited per archive | 50,000 | Extra entries skipped; `entries_truncated: true`, `NREA-APK-011`, note |
| Uncompressed bytes per entry | 16 MiB | Entry counted in `entries_size_limited` / uninspected; path rules only |
| Total decompressed bytes per archive | 64 MiB | Further entries counted in `entries_budget_limited` / uninspected |
| Compression ratio | 100:1 | Entry counted in `entries_ratio_limited` / uninspected (guards deflate bombs) |
| Text entries scanned | 200 | Extra text entries counted in `skipped_file_budget` |
| Bytes per text entry | 256 KiB | Larger text entries counted in `skipped_size_limit` |
| Total text bytes | 2 MiB | Further text entries counted in `skipped_byte_budget` |
| Manifest bytes parsed | 2 MiB | Manifest counted as uninspected, `NREA-APK-016`, note |
| Archive file size | 256 MiB | Skipped before hashing; `error`, `NREA-APK-009`, note |
| Central directory bytes | 64 MiB | Archive `error` + `NREA-APK-009` (fail-closed) |
| Entry path label | 512 chars | Longer raw names sanitized/truncated and flagged `NREA-APK-012`; raw names above 2,048 bytes fail closed |

Additional safety properties:

- The adapter never writes extracted archive contents to disk and never executes archive or app
  code.
- Inflation uses `zlib.inflateRawSync` with `maxOutputLength` tied to the declared uncompressed size
  after the size and ratio checks; CRC-32 is verified for every inspected entry.
- Entry paths are sanitized before reporting: backslashes become `/`, drive prefixes are stripped,
  control characters become `?`, `..`/`.` segments are dropped, and `:` becomes `_`.
- Findings never echo matched secret values; evidence contains only pattern labels and counts.
- All temp directories created by adapter tests are removed after use (asserted by a test); the e2e
  script creates no extraction temp tree and checks every evidence file for local
  user-profile/drive/temp/repo paths.

## 3. Measured fixture results (MEASURED)

All numbers below were measured on the first-party synthetic fixture on 2026-12-16 UTC; no real
Android SDK/Gradle build, real APK/AAB, emulator or device was involved. Raw evidence is under
`benchmarks/raw/android-demo/`.

- `fixtures/android-demo/release/nrea-android-demo.apk`: **4,713 bytes**, SHA-256
  `0b6aeda17b3e2488618feb6e89aa3eb295f097263a7bc707bac8bae7b050748b`; classic ZIP, 13 entries
  (4 stored, 9 deflated), 13/13 entries scanned, 0 uninspected, 0 read errors, every CRC-32 valid;
  deterministic rebuild reproduces identical bytes; no local absolute paths; entry names are clean
  relative paths; binary AXML manifest parsed; 9 text entries scanned (2,671 bytes); 1 native library
  (226 bytes, ELF magic, `.debug_info`/`.debug_line` markers).
- Adapter on `fixtures/android-demo/release` (directory): 1/1 archive, **15 findings** — high 6
  (`NREA-APK-001` ×1, `NREA-APK-002` ×1, `NREA-APK-003` ×1, `NREA-APK-004` ×1, `NREA-APK-007` ×1,
  `NREA-APK-008` ×1), medium 5 (`NREA-APK-005` ×1, `NREA-APK-006` ×1, `NREA-APK-013` ×1,
  `NREA-APK-014` ×1, `NREA-APK-015` ×1), info 4 (`NREA-APK-010` ×3, `NREA-APK-017` ×1); exit code 1
  at `--fail-on high`.
- Adapter on the single `.apk`: 13 entries, **15 findings** with the same severity breakdown; exit
  code 1 at `--fail-on high`.
- Fixture self-tests: **6 passed** (`benchmarks/raw/android-demo/fixture-test.txt`).
- Adapter tests: **20 passed** (`benchmarks/raw/android-demo/adapter-test.txt`), covering
  classifiers, clean APK, fixture findings/redaction, hostile entry-name sanitization, archive size
  skip before hashing, entry limit truncation, per-entry size and total-byte budgets, text budgets,
  compression-ratio cap, corrupt/truncated/empty fail-closed behavior, ZIP64/multi-disk/central
  directory limits, encrypted/unsupported entries, CRC-32 mismatch, duplicate names, AXML and
  plain-text manifest parsing, malformed/missing manifest, CLI exit codes, report path hygiene,
  directory/depth/archive-count bounds, AAB target metadata, and temp cleanup.
- Core `nrea scan` on `fixtures/android-demo/release`: 1 file (4,713 bytes), **1 finding** — low 1
  (`NREA-INT-001` ×1, missing integrity manifest); exit code 0 at the default gate. The core scanner
  treats the `.apk` as an opaque binary and reports nothing about its contents, which is why the
  adapter is needed.
- HTML dashboard generated by `nrea report` from that core scan:
  `benchmarks/results/android-demo-dashboard.html`.
- Summary: `benchmarks/raw/android-demo/summary.json` (labeled `MEASURED`).
- Path hygiene: the e2e script checked all 10 evidence files for local user-profile, drive-letter,
  temp and repo paths and found none. The e2e script creates no temp extraction tree; tests remove
  their temp directories.

## 4. Limitations

- **Not validated on real Android output.** All testing used the first-party synthetic fixture and
  synthetic test archives built by our own writer. Real Gradle/Android SDK APKs, AABs, aapt2
  manifests, resource obfuscation, APK alignment padding, signing blocks (APK Signing Block before
  the central directory), and vendor ZIP quirks have not been tested. The parser requires entry
  data to end at or before the central directory offset; if a real archive places data differently
  it will fail closed with `NREA-APK-009` rather than silently skip.
- **No DEX/bytecode analysis.** `classes*.dex` is not parsed: Java/Kotlin bytecode, string
  constants inside DEX, debug info tables, obfuscation quality, native code behavior and
  `resources.arsc` are not inspected. Content scanning only covers text-like entries within the
  byte budgets. The synthetic `classes.dex`/`resources.arsc` in the fixture are placeholders.
- **No APK signing verification.** APK Signature Scheme v1/v2/v3/v4 signatures, certificates,
  Play App Signing lineage, and APK Signing Block contents are not verified or parsed.
- **Conservative manifest parsing.** AXML parsing covers only the string pool, resource map and
  start-element attributes listed above. It does not resolve resources, namespaces, intent filters,
  permissions, `networkSecurityConfig`, `minSdk`/`targetSdk`, or manifest merges; plain-text XML
  fallback is regex-based. Unsupported or malformed AXML produces `NREA-APK-016` rather than a
  guess.
- **No rewriting or hardening.** The adapter only reports findings; it does not strip, repackage,
  re-sign or modify APKs.
- **Heuristics, not proof.** Path rules can produce false positives (for example runtime-required
  `google-services.json`, a non-source `.map`, or third-party assets) and false negatives (files
  beyond size/entry budgets, compressed/encrypted/unsupported entries, duplicate entries, secrets
  inside DEX/`.so`/binary resources, obfuscated or split secrets, nested archives). Content checks
  are regex pattern checks, not entropy analysis or secret validation.
- **Bounded coverage.** Entries above limits and uninspected entries are recorded in counters,
  notes and `NREA-APK-011`; the gate only fails on findings at/above `--fail-on`.
- **AAB support is metadata-only.** `.aab` files are ZIP-audited for path/text rules, but the AAB
  module layout and protobuf manifest are not parsed, so `NREA-APK-016` is expected for AAB targets.
- **Core scanner unchanged.** `nrea scan` still treats `.apk` as an opaque binary; run the adapter
  separately (see below).
- **No protection guarantee.** An APK is client-side; removing source/mappings/secrets and
  hardening flags is hygiene, not secrecy. Keep authoritative logic and secrets server-side.

Recommended Android release hygiene: build release variants with `android:debuggable="false"` and
`android:usesCleartextTraffic="false"`, choose `android:allowBackup` deliberately, restrict exported
components and validate their inputs/permissions, enable R8/ProGuard shrinking and obfuscation
(and do not ship `proguard/mapping.txt` — upload it privately to Play Console / crash reporting),
strip native `.so` libraries (`-s` / `strip`), remove `.env`, dev/staging configs, sources, source
maps and internal notes from `assets/`/`res/raw/`, avoid embedding secrets in the APK, and use Play
App Signing / APK Signature Scheme v2+ for integrity. For Java/Kotlin code, R8/ProGuard handles
obfuscation and dead-code removal; `-g:none` in `proguard-rules.pro` can reduce debug info, but the
adapter does not inspect DEX debug info, so this is a build-hygiene recommendation, not a scanned
check.

## 5. Dependency and license

- Adapter: `integrations/android/scan-apk.mjs` uses only the Node.js (>= 22) standard library
  (`node:zlib`, `node:crypto`, `node:fs`). No npm dependency, no native module, no Android SDK tool
  is required or bundled.
- The synthetic fixture `fixtures/android-demo/` (including `build-apk.mjs`, `apk-src/`, the
  generated `nrea-android-demo.apk`) is first-party and invented for NREA; all "sensitive" values
  are synthetic placeholders (`DEMO_ONLY_NOT_A_REAL_SECRET_0000`). No personal paths, credentials,
  signing keys, certificates, or real app assets are included.
- The ZIP layout and binary AXML chunk structure were implemented from the public ZIP and Android
  resource format documentation; no third-party code is vendored, imported, or required. NREA
  itself is MIT.

## 6. Reproduction

From the repository root (Windows PowerShell):

```powershell
node fixtures/android-demo/build-apk.mjs
node --test fixtures/android-demo/test-fixture.mjs
node --test integrations/android/scan-apk.test.mjs
node integrations/android/scan-apk.mjs fixtures/android-demo/release --json benchmarks/raw/android-demo/apk-scan.json --fail-on high
node integrations/android/scan-apk.mjs fixtures/android-demo/release/nrea-android-demo.apk --json benchmarks/raw/android-demo/apk-single-scan.json --fail-on high
powershell -ExecutionPolicy Bypass -File scripts/android-e2e.ps1
```

The adapter commands exit `1` on the fixture because it contains high-severity findings. To run the
core scanner on the fixture release directory manually:

```powershell
target\release\nrea.exe scan fixtures/android-demo/release --json benchmarks/raw/android-demo/scan-fixture.json
target\release\nrea.exe report --input benchmarks/raw/android-demo/scan-fixture.json --format html --output benchmarks/results/android-demo-dashboard.html
```
