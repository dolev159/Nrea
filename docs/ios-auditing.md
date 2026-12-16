# iOS IPA release auditing (experimental)

> **Status: Experimental.** The optional iOS adapter was tested on the first-party synthetic
> fixture `fixtures/ios-demo/` (Node 24, no external dependencies) and on temporary synthetic
> ZIP/IPA archives in its `node:test` suite. It has **not** been run against a real IPA produced by
> Xcode/`xcodebuild`/`codesign`, a real CMS-signed provisioning profile, a real Mach-O binary, or a
> device. The Rust core scanner is unchanged by this work.

## 1. iOS packaging exposure model

An iOS release IPA is a ZIP archive containing `Payload/<App>.app/` with a compiled Mach-O app
executable, `Info.plist`, `embedded.mobileprovision`, resources, and optionally
`Frameworks/*.framework`, `PlugIns/*.appex`, extensions and dylibs. Like any client artifact it is
readable by every user: an IPA is **not encryption, signing, or DRM** with respect to inspection.
Code signing (Apple Developer/App Store distribution) proves integrity/authenticity and controls
installation; it does not hide contents from analysts.

Common accidental exposures in iOS releases:

- shipped source files (`.swift`, `.m`, `.mm`, `.h`, `.cpp`, `.c`, `.js`, `.ts`, …) and JavaScript
  source maps (`.map`, especially with `sourcesContent`);
- debug symbols and symbol bundles (`*.dSYM/…`, `.pdb`, `.sym`, `.debug`, `.dbg`) and debug section
  marker strings in embedded binaries (`.debug_info`, `.debug_line`, `.symtab`);
- `.env` files (`*.env`, `.env.*`), development/staging configuration (`dev.json`, `*dev*` configs)
  and advisory `GoogleService-Info.plist` (often runtime-required but exposes project/app IDs);
- internal developer notes (`dev-notes.md`, `design-notes.md`, `*-internal.md`, `internal-*`,
  `internal/…`);
- credential-like text patterns embedded in assets/config/source text files;
- development/debug provisioning: `embedded.mobileprovision` with `get-task-allow=true`,
  `ProvisionedDevices` (development/ad-hoc distribution), or an expired `ExpirationDate`;
- risky `Info.plist` settings: `get-task-allow=true`, `UIFileSharingEnabled=true`, and
  `NSAppTransportSecurity` → `NSAllowsArbitraryLoads` / `NSAllowsArbitraryLoadsInWebContent`;
- unsafe ZIP entry names (traversal, absolute, drive-qualified, control characters, backslashes).

Everything inside an IPA ships to every user. Client-side pricing, licensing, and entitlement checks
can be inspected and modified; authoritative decisions and secrets belong on a trusted server.

The Rust core scanner (`nrea scan`) walks directories and reads files. To it, an `.ipa` file is an
opaque binary. This adapter bridges that gap without changing the core scanner.

## 2. What the adapter audits

`integrations/ios/scan-ipa.mjs` is an optional Node 22+ adapter using only the Node standard
library (`node:zlib` for raw DEFLATE inflation):

1. Accepts a release directory (discovers `*.ipa` bounded by recursion depth, skipping `.git` and
   symlinks) or a single `.ipa` file.
2. Reads the classic ZIP end-of-central-directory record and central directory **in memory** (no
   extraction to disk): validates bounds, single-disk, non-ZIP64 layout, entry count, entry name
   length, and lists entries (bounded), sanitizing entry paths to forward-slash relative labels.
3. Detects the `Payload/<App>.app` bundle root (first sorted root if several are present, with a
   note) and applies path rules to every audited entry (reported as
   `<relative-archive-path>!<entry>`, for example
   `nrea-ios-demo.ipa!Payload/DemoApp.app/Sources/Pricing.swift`). Unsafe raw entry names are
   sanitized and additionally reported with `NREA-IOS-014`.
4. Parses `Payload/<App>.app/Info.plist` first (before other entries consume the byte budget),
   supporting XML plists and binary plists (`bplist00`) conservatively. Extracted fields are
   booleans/presence only: `get-task-allow`, `UIFileSharingEnabled`, whether
   `NSAppTransportSecurity` is present, whether arbitrary loads are allowed, and whether
   `CFBundleIdentifier` is present. The bundle identifier value is never echoed.
5. Parses embedded provisioning profiles (`embedded.mobileprovision`, up to 8 per archive):
   if the file is a CMS-like wrapper, the `<plist>…</plist>` XML payload is extracted
   conservatively; XML and binary plists are supported. Only non-sensitive fields are reported:
   `get-task-allow` (from `Entitlements`, falling back to top level), whether
   `ProvisionedDevices` is present and its count, whether `ExpirationDate` is present and whether it
   is expired, and `ProvisionsAllDevices`. Profile names, team identifiers/names, device
   identifiers, entitlements values and developer certificate blobs are **never** reported.
6. Records framework/plugin metadata (`Frameworks/*.framework`, `PlugIns/*.appex` counts, names,
   entries, bytes) and Mach-O binary metadata for the main app executable
   (`Payload/<App>.app/<App>`) and `Frameworks/<Name>.framework/<Name>` / `*.dylib` entries:
   Mach-O/fat magic verification and a bounded head scan (first 256 KiB) for `.debug_info`,
   `.debug_line`, `.symtab` marker strings. No disassembly is performed.
7. For stored (method 0) and deflated (method 8) entries within the size/ratio/byte budgets, reads
   the entry bytes in memory, inflates bounded (`maxOutputLength`), verifies the declared
   uncompressed size and **CRC-32**, and scans text-like entries for credential patterns and the
   synthetic fixture marker. Matched secret values are redacted; only pattern labels are reported.
   Source maps are parsed to detect embedded `sourcesContent`.
8. Encrypted entries, unsupported compression methods, entries above the per-entry size or
   compression-ratio cap, entries beyond the total inspected byte budget, duplicate entry names,
   CRC-32/read errors and entries beyond `maxEntries` are counted and reported as
   uninspected/limited (`NREA-IOS-017` + notes). Path rules still apply to listed entries; their
   contents are never claimed clean. Archives that cannot be parsed at all fail closed with
   `NREA-IOS-018`.

### Supported ZIP layout and fail-closed behavior

The adapter implements a bounded classic ZIP reader (single disk, stored + deflated entries,
CRC-32 check, UTF-8 names; no data descriptors needed because sizes come from the central
directory). The following fail closed with an archive `error`, a note, a `NREA-IOS-018` finding of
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
`entries_read_errors`, `entries_uninspected` and reported via `NREA-IOS-017` and notes.

### Info.plist and provisioning profile parsing

Plist support is deliberately conservative:

- **XML plists** are parsed by a small bounded tag scanner (not a general XML parser): comments,
  processing instructions and DOCTYPE are stripped; `<dict>`, `<array>`, `<key>`, `<string>`,
  `<true/>`, `<false/>`, `<integer>`, `<real>`, `<date>` and `<data>` are handled; nested markup
  inside scalar tags, unclosed containers, keys without values, multiple roots, more than 5,000
  nodes or nesting deeper than 32 are rejected with a parse error. `<data>` payloads (certificate
  blobs) are skipped and never stored. Strings are bounded to 4,096 characters and keys to 256.
  Basic XML entities and numeric character references are decoded.
- **Binary plists** (`bplist00`) are parsed by a bounded reader: header and 32-byte trailer are
  validated, object/offset table sizes are checked against the file bounds, object count is capped
  at 200,000, depth at 32, arrays/dicts at 10,000 items, strings at 4,096 characters, and
  reference cycles are rejected. `data` objects are validated for bounds and replaced by a marker
  (bytes are not retained). Dates become epoch milliseconds; booleans, integers, strings, arrays
  and dictionaries (null-prototype) are decoded.
- **Provisioning profiles** that are not raw plists (real files are CMS/PKCS#7 signed) are searched
  for `<plist` … `</plist>` in UTF-8 and that XML payload is parsed. If no XML plist payload is
  present, parsing fails.
- If `Info.plist` is missing, unparseable, encrypted/uninspected, above `maxPlistBytes`, or skipped
  due to the total byte budget, the report records `info_plist.parsed: false` (or `present: false`),
  an `error` string, a note and `NREA-IOS-015` (severity `medium`) — never clean.
- If an `embedded.mobileprovision` entry is unparseable or uninspected (including above
  `maxPlistBytes`), the profile record has `parsed: false`, an `error`, a note and `NREA-IOS-016`
  (severity `medium`) — never clean. A completely missing `embedded.mobileprovision` produces a
  note only (not a finding), because re-packaged/store-exported IPAs may vary; if the archive has no
  `Payload/<App>.app` bundle at all, `NREA-IOS-022` is emitted.

### Rules

| Rule | Severity | Trigger | Evidence |
|---|---|---|---|
| `NREA-IOS-001` | `high` | Shipped source: `.swift`, `.m`, `.mm`, `.h`, `.hpp`, `.hh`, `.hxx`, `.c`, `.cc`, `.cpp`, `.cxx`, `.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.tsx` (`.map` is handled by `NREA-IOS-002`) | Entry size |
| `NREA-IOS-002` | `high` when `.map` embeds `sourcesContent`; `medium` otherwise | Source map shipped | Parsed map info or entry size |
| `NREA-IOS-003` | `high` for `*.dSYM` path segments and `.pdb`; `medium` for `.sym`, `.debug`, `.dbg` | Debug symbols or symbol bundle shipped | Entry size |
| `NREA-IOS-004` | `high` | `.env`, `*.env`, `.env.*` (e.g. `Payload/DemoApp.app/.env`) | Entry size |
| `NREA-IOS-005` | `medium` | Dev config (`dev.json`, `*dev*`/`*staging*`/`*test*`/`*local*` configs with json/plist/properties/yml/xml/ini/conf) or advisory `GoogleService-Info.plist` | Entry size |
| `NREA-IOS-006` | `medium` | `dev-notes.md`, `design-notes.md`, `*-internal.md`, `*.internal.md`, `internal-*`, or anything under `internal/` | Entry size |
| `NREA-IOS-007` | `critical` for PEM private-key header or cloud access-key pattern; `high` for Google API key pattern or secret-like assignment | Bounded text extraction matches a credential pattern | Pattern label only; value redacted |
| `NREA-IOS-008` | `high` | Provisioning profile `Entitlements` (or top level) has `get-task-allow=true` | Profile path |
| `NREA-IOS-009` | `medium` | Provisioning profile contains `ProvisionedDevices` (development/ad-hoc distribution) | Profile path + device count (no IDs) |
| `NREA-IOS-010` | `medium` | Provisioning profile `ExpirationDate` is in the past | Profile path |
| `NREA-IOS-011` | `high` | `Info.plist` has `get-task-allow=true` | `Info.plist` path |
| `NREA-IOS-012` | `medium` | `Info.plist` has `UIFileSharingEnabled=true` | `Info.plist` path |
| `NREA-IOS-013` | `medium` | `Info.plist` `NSAppTransportSecurity` allows arbitrary loads (`NSAllowsArbitraryLoads` or `NSAllowsArbitraryLoadsInWebContent` = true) | `Info.plist` path |
| `NREA-IOS-014` | `medium` | Unsafe raw entry path (traversal `..`, absolute `/`, drive `C:`, control chars, backslash, or over-length) | Sanitized label + size |
| `NREA-IOS-015` | `medium` | `Info.plist` missing, unparseable, encrypted/uninspected, above `maxPlistBytes`, or skipped due to byte budget | Safe reason string |
| `NREA-IOS-016` | `medium` | `embedded.mobileprovision` unparseable or uninspected (encrypted/unsupported/size/byte budget) | Safe reason string |
| `NREA-IOS-017` | `medium` | Archive coverage limited: entry limit, duplicate names, encrypted, unsupported compression, ratio/size/total-byte limits, read/CRC errors, text extraction skips | Counter list |
| `NREA-IOS-018` | `high` | Archive could not be audited (corrupt/truncated/ZIP64/multi-disk/size/central-directory/IO) | Safe reason string (no local paths) |
| `NREA-IOS-019` | `info` | Frameworks or app extensions present (framework/plugin counts, names, Mach-O magic verification, debug marker summary) | Archive metadata |
| `NREA-IOS-020` | `info` | Bounded text extraction finds synthetic placeholder `DEMO_ONLY_NOT_A_REAL_SECRET_####` | Fixture-verification only |
| `NREA-IOS-021` | `medium` | `.debug_info` / `.debug_line` / `.symtab` marker strings found in the first 256 KiB of an embedded Mach-O binary | Binary path + markers |
| `NREA-IOS-022` | `medium` | IPA contains no `Payload/<App>.app/` bundle | Archive path |

`NREA-IOS-020` exists only to prove bounded in-memory text extraction ran on the synthetic fixture.
It is informational and never fails the default gate.

### CLI and report

```text
node integrations/ios/scan-ipa.mjs <release-dir|app.ipa> [options]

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
  --max-plist-bytes <n>            default 2097152 (2 MiB per Info.plist / provisioning profile)
  --max-archive-bytes <n>          default 268435456 (256 MiB; larger archives skipped before hashing)
  --max-central-directory-bytes <n> default 67108864 (64 MiB)
  --max-path-length <n>            default 512 characters per entry path label
```

Exit codes: `0` pass, `1` findings at or above `--fail-on`, `2` usage or IO error. The JSON report
is a NREA-style subset with `schema_version`, `tool`, `generated_utc`, `experimental: true`,
`root_label` (basename only), `target_kind` (`release-directory` or `ipa-archive`), `limits`,
`archives_found`, `archives_scanned`, `archives_truncated`, `archives` (path, bytes, SHA-256, entry
counts and counters, `app_bundle`, `info_plist`, `provisioning_profiles`, `frameworks`, `plugins`,
`binaries`, text counters, optional `error`), `findings` (`id`, `rule_id`, `title`, `severity`,
`category`, `path`, `origin`, `evidence`, `remediation`), `summary`, and `notes`. Archive and entry
paths are relative labels; no absolute local paths are written.

### Bounds and limits

| Limit | Default | Behavior when reached |
|---|---|---|
| Archives scanned | 16 | Extra archives skipped; `archives_truncated: true` and a note |
| Directory recursion depth | 4 | Deeper `*.ipa` files are not discovered |
| ZIP entries audited per archive | 50,000 | Extra entries skipped; `entries_truncated: true`, `NREA-IOS-017`, note |
| Uncompressed bytes per entry | 16 MiB | Entry counted in `entries_size_limited` / uninspected; path rules only |
| Total decompressed bytes per archive | 64 MiB | Further entries counted in `entries_budget_limited` / uninspected |
| Compression ratio | 100:1 | Entry counted in `entries_ratio_limited` / uninspected (guards deflate bombs) |
| Text entries scanned | 200 | Extra text entries counted in `skipped_file_budget` |
| Bytes per text entry | 256 KiB | Larger text entries counted in `skipped_size_limit` |
| Total text bytes | 2 MiB | Further text entries counted in `skipped_byte_budget` |
| Info.plist / profile bytes parsed | 2 MiB | Entry counted as uninspected; `NREA-IOS-015` / `NREA-IOS-016`, note |
| Archive file size | 256 MiB | Skipped before hashing; `error`, `NREA-IOS-018`, note |
| Central directory bytes | 64 MiB | Archive `error` + `NREA-IOS-018` (fail-closed) |
| Entry path label | 512 chars | Longer raw names sanitized/truncated and flagged `NREA-IOS-014`; raw names above 2,048 bytes fail closed |
| Provisioning profiles parsed | 8 | Extra `embedded.mobileprovision` entries skipped with a note |

Additional safety properties:

- The adapter never writes extracted archive contents to disk and never executes archive or app
  code.
- Inflation uses `zlib.inflateRawSync` with `maxOutputLength` tied to the declared uncompressed size
  after the size and ratio checks; CRC-32 is verified for every inspected entry.
- Entry paths are sanitized before reporting: backslashes become `/`, drive prefixes are stripped,
  control characters become `?`, `..`/`.` segments are dropped, and `:` becomes `_`.
- Findings never echo matched secret values, bundle identifiers, profile/team names, team IDs,
  device identifiers, certificate blobs or entitlement values; evidence contains only booleans,
  counts and pattern labels.
- All temp directories created by adapter tests are removed after use (asserted by a test and
  checked by the e2e script); the e2e script creates no extraction temp tree and checks every
  evidence file for local user-profile/drive/temp/repo paths.

## 3. Measured fixture results (MEASURED)

All numbers below were measured on the first-party synthetic fixture on 2026-12-16 UTC; no real
Xcode/`codesign` build, real IPA, provisioning profile, Mach-O binary or device was involved. Raw
evidence is under `benchmarks/raw/ios-demo/`.

- `fixtures/ios-demo/release/nrea-ios-demo.ipa`: **4,046 bytes**, SHA-256
  `f449a6edf760eefdfeb94fd952ad7da24fcfcac23a5b37d1ac74cad31fe03bb4`; classic ZIP, 12 entries
  (2 stored Mach-O placeholders, 10 deflated), 12/12 entries scanned, 0 uninspected, 0 read errors,
  every CRC-32 valid; deterministic rebuild reproduces identical bytes; no local absolute paths;
  entry names are clean relative paths; app bundle `Payload/DemoApp.app`; XML `Info.plist` parsed;
  CMS-wrapped XML provisioning profile parsed; 8 text entries scanned (1,230 bytes); 1 framework
  (`Demo.framework`), 0 plug-ins/appex extensions, 2 embedded Mach-O binary entries (401 bytes)
  inspected, 2 Mach-O magic verified, debug markers observed in `Frameworks/Demo.framework/Demo`
  (`.debug_info`, `.debug_line`).
- Adapter on `fixtures/ios-demo/release` (directory): 1/1 archive, **18 findings** — high 7
  (`NREA-IOS-001` ×2, `NREA-IOS-002` ×1, `NREA-IOS-004` ×1, `NREA-IOS-007` ×1, `NREA-IOS-008` ×1,
  `NREA-IOS-011` ×1), medium 7 (`NREA-IOS-005` ×1, `NREA-IOS-006` ×1, `NREA-IOS-009` ×1,
  `NREA-IOS-010` ×1, `NREA-IOS-012` ×1, `NREA-IOS-013` ×1, `NREA-IOS-021` ×1), info 4
  (`NREA-IOS-019` ×1, `NREA-IOS-020` ×3); exit code 1 at `--fail-on high`.
- Adapter on the single `.ipa`: 12 entries, **18 findings** with the same severity breakdown; exit
  code 1 at `--fail-on high`.
- Fixture self-tests: **6 passed** (`benchmarks/raw/ios-demo/fixture-test.txt`).
- Adapter tests: **20 passed** (`benchmarks/raw/ios-demo/adapter-test.txt`), covering classifiers,
  clean IPA, fixture findings/redaction, XML and binary plist parsing (including extended counts
  and data blobs), individual Info.plist/provisioning flag rules, hostile entry-name sanitization,
  archive size skip before hashing, entry limit truncation, per-entry size and total-byte budgets,
  plist size and text budgets, compression-ratio cap, corrupt/truncated/empty fail-closed behavior,
  ZIP64/multi-disk/central-directory limits, encrypted/unsupported entries, CRC-32 mismatch,
  duplicate names, malformed/missing plists and profiles, missing bundle, CLI exit codes, report
  path hygiene, directory/depth/archive-count bounds, and temp cleanup.
- Core `nrea scan` on `fixtures/ios-demo/release`: 1 file (4,046 bytes), **1 finding** — low 1
  (`NREA-INT-001` ×1, missing integrity manifest); exit code 0 at the default gate. The core scanner
  treats the `.ipa` as an opaque binary and reports nothing about its contents, which is why the
  adapter is needed.
- HTML dashboard generated by `nrea report` from that core scan:
  `benchmarks/results/ios-demo-dashboard.html`.
- Summary: `benchmarks/raw/ios-demo/summary.json` (labeled `MEASURED`).
- Path hygiene: the e2e script checked all 10 evidence files for local user-profile, drive-letter,
  temp and repo paths and found none. The e2e script creates no temp extraction tree; tests remove
  their temp directories and the e2e script verifies no `nrea-ios-test-*` temp directories remain.

## 4. Limitations

- **Not validated on real Xcode output.** All testing used the first-party synthetic fixture and
  synthetic test archives built by our own writer. Real Xcode/`xcodebuild` IPAs, `codesign`
  signatures, `_CodeSignature/CodeResources`, CMS/PKCS#7-signed provisioning profiles, App Store
  thinning/re-encryption, asset catalogs (`.car`), nibs/storyboards, Swift/ObjC runtime metadata and
  vendor ZIP quirks have not been tested. The ZIP parser requires entry data to end at or before the
  central directory offset; if a real archive places data differently it will fail closed with
  `NREA-IOS-018` rather than silently skip.
- **No Mach-O disassembly or bitcode analysis.** Mach-O binaries are only checked for magic bytes
  and a bounded search for `.debug_info` / `.debug_line` / `.symtab` marker strings in the first
  256 KiB. Sections, load commands, entitlements embedded in code signatures, bitcode, Swift
  metadata, Objective-C class lists, strings, obfuscation quality and native behavior are not
  inspected. The synthetic `DemoApp` and `Demo.framework/Demo` are placeholder bytes, not real
  Mach-O executables.
- **No code-signing or entitlement validation.** Code signatures, certificates, provisioning
  profile CMS signatures, App Store receipt validation, `application-identifier`/keychain access
  groups and other entitlement values are not verified or reported. Profile parsing extracts only
  the safe booleans/counts listed above; a syntactically valid plist is not proof that a profile is
  trustworthy.
- **No Swift/Objective-C decompilation or source reconstruction.** Source rules only match file
  names/extensions and bounded text patterns; they do not decompile binaries or recover source.
- **Conservative plist parsing.** The XML scanner is not a general XML parser (no namespaces,
  CDATA, external entities or full DTD handling); binary plist parsing covers standard objects with
  strict bounds. Unsupported or malformed plists produce `NREA-IOS-015`/`NREA-IOS-016` rather than a
  guess. `get-task-allow` is usually a provisioning-profile entitlement rather than an `Info.plist`
  key, but the adapter reports it in both places when present.
- **No IPA rewriting or hardening.** The adapter only reports findings; it does not strip,
  repackage, re-sign, thin or modify IPAs.
- **Heuristics, not proof.** Path rules can produce false positives (for example runtime-required
  `GoogleService-Info.plist`, hybrid apps shipping runtime `.js`, or third-party assets) and false
  negatives (files beyond size/entry budgets, compressed/encrypted/unsupported entries, duplicate
  entries, secrets inside binaries or asset catalogs, obfuscated or split secrets, nested archives,
  real Swift/ObjC strings not in text entries). Content checks are regex pattern checks, not entropy
  analysis or secret validation.
- **Bounded coverage.** Entries above limits and uninspected entries are recorded in counters,
  notes and `NREA-IOS-017`; the gate only fails on findings at/above `--fail-on`.
- **Core scanner unchanged.** `nrea scan` still treats `.ipa` as an opaque binary; run the adapter
  separately (see below).
- **No protection guarantee.** An IPA is client-side; removing source/symbols/secrets and debug
  flags is hygiene, not secrecy. Keep authoritative logic and secrets server-side.

Recommended iOS release hygiene: build with the Release configuration (no `get-task-allow=true`),
use App Store distribution provisioning (no `ProvisionedDevices`, valid non-expired profile), keep
`UIFileSharingEnabled=false` unless intentional, avoid `NSAllowsArbitraryLoads` and use narrow ATS
exceptions over HTTPS/TLS, do not ship `.dSYM` bundles or symbol files (upload dSYMs privately to
your crash reporting service such as Xcode Organizer/App Store Connect or a third-party crash
service), enable debug-symbol stripping in Release builds (Strip Debug Symbols During Copy / Strip
Linked Product) and strip debug markers from embedded frameworks, exclude `.env`, dev/staging
configs, sources, source maps and internal notes from Copy Bundle Resources, avoid embedding
secrets in the app bundle, and keep pricing/licensing/entitlement authority and secrets server-side.

## 5. Dependency and license

- Adapter: `integrations/ios/scan-ipa.mjs` uses only the Node.js (>= 22) standard library
  (`node:zlib`, `node:crypto`, `node:fs`). No npm dependency, no native module, no Xcode, codesign,
  ldid or Apple tool is required or bundled.
- The synthetic fixture `fixtures/ios-demo/` (including `build-ipa.mjs`, `ipa-src/`, the generated
  `nrea-ios-demo.ipa`) is first-party and invented for NREA; all "sensitive" values are synthetic
  placeholders (`DEMO_ONLY_NOT_A_REAL_SECRET_0000`, `DEMO_TEAM_ID_NOT_REAL`, synthetic names/IDs and
  a placeholder certificate blob). No personal paths, credentials, signing keys, certificates, real
  team IDs, device identifiers, or real app assets are included.
- The ZIP layout, XML/binary plist formats and Mach-O magic bytes were implemented from public
  format documentation; no third-party code is vendored, imported, or required. NREA itself is MIT.

## 6. Reproduction

From the repository root (Windows PowerShell):

```powershell
node fixtures/ios-demo/build-ipa.mjs
node --test fixtures/ios-demo/test-fixture.mjs
node --test integrations/ios/scan-ipa.test.mjs
node integrations/ios/scan-ipa.mjs fixtures/ios-demo/release --json benchmarks/raw/ios-demo/ipa-scan.json --fail-on high
node integrations/ios/scan-ipa.mjs fixtures/ios-demo/release/nrea-ios-demo.ipa --json benchmarks/raw/ios-demo/ipa-single-scan.json --fail-on high
powershell -ExecutionPolicy Bypass -File scripts/ios-e2e.ps1
```

The adapter commands exit `1` on the fixture because it contains high-severity findings. To run the
core scanner on the fixture release directory manually:

```powershell
target\release\nrea.exe scan fixtures/ios-demo/release --json benchmarks/raw/ios-demo/scan-fixture.json
target\release\nrea.exe report --input benchmarks/raw/ios-demo/scan-fixture.json --format html --output benchmarks/results/ios-demo-dashboard.html
```
