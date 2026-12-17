# Android APK release auditing (experimental)

> **Status: Experimental.** The optional Android adapter was tested on the first-party synthetic
> fixture `fixtures/android-demo/` (Node 24, no external dependencies) and on temporary synthetic
> ZIP/APK archives in its `node:test` suites. Development also covers AAPT2-compiled manifests with
> first-party framework stubs and D8 output packaged in an APK and a bundletool AAB. It does **not**
> establish a Gradle build, R8 optimization or device compatibility. The Rust core scanner is unchanged.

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
- unstripped native libraries (`.so` files with debug sections);
- DEX debug/source metadata retained in `classes*.dex`: `debug_info_item` line/local tables,
  `source_file_idx` source file names, absolute source/build paths left in the string table, and
  Kotlin metadata markers.

Everything inside an APK ships to every user. Client-side pricing, licensing, and entitlement checks
can be inspected and modified; authoritative decisions and secrets belong on a trusted server.

The Rust core scanner (`nrea scan`) walks directories and reads files. To it, an `.apk` file is an
opaque binary. This adapter bridges that gap without changing the core scanner.

## 2. What the adapter audits

`integrations/android/scan-apk.mjs` is an optional Node 22+ adapter using only the Node standard
library (`node:zlib` for raw DEFLATE inflation), with `integrations/android/scan-dex.mjs` as its
bounded DEX metadata parser:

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
7. Parses `classes*.dex` entries (basename `classes.dex`, `classes2.dex`, … including AAB
   `base/dex/classes*.dex`) with the bounded, metadata-only DEX inspector (see below), emits
   `NREA-DEX-001..005` findings, and records per-archive and per-file DEX counters, multi-dex
   information and Kotlin metadata markers.
8. Encrypted entries, unsupported compression methods, entries above the per-entry size or
   compression-ratio cap, entries beyond the total inspected byte budget, duplicate entry names,
   CRC-32/read errors, DEX files above the DEX caps and entries beyond `maxEntries` are counted and
   reported as uninspected/limited (`NREA-APK-011` + notes). Path rules still apply to listed
   entries; their contents are never claimed clean. Archives that cannot be parsed at all fail
   closed with `NREA-APK-009`.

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
  produces `NREA-APK-016`.

### AAB base manifest (development)

Run `node integrations/android/scan-apk.mjs app.aab --fail-on medium --json audit.json`.
The adapter selects exactly `base/manifest/AndroidManifest.xml`, never a root APK manifest,
and uses the existing manifest-first ZIP checks, CRC and byte limits. `protobuf-xml` means a
bounded subset of AAPT2 XmlNode: package, Android-namespaced application flags and directly
exported components. Missing flags remain null; no inferred platform defaults. Typed boolean
values must agree with literals. Unsupported references, conflicting values, ambiguous paths,
incomplete ZIP listings or parse failures produce `NREA-APK-016` rather than a clean verdict.
That finding is medium: the default high threshold alone does not gate incomplete coverage.

Limits: depth 32 below the root, 10,000 nodes, 100,000 decoded fields, 1,024 attributes per
element, 4,096 bytes per decoded string, 64 reported exports. Unknown fields may be skipped;
this is not a general protobuf or bundle validator. No splits, resource resolution or manifest
merging. Only explicit flags are assessed, not the effective policy on a particular device.

Reproduce from the repository root with Node, Python and a trusted AAPT2 on PATH:

```sh
node --test integrations/android/*.test.mjs fixtures/android-demo/test-fixture.mjs
python scripts/android-manifest-check.py
```

The script builds a tiny first-party framework stub defining only the five attribute IDs
used by the existing AXML reader. It links the same XML twice per configuration (ordinary
and `--proto-format`), placing only the latter manifest into a synthetic bundle ZIP. It
asserts parsed values, paths, exact rule sets and exit codes. [Results](../benchmarks/raw/android-demo/aapt2.json)
are manifest-level evidence only. Use `--aapt2` to select a local compiler.

### D8 and bundletool replay

From a trusted development checkout, run with Python, Node, Java, AAPT2 on PATH and local
compiler JARs. No `javap`, downloads, device, credentials or Gradle project are needed.

```sh
python scripts/android-dex-check.py --ecj "$ECJ_JAR" --bundletool "$BUNDLETOOL_JAR"
```

[MEASURED results and versions](../benchmarks/raw/android-demo/d8.json): Linux, ECJ 3.45.0
(target 17), Java 21.0.13.1, D8 3.3.28 from bundletool 1.18.3. The script also accepts
`--d8-jar` if D8 is separate, or omit `--ecj` for `javac --release 17` (alternate toolchains
NOT MEASURED). Rebuild from the first-party Java sources: this D8 version rejected the
committed Java 21 class files. Both variants use `D8 --debug --min-api 26` and the same
manifest with explicit false flags. Only the Java compiler debug flag changes.

| MEASURED fixture result | `-g` | `-g:none` |
|---|---:|---:|
| JVM self-test before D8 | 17/17 | 17/17 |
| DEX bytes | 6,884 | 6,192 |
| Methods with debug info / methods with code | 15/15 | 0/15 |
| Classes with source file / classes | 3/3 | 0/3 |
| Adapter exit at medium (APK and AAB) | 1 | 0 |

Each run adds the same DEX bytes to an unsigned AAPT2 APK and to a base module with
protobuf resources. The script runs `bundletool build-bundle` and `validate`, compares the
packaged bytes and checks manifest flags, coverage, paths, exit codes and exact rules in
both containers. Only `NREA-DEX-001` and `NREA-DEX-002` appear with `-g`; no findings
appear in this control with `-g:none`. A missing source name can make crash reports harder
to diagnose. Retain private diagnostics and test your own build before changing flags.

This is compiler metadata evidence, not an installable app, behavior on Android, or proof of
source secrecy. The framework stub adds only version code and minimum SDK attributes to the
manifest replay's definitions. No app signing or code shrinking. AgentRun / OpenAI Codex,
not Nexus work.

### DEX metadata parsing (classes*.dex)

`integrations/android/scan-dex.mjs` is a bounded, read-only DEX metadata inspector based on the
public Android DEX format documentation
(https://source.android.com/docs/core/runtime/dex-format, fetched 2026-12-16). It uses Node
stdlib only (`node:crypto` for SHA-1). It never disassembles bytecode, never decompiles, never
executes DEX code, and never writes anything to disk.

Checks performed on every `classes*.dex` entry within the archive budgets:

- **Container/header validation:** requires `dex\n0xx\0` magic, versions `035`, `037`, `038`, `039`
  or `040`, little-endian `endian_tag` `0x12345678` (reverse-endian fails closed), `header_size`
  `0x70`, `file_size` equal to the entry size, `data_size` 4-byte aligned and within bounds,
  optional link section bounds, non-zero `map_off` and a bounded map list (non-empty, at most 4,096
  entries, item offsets within bounds).
- **Integrity:** verifies the Adler-32 checksum and SHA-1 signature from the DEX header; a modified,
  truncated or corrupt DEX fails closed instead of being reported clean. DEX `041` container format
  (0x78-byte header, shared data, multiple logical files) is intentionally **unsupported** and
  fails closed.
- **Section tables:** bounds-checks `string_ids`, `type_ids`, `proto_ids`, `field_ids`,
  `method_ids` and `class_defs` (counts and byte ranges) and validates descriptor/type/proto/name
  indexes referenced by `type_id_item`, `proto_id_item`, `field_id_item` and `method_id_item`.
  `type_ids` and `proto_ids` above the format limit of 65,535 fail closed.
- **String table:** decodes `string_data_item` MUTF-8 strings bounded by per-string (4 KiB) and
  total (4 MiB) byte budgets and the 200,000 string count cap. Oversized strings are skipped and
  the scan is marked incomplete (`complete: false`, `limited_reasons`), never clean. Kotlin
  metadata marker detection (`kotlin.Metadata` / `Lkotlin/Metadata;`) runs during this same
  bounded string scan and uses the same cumulative budgets; it performs no extra buffer pass and
  no annotation payload decoding. While validating `type_ids`, string indexes referenced as type
  descriptors are marked so the scan can distinguish a marker in the string table from the
  `Lkotlin/Metadata;` descriptor being present in the type table (annotation type reference).
  Only fixed labels (`string:kotlin.Metadata`, `string:Lkotlin/Metadata;`, `type:Lkotlin/Metadata;`)
  and counts are reported; raw string values are never copied into evidence.
- **Class/code metadata:** walks `class_def_item` records (`source_file_idx`, `class_data_off`) and
  `class_data_item` encoded field/method lists within the method cap, validates `code_item` offsets
  and instruction bounds, and reads each method's `debug_info_off` pointer (validating the offset
  and the leading ULEB128 debug-info header byte) to count methods with debug info. It does not
  interpret debug state-machine opcodes or bytecode instructions.
- **Reported metadata:** counts of classes, methods, methods with code, methods with debug info,
  classes with `source_file_idx`, sanitized source file basenames (bounded list, truncated flag),
  absolute-path matches from the string table (full paths **never** reported; only redacted
  `<abs>/.../<basename>` labels), Kotlin metadata marker fields (`kotlin_metadata`,
  `kotlin_metadata_in_string_table`, `kotlin_metadata_in_type_table`,
  `kotlin_metadata_marker_count`, bounded `kotlin_metadata_markers` fixed labels), DEX
  version/checksum/signature/map-list counters, per-file `complete`/`limited_reasons`, and
  multi-dex information (`multi_dex`, `files_total`,
  per-file records, and a note when more than one `classes*.dex` entry is present).
- **Redaction and sanitization:** source file names are reduced to their basename, control
  characters are replaced with `?`, and length is bounded. Absolute source/build path patterns
  (Unix prefixes such as `/home`, `/Users`, `/root`, `/tmp`, `/var`, `/mnt`, `/opt`, `/workspace`,
  `/build`, `/usr`, `/etc`, `/private`, `/Volumes`; Windows drive-letter paths; UNC paths) are
  reported only as `<abs>/.../<basename>`. Matched secret values and full paths are never written
  to findings or reports.
- **Fail-closed coverage:** a DEX entry that cannot be read, exceeds `maxDexBytes`, exceeds the
  inspected byte budget, or exceeds `maxDexFiles` is counted in `files_uninspected` and produces
  `NREA-DEX-004`. Corrupt, truncated or unsupported DEX files are counted in `parse_errors` and
  also produce `NREA-DEX-004` (`high` for parse/unsupported/corrupt failures, `medium` when the
  scan was bounded and incomplete). A DEX entry that is encrypted/unsupported-compressed in the
  ZIP also fails closed. Bounded scans are never claimed clean.

DEX parsing remains metadata and string-table analysis only: it does not decompile, disassemble,
deobfuscate, verify Android runtime semantics, inspect `resources.arsc`, or rewrite DEX/APK files.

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
| `NREA-APK-011` | `medium` | Archive coverage limited: entry limit, duplicate names, encrypted, unsupported compression, ratio/size/total-byte limits, read/CRC errors, text extraction skips, DEX file-limit/uninspected DEX entries | Counter list |
| `NREA-APK-012` | `medium` | Unsafe raw entry path (traversal `..`, absolute `/`, drive `C:`, control chars, backslash, or over-length) | Sanitized label + size |
| `NREA-APK-013` | `medium` | Manifest `android:usesCleartextTraffic="true"` | Manifest path |
| `NREA-APK-014` | `medium` (advisory) | Manifest `android:allowBackup="true"` | Manifest path |
| `NREA-APK-015` | `medium` (advisory) | Manifest component (`activity`, `activity-alias`, `service`, `receiver`, `provider`) with `android:exported="true"` | Manifest path + `#type:name` |
| `NREA-APK-016` | `medium` | `AndroidManifest.xml` missing, unparseable, encrypted/uninspected, above `maxManifestBytes`, or skipped due to byte budget | Safe reason string |
| `NREA-APK-017` | `info` | Native `lib/<abi>/*.so` libraries present (count, ABIs, ELF magic, debug marker strings) | Archive metadata |
| `NREA-DEX-001` | `medium` for 1–4 methods with debug info; `high` for 5 or more | `classes*.dex` retains `debug_info_item` pointers on methods with code | Method/class/string counts |
| `NREA-DEX-002` | `medium` | `class_def_item` records carry `source_file_idx` | Sanitized source file basenames + count |
| `NREA-DEX-003` | `high` | DEX string table contains absolute source/build path pattern(s) | Redacted `<abs>/.../<basename>` examples + count |
| `NREA-DEX-004` | `high` for unparseable/unsupported/corrupt/uninspected DEX; `medium` for bounded/incomplete DEX scan | DEX metadata could not be inspected or scan was bounded (`complete: false`) | Safe reason / limited reasons |
| `NREA-DEX-005` | `low` (advisory) | Bounded DEX string/type-table scan observes a Kotlin metadata marker (`kotlin.Metadata` string or `Lkotlin/Metadata;` descriptor; type-table presence records the annotation type marker) | Fixed marker labels + matching string-table count + class/string counts; no raw strings, no decompilation |

`NREA-APK-010` exists only to prove bounded in-memory text extraction ran on the synthetic fixture.
It is informational and never fails the default gate. `NREA-DEX-005` is an advisory metadata
indicator, not proof of decompilability or a vulnerability: the adapter observes marker presence
within the bounded scan bounds only and never decodes Kotlin metadata payloads or bytecode. If the
DEX scan was bounded/incomplete, the finding evidence says it reflects observed markers only and
`NREA-DEX-004` (`medium`) reports the incomplete coverage.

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
  --max-dex-files <n>              default 32 classes*.dex entries per archive
  --max-dex-bytes <n>              default 67108864 (64 MiB per DEX entry)
  --max-dex-strings <n>            default 200000 string_ids entries per DEX
  --max-dex-types <n>              default 200000 type_ids entries (format limit 65535)
  --max-dex-classes <n>            default 100000 class_defs entries per DEX
  --max-dex-methods <n>            default 500000 method_ids / encoded methods per DEX
  --max-dex-string-bytes <n>       default 4096 bytes decoded per DEX string
  --max-dex-total-string-bytes <n> default 4194304 (4 MiB) decoded string bytes per DEX
  --max-dex-reported-items <n>     default 16 source names / redacted paths listed per DEX
```

Exit codes: `0` pass, `1` findings at or above `--fail-on`, `2` usage or IO error. The JSON report
is a NREA-style subset with `schema_version`, `tool`, `generated_utc`, `experimental: true`,
`root_label` (basename only), `target_kind` (`release-directory`, `apk-archive` or `aab-archive`),
`capabilities` (experimental adapter/DEX capability descriptions), `limits`, `archives_found`,
`archives_scanned`, `archives_truncated`, `archives` (path, bytes, SHA-256, entry counts and
counters, `manifest` record, `dex` record with `present`, `multi_dex`, file/parse/uninspected
counters, aggregated class/method/debug/source/path counts, `kotlin_metadata_files` and per-file
metadata records including bounded Kotlin marker fields, `native_libs` metadata, text counters,
optional `error`), `findings` (`id`,
`rule_id`, `title`, `severity`, `category`, `path`, `origin`, `evidence`, `remediation`), `summary`,
and `notes`. Archive and entry paths are relative labels; no absolute local paths are written.
DEX absolute paths are reported only in redacted `<abs>/.../<basename>` form.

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
| DEX entries parsed per archive | 32 | Extra `classes*.dex` entries uninspected; `files_truncated: true`, `NREA-DEX-004`, `NREA-APK-011`, note |
| Bytes per DEX entry | 64 MiB | DEX entry uninspected; `NREA-DEX-004` (`high`), `NREA-APK-011` |
| DEX string_ids / types / classes / methods | 200,000 / 200,000 (format cap 65,535 for type_ids and proto_ids) / 100,000 / 500,000 | DEX fails closed with `NREA-DEX-004` (`high`) |
| DEX string length | 4 KiB | Oversized string skipped; `strings_skipped_oversized`, `complete: false`, `NREA-DEX-004` (`medium`) |
| Total DEX string bytes | 4 MiB | Further strings skipped; `complete: false`, `NREA-DEX-004` (`medium`) |
| DEX reported source names / redacted paths | 16 each | Lists truncated with `*_truncated: true`; counts remain accurate |
| DEX map list entries | 4,096 | DEX fails closed with `NREA-DEX-004` (`high`) |

Additional safety properties:

- The adapter never writes extracted archive contents or DEX data to disk and never executes
  archive, DEX or app code.
- Inflation uses `zlib.inflateRawSync` with `maxOutputLength` tied to the declared uncompressed size
  after the size and ratio checks; CRC-32 is verified for every inspected entry.
- The DEX parser works on the in-memory entry buffer only, validates DEX Adler-32/SHA-1 integrity,
  and has explicit caps for file size, counts, string length/bytes, map entries and reported items.
- Entry paths are sanitized before reporting: backslashes become `/`, drive prefixes are stripped,
  control characters become `?`, `..`/`.` segments are dropped, and `:` becomes `_`.
- Findings never echo matched secret values or full DEX absolute paths; evidence contains only
  pattern labels, counts, sanitized source basenames and redacted `<abs>/.../<basename>` labels.
- All temp directories created by adapter tests are removed after use (asserted by tests); the e2e
  script creates no extraction temp tree and checks every evidence file for local
  user-profile/drive/temp/repo paths.

## 3. Measured fixture results (MEASURED)

All numbers below were measured on the first-party synthetic fixture on 2026-12-16 UTC; no real
Android SDK/Gradle build, real APK/AAB, emulator or device was involved. Raw evidence is under
`benchmarks/raw/android-demo/`.

- `fixtures/android-demo/release/nrea-android-demo.apk`: **5,830 bytes**, SHA-256
  `14d0f53c7dee23f3035e60563310660771b1a973b08bcbe3e02f36368a3d9d5b`; classic ZIP, 14 entries
  (5 stored, 9 deflated), 14/14 entries scanned, 0 uninspected, 0 read errors, every CRC-32 valid;
  deterministic rebuild reproduces identical bytes; no local absolute paths; entry names are clean
  relative paths; binary AXML manifest parsed; 9 text entries scanned (2,671 bytes); 1 native library
  (226 bytes, ELF magic, `.debug_info`/`.debug_line` markers).
- DEX metadata in the fixture: 2/2 `classes*.dex` entries parsed (`multi_dex: true`), 0 parse
  errors, both checksum- and signature-valid DEX 035 files — `classes.dex` (728 bytes, 11 map
  entries, 11 strings, 4 types, 2 classes, 3 methods with code, 3 methods with debug info, 2
  classes with `source_file_idx`, sanitized source names `LicenseGate.kt`/`PricingEngine.kt`, 1
  absolute build-path match redacted to `<abs>/.../PricingEngine.kt`, Kotlin metadata marker
  present) and `classes2.dex` (416 bytes, 10 map entries, 4 strings, 3 types, 1 class, 1 method
  with code, 0 debug-info methods, 0 source-file classes, 0 absolute paths — stripped clean).
  Aggregate DEX counters: classes 3, methods 4, methods with code 4, methods with debug info 3,
  source-file classes 2, absolute-path count 1, Kotlin metadata files 1 (marker
  `string:kotlin.Metadata` observed in the string table; `Lkotlin/Metadata;` not in the type table).
- Adapter on `fixtures/android-demo/release` (directory): 1/1 archive, **19 findings** — high 7
  (`NREA-APK-001` ×1, `NREA-APK-002` ×1, `NREA-APK-003` ×1, `NREA-APK-004` ×1, `NREA-APK-007` ×1,
  `NREA-APK-008` ×1, `NREA-DEX-003` ×1), medium 7 (`NREA-APK-005` ×1, `NREA-APK-006` ×1,
  `NREA-APK-013` ×1, `NREA-APK-014` ×1, `NREA-APK-015` ×1, `NREA-DEX-001` ×1, `NREA-DEX-002` ×1),
  low 1 (`NREA-DEX-005` ×1), info 4 (`NREA-APK-010` ×3, `NREA-APK-017` ×1); exit code 1 at
  `--fail-on high`. `classes2.dex` produced no findings.
- Adapter on the single `.apk`: 14 entries, **19 findings** with the same severity breakdown; exit
  code 1 at `--fail-on high`.
- Fixture self-tests: **8 passed** (`benchmarks/raw/android-demo/fixture-test.txt`), including DEX
  magic/header/Adler-32/SHA-1 verification and debug-vs-stripped DEX metadata checks.
- Adapter tests: **20 passed** (`benchmarks/raw/android-demo/adapter-test.txt`), covering
  classifiers, clean APK, fixture findings/redaction, hostile entry-name sanitization, archive size
  skip before hashing, entry limit truncation, per-entry size and total-byte budgets, text budgets,
  compression-ratio cap, corrupt/truncated/empty fail-closed behavior, ZIP64/multi-disk/central
  directory limits, encrypted/unsupported entries, CRC-32 mismatch, duplicate names, AXML and
  plain-text manifest parsing, malformed/missing manifest, CLI exit codes, report path hygiene,
  directory/depth/archive-count bounds, AAB target metadata, and temp cleanup.
- DEX tests: **16 passed** (`benchmarks/raw/android-demo/dex-test.txt`), covering DEX entry
  matching, debug/source/path metadata parsing, stripped DEX clean, Kotlin metadata marker
  detection present/absent/corrupt (string table, type table, bounded budgets and advisory
  finding), DEX 040 acceptance and 041 container fail-closed,
  corrupt/truncated/bad-magic/reverse-endian/checksum/signature failures, huge counts and
  out-of-bounds sections/offsets/items, parser caps and bounded limited reasons, source-name
  sanitization and absolute-path redaction (including dynamically constructed Windows paths),
  adapter findings/multi-dex/capabilities, stripped-only clean APK, adapter fail-closed variants,
  DEX size/file/string limits, report hygiene and CLI exit codes.
- Core `nrea scan` on `fixtures/android-demo/release`: 1 file (5,830 bytes), **1 finding** — low 1
  (`NREA-INT-001` ×1, missing integrity manifest); exit code 0 at the default gate. The core scanner
  treats the `.apk` as an opaque binary and reports nothing about its contents, which is why the
  adapter is needed.
- HTML dashboard generated by `nrea report` from that core scan:
  `benchmarks/results/android-demo-dashboard.html`.
- Summary: `benchmarks/raw/android-demo/summary.json` (labeled `MEASURED`), including DEX metadata
  counters, test pass counts, capability IDs and findings-by-rule counts.
- Path hygiene: the e2e script checked all 11 evidence files for local user-profile, drive-letter,
  temp and repo paths and found none. The e2e script creates no temp extraction tree; tests remove
  their temp directories.

## 4. Limitations

- **Not validated on full application builds.** The compiler replays above use a first-party fixture.
  Gradle-built apps, dynamic features, R8 output, multidex edge cases, resource obfuscation, APK alignment
  padding, signing blocks (APK Signing Block before the central directory), and vendor ZIP quirks
  have not been tested. The parser requires entry data to end at or before the central directory
  offset; if a real archive places data differently it will fail closed with `NREA-APK-009` rather
  than silently skip. DEX validation is strict (checksum/signature, header layout, 4-byte
  `data_size`, DEX 035–040 only); unusual or patched DEX files fail closed with `NREA-DEX-004`
  rather than being partially trusted.
- **DEX metadata/string scan only — no disassembly or decompilation.** The DEX parser reads
  headers, map list, section tables, string table entries (bounded MUTF-8), class definitions,
  class-data method lists and `code_item` debug-info pointers. It does not disassemble bytecode,
  interpret debug state-machine opcodes, decompile, deobfuscate, recover class/method names beyond
  what is needed for bounds, decode annotation payloads/Kotlin metadata, inspect `resources.arsc`,
  scan DEX strings for secrets (only absolute-path patterns), or verify runtime behavior.
  `NREA-DEX-001..003` and the `NREA-DEX-005` Kotlin metadata marker advisory are metadata exposure
  indicators observed within bounded scan bounds, not proof of decompilability, code quality or a
  vulnerability. Kotlin marker detection covers the string table and type descriptor table only;
  it does not parse annotation directories or Kotlin metadata protobuf payloads.
- **DEX remains analyzable; stripping is hygiene, not protection.** R8/ProGuard can reduce debug
  and source metadata (for example `-g:none`, and avoiding `-keepattributes SourceFile,
  LineNumberTable, LocalVariable*` unless crash retracing requires them), and build paths should
  be normalized in CI, but compiled DEX bytecode is still readable by tools and analysts. Stripping
  metadata does not make client logic secret; keep authoritative logic and secrets server-side.
  The adapter does not rewrite, strip, repackage or re-sign APKs/DEX files.
- **DEX 041 container format unsupported.** Version `041` (Android 16 experimental container
  format with a 0x78-byte header and shared data) fails closed with `NREA-DEX-004`; versions 035,
  037, 038, 039 and 040 are parsed as classic 0x70-byte-header little-endian DEX. Reverse-endian
  DEX also fails closed.
- **DEX multi-dex scope.** Each `classes*.dex` entry is parsed independently (up to `maxDexFiles`);
  cross-dex references and ordering are not resolved. `multi_dex`/`files_total` and a note report
  when more than one DEX is present, and per-file records are included up to the file cap.
- **No APK signing verification.** APK Signature Scheme v1/v2/v3/v4 signatures, certificates,
  Play App Signing lineage, and APK Signing Block contents are not verified or parsed.
- **Conservative manifest parsing.** AXML parsing covers only the string pool, resource map and
  start-element attributes listed above. It does not resolve resources, namespaces, intent filters,
  permissions, `networkSecurityConfig`, `minSdk`/`targetSdk`, or manifest merges; plain-text XML
  fallback is regex-based. Unsupported or malformed AXML produces `NREA-APK-016` rather than a
  guess.
- **No rewriting or hardening.** The adapter only reports findings; it does not strip, repackage,
  re-sign or modify APKs or DEX files.
- **Heuristics, not proof.** Path rules and DEX absolute-path patterns can produce false positives
  (for example runtime-required `google-services.json`, a non-source `.map`, third-party assets, or
  an ordinary string that resembles `/build/...`) and false negatives (files beyond size/entry
  budgets, compressed/encrypted/unsupported entries, duplicate entries, secrets inside DEX/`.so`/
  binary resources, obfuscated or split secrets, nested archives, absolute paths using other
  prefixes or split across strings). Content checks are regex pattern checks, not entropy analysis
  or secret validation. Source file names are sanitized basenames only.
- **Bounded coverage.** Entries above limits, uninspected entries and incomplete DEX scans are
  recorded in counters, notes and `NREA-APK-011` / `NREA-DEX-004`; the gate only fails on findings
  at/above `--fail-on`.
- **AAB support is metadata-only.** `.aab` files are ZIP-audited for path/text rules and their
  `base/dex/classes*.dex` entries are DEX-inspected. Only the base manifest is interpreted;
  feature-module manifests are not included in the reported flags.
- **Core scanner unchanged.** `nrea scan` still treats `.apk` as an opaque binary; run the adapter
  separately (see below).
- **No protection guarantee.** An APK is client-side; removing source/mappings/secrets/debug
  metadata and hardening flags is hygiene, not secrecy. Keep authoritative logic and secrets
  server-side.

Recommended Android release hygiene: build release variants with `android:debuggable="false"` and
`android:usesCleartextTraffic="false"`, choose `android:allowBackup` deliberately, restrict exported
components and validate their inputs/permissions, enable R8/ProGuard shrinking and obfuscation
(and do not ship `proguard/mapping.txt` — upload it privately to Play Console / crash reporting),
strip native `.so` libraries (`-s` / `strip`), remove `.env`, dev/staging configs, sources, source
maps and internal notes from `assets/`/`res/raw/`, avoid embedding secrets and absolute build paths
in the APK/DEX strings, and use Play App Signing / APK Signature Scheme v2+ for integrity. For
Java/Kotlin code, R8/ProGuard handles obfuscation and dead-code removal; `-g:none` in
`proguard-rules.pro` and avoiding `-keepattributes SourceFile,LineNumberTable,LocalVariable*` can
reduce DEX debug/source metadata, and the adapter can verify the resulting release DEX. Remember
that stripping metadata only removes convenience for analysts: DEX bytecode remains analyzable,
and NREA does not rewrite DEX or APK files.

## 5. Dependency and license

- Adapter: `integrations/android/scan-apk.mjs` and `integrations/android/scan-dex.mjs` use only the
  Node.js (>= 22) standard library (`node:zlib`, `node:crypto`, `node:fs`). No npm dependency, no
  native module, no Android SDK tool is required or bundled.
- The synthetic fixture `fixtures/android-demo/` (including `build-apk.mjs`, `apk-src/`, the
  generated `nrea-android-demo.apk` with its synthetic minimal DEX files) is first-party and
  invented for NREA; all "sensitive" values are synthetic placeholders
  (`DEMO_ONLY_NOT_A_REAL_SECRET_0000`) and the embedded build path
  (`/home/ci/build/nreademo/PricingEngine.kt`) is invented. No personal paths, credentials,
  signing keys, certificates, or real app assets are included.
- The ZIP layout, binary AXML chunk structure and DEX item layout were implemented from the public
  ZIP, Android resource format and DEX format documentation (DEX format page fetched 2026-12-16:
  https://source.android.com/docs/core/runtime/dex-format); no third-party code is vendored,
  imported, or required. NREA itself is MIT.

## 6. Reproduction

From the repository root (Windows PowerShell):

```powershell
node fixtures/android-demo/build-apk.mjs
node --test fixtures/android-demo/test-fixture.mjs
node --test integrations/android/scan-apk.test.mjs
node --test integrations/android/scan-dex.test.mjs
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
