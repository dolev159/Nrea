# Unreal Engine release auditing (experimental)

> **Status: Experimental.** The optional Unreal adapter was tested on the first-party synthetic
> fixture `fixtures/unreal-demo/` (Node 24, no external dependencies) and on temporary synthetic
> `.pak` archives and `.utoc`/`.ucas` containers in its `node:test` suite. It has **not** been run
> against a real Unreal Engine project, editor, runtime, a `.pak` produced by UnrealPak, or a
> `.utoc`/`.ucas` produced by Unreal Engine 5 / IoStore tooling. The Rust core scanner now also
> audits bounded `.pak` path/metadata entries (`NREA-PAK-001..007,009`); the standalone adapter
> adds bounded text content checks (`NREA-PAK-008/010`) and IoStore metadata.

## 1. Unreal packaging exposure model

A packaged Unreal Engine game is a directory tree (for example `Game/Binaries/Win64/Game.exe`,
`Game/Content/...`) plus one or more `.pak` archives and/or UE5 IoStore containers under
`Content/Paks/`. In older UE4/UE5 projects the `.pak` file is an archive, **not encryption,
signing, or DRM**: any user can list or extract it. Newer UE5 projects may use IoStore
(`.utoc` + `.ucas`) containers instead: the `.utoc` file describes the container (chunk size and
offset, compression format, whether chunks are encrypted) and the `.ucas` file holds the chunk
data. This adapter now inspects bounded `.utoc` header metadata, but it does **not** read,
extract, decompress, or decrypt `.ucas` chunk contents.

Common accidental exposures in Unreal releases:

- debug symbols (`.pdb`, `.debug`, `.sym`) and linker/source maps (`.map`);
- shipped C/C++ sources and headers (`.cpp`, `.cc`, `.cxx`, `.c`, `.h`, `.hpp`, `.inl`, …);
- build/import artifacts (`.lib`, `.exp`, `.obj`, `.pch`, `.ilk`, …);
- staging/development directories (`Intermediate/`, `Saved/`, `DerivedDataCache/`, `Build/`);
- editor/dev configuration (`Config/DefaultEditor*.ini`, `Config/*Dev*.ini`), `.env` files and
  the `.uproject` project descriptor (while `Config/DefaultGame.ini` and `Config/DefaultEngine.ini`
  are usually runtime configuration and are not flagged);
- internal developer notes (`docs/dev-notes.md`, `*-internal.md`, `internal/…`);
- accidental keys or credential-like assignments in text files;
- unencrypted shipped content containers (`.pak` archives and IoStore `.utoc`/`.ucas` containers):
  anything in them ships to every user.

Everything inside a `.pak` or an unencrypted IoStore container ships to every user. Client-side
pricing, licensing, and entitlement checks can be inspected and modified; authoritative decisions
and secrets belong on a trusted server.

The Rust core scanner (`nrea scan`) walks directories and reads files. It now audits
bounded Unreal `.pak` path/metadata and unencrypted/uncompressed text-like entries and `.utoc`
header/compression-method metadata (`NREA-PAK-001..010` and `NREA-IOSTORE-001..003`); compressed or
encrypted pak entries and `.ucas` chunk payloads remain opaque and the standalone Node adapter adds
IoStore `.ucas` presence checks.
## 2. What the adapter audits

`integrations/unreal/scan-unreal.mjs` is an optional Node 22+ adapter using only the Node standard
library, with the IoStore metadata inspector in `integrations/unreal/scan-iostore.mjs`:

1. Accepts a release directory (scans loose files, discovers `*.pak` archives and `*.utoc`
   containers bounded by recursion depth, skipping `.git` and symlinks) or a single `.pak`/`.utoc`
   file.
2. Audits loose files in the release tree with the same path and text rules as archive entries.
   `.pak`, `.utoc`, and `.ucas` files are not treated as loose text files.
3. Parses the `.pak` footer and index **in memory** (no extraction to disk): verifies the index
   SHA-1 against the footer, bounds every read, lists entries (bounded), sanitizes entry paths to
   forward-slash relative labels, and records archive metadata/counters.
4. Applies path rules to every audited `.pak` entry (reported as
   `<relative-pak-path>!<entry>`, for example
   `Content/Paks/Game-Windows.pak!Source/Game/Pricing.cpp`).
5. For uncompressed, unencrypted, text-like `.pak` entries within the size/budget limits, reads the
   entry bytes in memory and scans for credential patterns and the synthetic fixture marker. Matched
   secret values are redacted; only pattern labels are reported.
6. Compressed or encrypted `.pak` entries are **not** decompressed or decrypted. They are counted in
   `entries_compressed` / `entries_encrypted` / `entries_uninspected` and reported in a note
   (`contents were not inspected (path rules only)`); path rules still apply. The report never
   claims such entries are clean.
7. For each IoStore `.utoc` container (discovered bounded, or supplied as a single `.utoc` target),
   reads **only** the 144-byte `.utoc` header and the bounded compression method-name table:
   magic (`-==--==--==--==-`), version, header size, chunk count, compression block count/size,
   compression method names, directory index size, partition count/size, container ID, encryption
   key GUID, container flags (compressed/encrypted/signed/indexed/on-demand/patch), and encryption
   method for versions >= 10. It never parses chunk IDs, chunk offsets, chunk payloads, chunk metas,
   directory index entries, or `.ucas` bytes; it never extracts or decrypts anything. It checks
   whether the paired `.ucas` file exists (and records its size) and emits a note when it is
   missing.

### Supported `.pak` formats and fail-closed behavior

Pak layouts are little-endian and follow the public Unreal Engine pak format (footer magic
`0x5A6F12E1`):

| Version / layout | Footer | Notes |
|---|---|---|
| 8A (UE 4.22) | 189 bytes: GUID(16), encrypted-index flag(1), magic(4), version(4), index offset(8), index size(8), index SHA-1(20), 4 × 32-byte compression names | 8-bit compression index in entries |
| 8B (UE 4.23–4.24) | 221 bytes: same header + 5 × 32-byte compression names | 32-bit compression index; fixture uses this layout |
| 9 (UE 4.25) | 222 bytes: 8B footer + 1-byte frozen-index flag after the hash | Non-frozen indexes parsed; `frozen=true` is rejected |
| 10 / 11 (UE 4.26–5.x) | 221-byte footer; index header carries path-hash/full-directory-index references and encoded entries | Full directory index SHA-1 is verified; deleted sentinel entries are skipped |

The adapter is **fail-closed** for archives it cannot audit. Unsupported versions (legacy 1–7
footers or newer versions), frozen version-9 indexes, encrypted indexes, magic not found, truncated
or corrupt archives, index SHA-1 mismatch, full-directory-index SHA-1 mismatch, index/FDI sizes
above `maxIndexBytes`, index strings above `maxPathLength`, out-of-range index/FDI offsets, and
archives above `maxArchiveBytes` all produce:

- an archive `error` string and a note in `notes`;
- a `NREA-PAK-009` finding with severity `high` (so the default `--fail-on high` gate exits `1`);
- zero audited entries (never a silent clean result).

`sha256` is `null` when an archive is skipped for size before hashing.

### Supported IoStore `.utoc` header subset and fail-closed behavior

IoStore metadata parsing is little-endian and follows the public Unreal Engine Zen Loader
description (`.utoc` describes the container, `.ucas` holds data) and public IoStore format
descriptions. Supported `.utoc` header versions are **1 through 11**, all with the documented
144-byte TOC header. Version-specific fields are applied conservatively:

- Versions < 3: partition count is treated as 1; partition size is not used.
- Versions < 4: perfect-hash seed count is not read as a section; versions < 5: perfect-hash
  overflow count is not read as a section.
- Versions < 10: encryption method is inferred from the `Encrypted` container flag (AES when set,
  none otherwise), matching the pre-`ContainerEncryptionMethod` format.
- Versions >= 10: the header encryption method byte must be `0` (none) or `1` (AES). Value `2`
  (AES-CTR) and unknown values are rejected as unsupported.
- Compression method-name table is located only after validating every preceding table size and
  file offset; names are sanitized to printable `[A-Za-z0-9 _+-]` characters (other bytes become
  `_`) and capped at 128 characters.
- Encryption status is reported as `unencrypted` (Encrypted flag clear and method none),
  `encrypted` (Encrypted flag set and method AES), or `unknown` when the header flags and
  encryption method are inconsistent; `unknown` is reported honestly as an informational
  `NREA-IOSTORE-002` and the contents are never claimed clean.

The IoStore inspector is **fail-closed** for containers it cannot audit. Unsupported header
versions (0, 12+), wrong magic, header size not 144, compression block entry size not 12, chunk
count above `maxChunks`, compression block count above `maxCompressionBlocks`, method-name table
above `maxIostoreReadBytes`, out-of-range/truncated sections, directory index size larger than the
file, invalid compression block size, partition count 0 or above 64, unsupported encryption methods
(including AES-CTR), files above `maxIostoreBytes`, and unreadable/IO errors all produce:

- a container `error` string and a note in `notes`;
- a `NREA-IOSTORE-003` finding with severity `high` (so the default `--fail-on high` gate exits `1`);
- no encryption/content claim for that container (never a silent clean result).

`sha256` is `null` when a container is skipped for size before hashing. A missing paired `.ucas`
file is reported as a note (`paired .ucas not found`) and `ucas_present: false`; it is not treated as
a silent clean result. When `partition_count > 1`, a note records that only the primary `.ucas`
presence was checked.

### Rules

| Rule | Severity | Trigger | Evidence |
|---|---|---|---|
| `NREA-PAK-001` | `high` for `.pdb`; `medium` for `.debug`, `.dbg`, `.sym` | Debug symbol file (loose or in `.pak`) | Entry size |
| `NREA-PAK-002` | `medium` | `.map` file (linker map or source map) | Entry size |
| `NREA-PAK-003` | `high` | C/C++ source or header: `.cpp`, `.cc`, `.cxx`, `.c`, `.h`, `.hpp`, `.hh`, `.hxx`, `.inl`, `.ipp` | Entry size |
| `NREA-PAK-004` | `high` | Build/import artifact: `.lib`, `.exp`, `.obj`, `.ilk`, `.iobj`, `.ipdb`, `.pch` | Entry size |
| `NREA-PAK-005` | `high` under `Intermediate/`, `Saved/`, `DerivedDataCache/`; `medium` under `Build/` | Path segment matches a staging/build directory | Matched directory category |
| `NREA-PAK-006` | `high` for `.env`/`*.env`/`.env.*`; `medium` for `Config/DefaultEditor*.ini`, `Config/*Dev*.ini` (excluding `DefaultDevice*.ini`), and `.uproject` | Dev/editor configuration or project descriptor | Policy kind |
| `NREA-PAK-007` | `medium` | `dev-notes.md`, `design-notes.md`, `*-internal.md`, `*.internal.md`, or anything under `internal/` | Entry size |
| `NREA-PAK-008` | `critical` for PEM private-key header or cloud access-key pattern; `high` for secret-like assignment | Bounded text extraction matches a credential pattern | Pattern label only; value redacted |
| `NREA-PAK-009` | `high` | Archive could not be audited (unsupported/corrupt/encrypted index/size/index limits/IO) | Safe reason string (no local paths) |
| `NREA-PAK-010` | `info` | Bounded text extraction finds synthetic placeholder `DEMO_ONLY_NOT_A_REAL_SECRET_####` | Fixture-verification only; not a credential |
| `NREA-IOSTORE-001` | `medium` | Parsed `.utoc` container is unencrypted (Encrypted flag not set, method none) | Version, chunk/block counts, compression methods, no decryption key needed; contents not extracted |
| `NREA-IOSTORE-002` | `info` | Parsed `.utoc` container is encrypted, or encryption status is unknown/inconsistent | Version, counts, methods, encryption method; contents not decrypted or inspected |
| `NREA-IOSTORE-003` | `high` | IoStore container could not be audited (unsupported version/AES-CTR/header/limits/corrupt/truncated/size/IO) | Safe reason string (no local paths) |

`NREA-PAK-010` exists only to prove bounded text extraction ran on the synthetic fixture. It is
informational and never fails the default gate. `NREA-IOSTORE-001` is an advisory at `medium`, so
the default `--fail-on high` gate does not fail on an unencrypted container alone; use
`--fail-on medium` to gate on it. `NREA-IOSTORE-002` is informational and never fails the default
gate; `NREA-IOSTORE-003` is `high` and fails the default gate.

### CLI and report

```text
node integrations/unreal/scan-unreal.mjs <release-dir|archive.pak|container.utoc> [options]

  --json <file>                  Write the JSON report to this path
  --fail-on <level>              info | low | medium | high | critical | none (default: high)
  --max-archives <n>             default 16
  --max-containers <n>           default 16 (.utoc containers)
  --max-search-depth <n>         default 6
  --max-entries <n>              default 50000
  --max-dir-files <n>            default 5000
  --max-text-files <n>           default 200
  --max-text-bytes <n>           default 262144 (256 KiB per entry/file)
  --max-total-text-bytes <n>     default 2097152 (2 MiB per archive / loose tree)
  --max-archive-bytes <n>        default 268435456 (256 MiB; larger archives skipped before hashing)
  --max-index-bytes <n>          default 33554432 (32 MiB; bounds index and FDI reads)
  --max-path-length <n>          default 512 characters per index string
  --max-iostore-bytes <n>        default 536870912 (512 MiB; larger .utoc skipped before hashing)
  --max-iostore-read-bytes <n>   default 16777216 (16 MiB; bounds IoStore header/index metadata reads)
  --max-chunks <n>               default 200000 IoStore chunks
  --max-compression-blocks <n>   default 2000000 IoStore compression blocks
```

Exit codes: `0` pass, `1` findings at or above `--fail-on`, `2` usage or IO error. The JSON report
is a NREA-style subset with `schema_version`, `tool` (version `0.2.0`), `generated_utc`,
`experimental: true`, `root_label` (basename only), `target_kind` (`release-directory`,
`pak-archive`, or `iostore-container`), `limits`, `files` (loose-file counts and text counters),
`archives_found`, `archives_scanned`, `archives_truncated`, `archives` (size, SHA-256, pak
version/layout, sanitized mount point, entry counts, compressed/encrypted/uninspected/read-error
counters, text counters, optional `error`), `containers_found`, `containers_scanned`,
`containers_truncated`, `containers` (path, size, SHA-256, `.utoc` version/header size, container
ID, encryption key GUID, raw flags and decoded flag booleans, encryption method/status, chunk count,
compression block count/size, sanitized compression methods, directory index bytes, partition
count/size, paired `.ucas` path/presence/size, optional `error`), `findings` (`id`, `rule_id`,
`title`, `severity`, `category`, `path`, `origin`, `evidence`, `remediation`), `summary`, and
`notes`. Archive, container, and file paths are relative to the target; no absolute local paths are
written.

### Bounds and limits

| Limit | Default | Behavior when reached |
|---|---|---|
| Archives scanned | 16 | Extra archives skipped; `archives_truncated: true` and a note |
| IoStore containers scanned | 16 | Extra containers skipped; `containers_truncated: true` and a note |
| Directory recursion depth | 6 | Deeper files/`*.pak`/`*.utoc` are not discovered |
| File entries audited per archive | 50,000 | Extra entries skipped; `entries_truncated: true` and a note |
| Loose files audited | 5,000 | Extra files skipped; `files_truncated: true` and a note |
| Archive file size | 268,435,456 (256 MiB) | Skipped before hashing; archive `error`, `NREA-PAK-009`, note |
| Pak index / FDI bytes read | 33,554,432 (32 MiB) | Archive `error` + `NREA-PAK-009` (fail-closed) |
| Index string length | 512 chars | Archive `error` + `NREA-PAK-009` (fail-closed) |
| IoStore container file size | 536,870,912 (512 MiB) | Skipped before hashing; container `error`, `NREA-IOSTORE-003`, note |
| IoStore metadata bytes read | 16,777,216 (16 MiB) | Container `error` + `NREA-IOSTORE-003` (fail-closed); the parser actually reads only the 144-byte header plus the bounded method-name table |
| IoStore chunk count | 200,000 | Container `error` + `NREA-IOSTORE-003` (fail-closed) |
| IoStore compression blocks | 2,000,000 | Container `error` + `NREA-IOSTORE-003` (fail-closed) |
| IoStore compression methods / name length | 64 methods / 128 chars (fixed) | Container `error` + `NREA-IOSTORE-003` (fail-closed) |
| IoStore partitions | 64 (fixed) | Container `error` + `NREA-IOSTORE-003` (fail-closed) |
| Text entries/files scanned | 200 | Extra text entries counted in `skipped_file_budget` |
| Bytes per text entry/file | 262,144 | Larger entries counted in `skipped_size_limit` |
| Total text bytes | 2,097,152 | Further entries counted in `skipped_byte_budget` |
| Read error | — | Counted in `skipped_read_error` / `entries_read_errors`, with notes |

Additional safety properties:

- The adapter never writes extracted archive or container contents to disk and never executes
  archive, container, or game code.
- The IoStore inspector never reads `.ucas` chunk bytes, never decrypts or decompresses, and never
  rewrites containers. It reads only the bounded `.utoc` header and method-name table.
- All numeric fields read from a `.pak` or `.utoc` are bounds-checked; 64-bit values above
  `Number.MAX_SAFE_INTEGER` are rejected as malformed, and every computed section offset is checked
  against the file size before reading.
- Entry paths and compression method names are sanitized before reporting: backslashes become `/`
  (entry paths) or `_` (method names), drive prefixes are stripped, control characters become `?`
  or `_`, `..`/`.` segments are dropped, and `:` becomes `_`. Method names are restricted to
  `[A-Za-z0-9 _+-]`.
- Findings never echo matched secret values; evidence contains only pattern labels and counts.
- All temp directories created by adapter tests are removed after use (asserted by a test); the e2e
  script checks every evidence file for local user-profile/drive/temp/repo paths.

## 3. Measured fixture results (MEASURED)

All numbers below were measured on the first-party synthetic fixture on 2026-12-16 UTC; no real
Unreal project, editor, runtime, UnrealPak binary, or Unreal Engine 5 IoStore writer was involved.
Raw evidence is under `benchmarks/raw/unreal-demo/`.

- `fixtures/unreal-demo/release/Game/Content/Paks/Game-Windows.pak`: **3,042 bytes**, SHA-256
  `5d46c3fbd68b937dcd25424fa0600b7aa05955f57d6b372b8a2ebe9dac9a13bf`; pak version 8 (8B layout),
  8 entries, uncompressed/unencrypted, deterministic rebuild reproduces identical bytes; no local
  absolute paths; entry names are clean relative paths.
- `fixtures/unreal-demo/release/Game/Content/Paks/Game-Windows.utoc`: **520 bytes**, SHA-256
  `d61bef2d262a99f04429b71f4c4a555a795f81d65be4f90344be98af15785eff`; synthetic IoStore header
  version 8, 144-byte header, 4 chunks, 4 compression blocks, 65,536-byte compression block size,
  compression method `Oodle`, `encryption_status: unencrypted`, `partition_count: 1`, deterministic
  rebuild reproduces identical bytes; no local absolute paths.
- `fixtures/unreal-demo/release/Game/Content/Paks/Game-Windows.ucas`: **116 bytes**, SHA-256
  `597a81ba297717e64743dd86881cb105bbcc40ebdd0fd7a2067d0af0f3bbbfcd`; synthetic chunk bytes only
  (never extracted or inspected by the adapter); deterministic rebuild reproduces identical bytes;
  no local absolute paths.
- Adapter on `fixtures/unreal-demo/release/Game`: 1 archive (8/8 entries scanned, 6 text entries,
  1,498 text bytes), 1 IoStore container (metadata only, paired `.ucas` present), 11 loose files,
  **20 findings** — high 9 (`NREA-PAK-001` ×2, `NREA-PAK-003` ×2, `NREA-PAK-004` ×1,
  `NREA-PAK-005` ×2, `NREA-PAK-006` ×2), medium 6 (`NREA-PAK-006` ×3, `NREA-PAK-007` ×2,
  `NREA-IOSTORE-001` ×1), info 5 (`NREA-PAK-010` ×5); exit code 1 at `--fail-on high`.
- Adapter on the single `.pak`: 8 entries, **7 findings** — high 3 (`NREA-PAK-001` ×1,
  `NREA-PAK-003` ×1, `NREA-PAK-006` ×1), medium 2 (`NREA-PAK-006` ×1, `NREA-PAK-007` ×1), info 2
  (`NREA-PAK-010` ×2); exit code 1 at `--fail-on high`.
- Adapter on the single `.utoc`: 1 container, **1 finding** — medium 1 (`NREA-IOSTORE-001` ×1);
  exit code 0 at `--fail-on high` (exit code 1 at `--fail-on medium`).
- Fixture self-tests: **7 passed** (`benchmarks/raw/unreal-demo/fixture-test.txt`), including
  committed `.pak` and `.utoc`/`.ucas` parsing, path hygiene, deterministic rebuild, and fixture
  findings.
- Adapter tests: **19 passed** (`benchmarks/raw/unreal-demo/adapter-test.txt`), covering pak
  classifiers/fixture findings/single-pak label/clean pak/hostile entry names/secret redaction/size
  skip/entry cap/corrupt-truncated-unsupported-encrypted-index-frozen-index fail-closed/layout
  variants 8A/9/10/11/encrypted-compressed uninspected entries/index-path limits/CLI exit codes/
  directory-archive-depth bounds/report path hygiene/temp cleanup, plus IoStore single-container
  parsing and CLI gates, encrypted-marked and unknown-status informational handling, corrupt/
  truncated/unsupported fail-closed cases (including version 0/12, bad magic/header/block sizes,
  truncated method table, huge directory index, AES-CTR, unknown method, partition errors),
  size/read/chunk/block/container bounds, missing `.ucas` note, multi-partition note, hostile
  compression method-name sanitization, and report path hygiene.
- Core `nrea scan` on `fixtures/unreal-demo/release/Game`: 14 files (5,525 bytes), **13 findings** -
  high 5 (`NREA-CFG-001` x1, `NREA-SRC-001` x1, `NREA-PAK-001` x1, `NREA-PAK-003` x1, `NREA-PAK-006` x1),
  medium 5 (`NREA-DBG-001` x1, `NREA-DOC-001` x1, `NREA-PAK-006` x1, `NREA-PAK-007` x1, `NREA-IOSTORE-001` x1),
  low 1 (`NREA-INT-001` x1), info 2 (`NREA-PAK-010` x2); exit code 1 at the default policy gate.
  Capabilities include `unreal-pak-auditing` and `unreal-iostore-auditing`; compressed/encrypted
  pak entries and `.ucas` chunk payloads remain opaque.
- HTML dashboard generated by `nrea report` from the fixture-tree scan:
  `benchmarks/results/unreal-demo-dashboard.html`.
- Summary: `benchmarks/raw/unreal-demo/summary.json` (labeled `MEASURED`).
- Path hygiene: the e2e script checked all 12 evidence files for local user-profile, drive-letter,
  temp and repo paths and found none. The e2e script creates no temp extraction tree; tests remove
  their temp directories.

## 4. Limitations

- **Not validated on real Unreal output.** All testing used the first-party synthetic fixture and
  synthetic test archives/containers built by our own writer. Real UnrealPak/IoStore variations,
  platform quirks, signed pak trailers, UE5-only index variants, real `.utoc` compression-name
  tables, real directory index layouts, and real `.ucas` chunk data have not been tested.
- **IoStore metadata only.** The adapter reads only the `.utoc` header and compression method-name
  table. It does not parse chunk IDs, chunk offsets/lengths, compression block contents, chunk metas,
  directory indexes, container headers, or asset names; it does not list packages, scan chunk
  content, extract files, decompress, or decrypt. Unencrypted IoStore content could contain secrets
  or source that this metadata-only inspector will not see. Version 12
  (`EncryptedTocSections`) and AES-CTR layouts are unsupported and fail closed
  (`NREA-IOSTORE-003`). Only the primary paired `.ucas` presence is checked; additional partition
  files are not verified.
- **No encryption/signing support.** Encrypted pak indexes and encrypted or compressed pak entries
  are not decrypted or decompressed; the index-encrypted case fails closed with `NREA-PAK-009`, and
  encrypted/compressed entries are reported as uninspected with path rules only. IoStore encrypted
  containers are reported as informational (`NREA-IOSTORE-002`) without decryption. Pak signing
  (`.sig` / RSA signatures) and IoStore signing flags are not verified.
- **No rewriting.** The adapter only reads and reports; it never modifies, repacks, or rewrites
  `.pak`, `.utoc`, or `.ucas` files.
- **No binary/asset analysis.** `.uasset`, `.umap`, `.exe`, Blueprints, C++ IL/code, shaders, and
  obfuscation are not inspected or rewritten; the adapter only lists pak entries, scans bounded
  text-like pak entries, and reads bounded IoStore header metadata.
- **Heuristics, not proof.** Path rules can produce false positives (for example a third-party
  header or a non-source `.map` file) and false negatives (files beyond size/entry budgets,
  obfuscated or split secrets, nested archives, non-text content). Content checks are regex
  pattern checks, not entropy analysis or secret validation. An unencrypted container advisory does
  not prove the container holds sensitive content; encryption status unknown is reported honestly
  rather than assumed clean.
- **Bounded coverage.** Entries/files above limits, compressed/encrypted pak entries, deleted
  entries, and IoStore chunk contents are not inspected; the report records counters and notes, and
  the gate only fails on findings at/above `--fail-on`.
- **Core scanner scope.** `nrea scan` audits bounded `.pak` path/metadata entries and bounded
  unencrypted/uncompressed text-like entries (`NREA-PAK-001..010`) plus `.utoc` header metadata
  (`NREA-IOSTORE-001..003`); compressed/encrypted pak entries and `.ucas` chunks are not extracted
  or decrypted. Generic `.pak` files without Unreal footer magic stay opaque binaries.
- **No protection guarantee.** Unreal client binaries, paks, and IoStore containers are client-side;
  shipping without debug symbols/source and with encrypted containers is hygiene, not secrecy. Keep
  authoritative logic and secrets server-side.

Recommended release hygiene: package with UnrealPak/Project Launcher from a clean staging
directory; ship `Shipping` builds without `.pdb`/`.debug`/`.map`/`.lib`/`.exp`/`.pch`; exclude
`Intermediate/`, `Saved/`, `DerivedDataCache/`, `Build/`, `.uproject`, `.env`, editor/dev configs,
sources, headers and internal docs; enable pak signing/encryption and IoStore container
encryption/signing where appropriate while remembering the key ships to clients; keep real secrets
off the client.

## 5. Dependency and license

- Adapter: `integrations/unreal/scan-unreal.mjs` and `integrations/unreal/scan-iostore.mjs` use
  only the Node.js (>= 22) standard library. No npm dependency, no native module, no external Unreal
  tool is required or bundled.
- The synthetic fixture `fixtures/unreal-demo/` (including `build-pak.mjs`, `pak-src/`, the
  generated `Game-Windows.pak`, `Game-Windows.utoc`, `Game-Windows.ucas`, and the release tree) is
  first-party and invented for NREA; all "sensitive" values are synthetic placeholders
  (`DEMO_ONLY_NOT_A_REAL_SECRET_0000`). No personal paths, credentials, or real game assets are
  included.
- The `.pak` layout was implemented from the public Unreal Engine pak format description and
  cross-checked against the format tables of open-source Unreal pak tooling for layout reference
  only; no third-party code is vendored, imported, or required.
- The `.utoc` header subset was implemented from the public Epic Games "Zen Loader in Unreal Engine"
  documentation (https://dev.epicgames.com/documentation/unreal-engine/zen-loader-in-unreal-engine)
  and public IoStore format descriptions (CUE4Parse format reference files: `FIoStoreTocHeader`,
  `FIoStoreTocResource`, `FIoStoreTocCompressedBlockEntry`, `FIoChunkId`, `FIoOffsetAndLength`,
  `FIoStoreEncryptionIV`, used for field layout/version reference only). No third-party code is
  vendored, copied, imported, or required. NREA itself is MIT.

## 6. Reproduction

From the repository root (Windows PowerShell):

```powershell
node fixtures/unreal-demo/build-pak.mjs
node --test fixtures/unreal-demo/test-fixture.mjs
node --test integrations/unreal/scan-unreal.test.mjs
node integrations/unreal/scan-unreal.mjs fixtures/unreal-demo/release/Game --json benchmarks/raw/unreal-demo/pak-scan.json --fail-on high
node integrations/unreal/scan-unreal.mjs fixtures/unreal-demo/release/Game/Content/Paks/Game-Windows.pak --json benchmarks/raw/unreal-demo/pak-single-scan.json --fail-on high
node integrations/unreal/scan-unreal.mjs fixtures/unreal-demo/release/Game/Content/Paks/Game-Windows.utoc --json benchmarks/raw/unreal-demo/utoc-scan.json --fail-on high
powershell -ExecutionPolicy Bypass -File scripts/unreal-e2e.ps1
```

The adapter commands exit `1` on the fixture release tree and single `.pak` because they contain
high-severity findings; the single `.utoc` command exits `0` at `--fail-on high` because its only
finding (`NREA-IOSTORE-001`) is `medium`. To run the core scanner on the fixture release tree
manually:

```powershell
target\release\nrea.exe scan fixtures/unreal-demo/release/Game --json benchmarks/raw/unreal-demo/scan-fixture.json
target\release\nrea.exe report --input benchmarks/raw/unreal-demo/scan-fixture.json --format html --output benchmarks/results/unreal-demo-dashboard.html
```
