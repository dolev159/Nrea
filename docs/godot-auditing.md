# Godot release auditing (PCK)

Status: **Supported** for read-only standalone Godot PCK release auditing
(pack format versions 1, 2, and 4, verified with the first-party synthetic
fixtures in `fixtures/godot-demo/` and a measured real Godot 4.7.2 format 4
export; no Godot runtime is required for the synthetic fixtures or tests).
**Unsupported** for PCK decryption, extraction, disassembly, repacking or
rewriting, embedded PCK sections inside exported executables, sparse bundles,
delta patch reconstruction, and PCK format version 3 or unknown future
versions. NREA reads header/directory metadata and bounded text-entry byte
ranges only; it reports exposures and adds integrity evidence and never
extracts, decrypts, or rewrites PCK contents.

This document describes what `nrea scan` audits in Godot releases, the exact
parser bounds and fail-closed behavior, the findings, the measured fixture
results, the honest limitations, and how to rebuild a Godot export to clear
PCK findings.

Parser bounds and fail-closed behavior (verified by
`crates/nrea-scan/src/godot.rs` unit tests and
`crates/nrea-cli/tests/godot_audit.rs`): archive file size up to 64 MiB before
opening/parsing the directory, up to 10,000 entries, entry path length up to
4,096 bytes, 4 MiB inspected per entry, 32 MiB total inspected per archive,
and sanitized/duplicate-safe entry names. A corrupt, empty, truncated or
oversized archive, unsupported format version or flags, encrypted directory,
sparse bundle, encrypted/delta entries, duplicate/unsafe-path entries, a
directory entry data range outside the file, or (format 4) entry ranges
overlapping each other, the header, or the directory region marks the scan
**incomplete** (`completeness.complete=false` plus a limitation/note and
capability detail) — never silently clean.

## PCK format reference and supported versions

NREA's parser follows the Godot engine source (`core/io/file_access_pack.cpp`,
`core/io/file_access_pack.h`, `core/io/pck_packer.cpp`, and
`editor/export/editor_export_platform.cpp`):

- **Magic**: `GDPC` (`0x43504447` little-endian bytes `47 44 50 43`).
- **Format version 1** (Godot 3.x): header `magic`, `version=1`, `ver_major`,
  `ver_minor`, `ver_patch`, 16 reserved `u32` values (64 bytes), `file_count`.
  Each directory entry is `path_len (u32)`, `path` bytes, `offset (u64)`,
  `size (u64)`, `md5 (16 bytes)`; offsets are absolute from the start of the
  standalone PCK file. There is no per-entry flags field.
- **Format version 2** (Godot 4.x releases using pack format 2, verified
  against Godot 4.3/4.4 source): header `magic`, `version=2`,
  `ver_major`, `ver_minor`, `ver_patch`, `pack_flags (u32)`,
  `file_base (u64)`, 16 reserved `u32` values (64 bytes), `file_count`. Each
  directory entry is `path_len (u32)`, `path` bytes, `offset (u64)`,
  `size (u64)`, `md5 (16 bytes)`, `flags (u32)`. Entry offsets are relative to
  `file_base`; `pack_flags` bit 0 (`PACK_DIR_ENCRYPTED`) marks an encrypted
  directory and bit 1 (`PACK_REL_FILEBASE`) makes `file_base` relative to the
  PCK start (identical to absolute for a standalone PCK starting at offset 0).
  Entry flags bit 0 is `PACK_FILE_ENCRYPTED` and bit 1 is `PACK_FILE_REMOVAL`
  (Godot 4.4).
- **Format version 4** (Godot 4.7+; measured with a real Godot 4.7.2 export):
  fixed 104-byte header `magic`, `version=4`, `ver_major`, `ver_minor`,
  `ver_patch`, `pack_flags (u32)`, `file_base (u64)`, `dir_offset (u64)`,
  16 reserved `u32` values (64 bytes). For a standalone PCK starting at offset
  0, `file_base` and `dir_offset` are offsets from the start of the file (Godot
  adds the PCK start position when loading). The directory is at `dir_offset`
  (not directly after the header): `file_count (u32)` followed by the same
  per-entry record layout as version 2 (`path_len`, padded path, `offset`
  relative to `file_base`, `size`, `md5`, `flags`). `pack_flags` adds bit 2
  `PACK_SPARSE_BUNDLE` (entries stored in external sparse files; unsupported
  and rejected fail-closed); entry flags add bit 2 `PACK_FILE_DELTA` (delta
  patch; noted as incomplete and content inspection skipped). If a format 4
  directory is encrypted and sparse, a 32-byte salt occupies the first part of
  the reserved header area; NREA rejects encrypted directories and sparse
  bundles without reading/decrypting them. Godot's editor exporter writes file
  data at 16-byte alignment after the header (default `PCKPacker` alignment is
  32) and writes the directory after the data area, padded to the same
  alignment.
- Godot's writer pads entry path strings to 4-byte alignment with trailing NUL
  bytes; NREA trims trailing NUL padding before matching/sanitizing.
- Format version 3 (directory offset without the full format 4 layout) and any
  unknown version are rejected fail-closed as unsupported.

Supported versions: **1** (Godot 3.x), **2** (Godot 4.x), and **4** (Godot
4.7+). PCK format details can change between Godot releases; verify the format
version of your export and re-test after upgrading Godot.

## What is audited

### Loose files in the release tree

The existing release-tree rules apply to Godot releases:

| Rule | Severity | What triggers it |
| --- | --- | --- |
| `NREA-SRC-001` | High | Shipped source files matching policy `scan.deny_source_extensions` / `deny_source_globs` (for example `.cs`, `.py`, `.c`, `.cpp`, `.h`). Note: `.gd` is not in the default loose-file policy list; loose `.gd` files are therefore not removed by `nrea protect` by default. |
| `NREA-CFG-001` | High | Development configuration matching policy `scan.dev_config_globs` (for example `config/dev.json`, `.env*`). |
| `NREA-DOC-001` | Medium | Internal documentation matching policy `scan.internal_doc_globs` (for example `docs/design-notes.md`). |
| `NREA-ARCH-001` | Low | Architecture advisory keyword found in text content. |
| `NREA-INT-001` | Low | No `nrea-manifest.json` at the release root. |

`.pck` files are binary assets. They remain in the asset inventory, are **not**
treated as text or flagged as `NREA-SRC-001`, and are inspected by the
built-in Godot PCK auditor.

### Inside `.pck` archives

NREA opens `.pck` files read-only, parses the PCK header and directory with
strict bounds, and inspects entry names and bounded text-entry content.
Finding paths are relative to the scanned release root: entry-level findings
use `<pck>!<entry>` (for example `game.pck!scripts/PricingEngine.gd`). The
`res://` virtual prefix is stripped from entry names for display and matching.

| Rule | Severity | Category | Path | What triggers it |
| --- | --- | --- | --- | --- |
| `NREA-PCK-001` | High | `source-exposure` | `<pck>!<entry>` | An entry is `.gd` or matches policy `scan.deny_source_extensions` / `scan.deny_source_globs` (for example `.gd`, `.cs`, `.py`, `.c`, `.cpp`, `.h`). `.gdshader` is treated as a runtime shader resource and is **not** flagged; `.gdc` bytecode is not flagged as source. |
| `NREA-PCK-002` | High | `config-exposure` | `<pck>!<entry>` | Development/editor configuration entry: policy `scan.dev_config_globs`, `project.godot`, `export_presets.cfg`, `application-dev.*`, `application-development.*`, `.env`, `.env.*` (for example `project.godot` or `config/application-dev.cfg`). Exported games use `project.binary`, not `project.godot`. |
| `NREA-PCK-002` | Medium | `debug-symbol-exposure` | `<pck>!<entry>` | Debug symbol entry matching policy debug symbol extensions/globs (`.pdb`, `.debug`, `.sym`, `.dbg`) or source map extension (`.map`). A `.map` entry whose readable content is not a JSON source map (for example a Mono runtime XML `settings.map`) is not flagged. |
| `NREA-PCK-003` | Medium | `documentation-exposure` | `<pck>!<entry>` | An entry matches policy `scan.internal_doc_globs` (for example `docs/design-notes.md`, `internal/**`, `*-internal.md`). |
| `NREA-PCK-004` | Critical/High (from matched `NREA-SEC-00x` pattern) | `secret-exposure` | `<pck>!<entry>` | A text-like entry's bounded content matches one of the built-in secret patterns (`NREA-SEC-001`..`NREA-SEC-005`, for example a fake `api_key = "..."` assignment). Evidence is always redacted (`[redacted N chars]`); matched secret values are never echoed. |

Report details:

- A capability entry with id `godot-pck-auditing`, status `supported`, is
  always present. Its detail reports how many PCK archives were audited, how
  many entries were parsed, and how many archives could not be opened, and
  notes when bounds/unreadable entries made PCK results incomplete.
- Entry names are sanitized before matching and display: the leading `res://`
  virtual prefix is removed, backslashes become forward slashes, leading roots
  and Windows drive prefixes are removed, `.`/`..`/empty segments are dropped,
  control characters and colons are removed, and names are capped at 512
  characters. Finding paths never contain absolute paths or traversal, and
  entries are never extracted to disk. An unsafe raw path marks the audit
  incomplete and is noted using only the sanitized display name.
- A corrupt/unreadable/empty/oversized/unsupported `.pck` is recorded in
  `completeness.notes` and the capability failure count; it does not abort
  the scan.
- Findings are sorted deterministically (severity, path, rule id, id) like all
  other NREA findings.
- Policy `scan.ignore_globs` can suppress PCK findings by their finding path
  (for example `game.pck!scripts/**`); suppressed findings are counted in
  `completeness.notes`.

## PCK parser bounds and fail-closed behavior

Implementation: `crates/nrea-scan/src/godot.rs` (standard library only; no new
dependencies).

| Bound | Value | Behavior when exceeded |
| --- | --- | --- |
| Archive file size | 64 MiB | Checked before opening/parsing; archive reported as uninspectable, scan incomplete. |
| Entries inspected per archive | 10,000 | Remaining entries are not inspected; scan marked truncated and incomplete. |
| Entry path length | 4,096 bytes | Archive rejected fail-closed (unsupported/corrupt directory). |
| Content inspected per entry | 4 MiB | Entry content is not read; scan marked truncated; path-level findings still apply. |
| Total inspected bytes per archive | 32 MiB | Further content reads stop; scan marked truncated; path-level findings still apply. |
| Supported format versions | 1, 2, and 4 | Any other version is rejected fail-closed; scan incomplete. |

Additional safety properties:

- Header, directory, path, metadata, and content reads are all bounded and
  check `offset + length <= file_len` with overflow checks. Directory-level
  truncation/corruption fails closed as an archive error; entry data ranges
  outside the archive mark the audit incomplete and skip content reads.
- Format 4 header offsets are validated: `file_base` and `dir_offset` must lie
  within the archive and cannot overlap the 104-byte format 4 header; the
  directory read is bounded by the same entry/path/byte caps. Format 4 entry
  data ranges that overlap each other, the header, or the directory region mark
  the audit incomplete and overlapping/out-of-bounds content is not read.
- `PACK_DIR_ENCRYPTED` (encrypted directory), `PACK_SPARSE_BUNDLE` (format 4
  external sparse bundle), unknown `pack_flags`, and unknown entry flags are
  rejected/noted fail-closed. Encrypted entries (`PACK_FILE_ENCRYPTED`) still
  receive path-based findings (names are visible in the directory) but their
  content is not read/decrypted and the audit is marked incomplete. File-removal
  entries (`PACK_FILE_REMOVAL`) are noted and skipped (patch semantics are not
  audited). Format 4 delta entries (`PACK_FILE_DELTA`) are noted and skipped
  (delta reconstruction is not audited).
- Duplicate sanitized entry names and unsafe paths mark the audit incomplete
  with notes; colliding findings are deduplicated deterministically.
- Only text-like entries (including `.gd`, `.cs`, `.cfg`, `.godot`, `.json`,
  `.md`, `.map`, `.tres`, `.tscn`, `.gdshader`, `.env`, `.properties`) are read
  for secret scanning and source-map detection; binary entries are not read.
  Secret evidence is redacted and the raw matched value is never stored in the
  report.
- No script is executed, no entry is written to disk, no PCK content is
  extracted, decrypted, disassembled, or rewritten, and the PCK file is never
  modified.

## Protect, verify, and compare behavior

- `nrea protect` stages a copy, removes loose source files, dev configs, and
  internal docs from the staged output (when the policy enables those
  actions), copies the runtime `game.pck` unchanged byte-for-byte, and writes
  the integrity manifest. It does **not** rewrite or repack PCK files, so
  `NREA-PCK-*` findings remain in the after-scan and the policy gate stays red
  if high archive findings remain. This is deliberate and honest: NREA does
  not silently modify runtime code or game data.
- `nrea verify` verifies the staged release and manifest (the PCK bytes are
  covered by the SHA-256 manifest).
- To clear PCK findings, fix the Godot export and re-run `nrea scan` (see
  below).

## Measured fixture results

All numbers below are **MEASURED** on the first-party synthetic fixture
`fixtures/godot-demo/release/game.pck` (format version 2, engine version
4.3.0), generated deterministically by `fixtures/godot-demo/build-pck.mjs`.
No Godot runtime was used; the fixture self-test parses the PCK with an
independent Node reader.

| Measurement | Result | Source |
| --- | --- | --- |
| Fixture PCK size | 1,880 bytes | `benchmarks/raw/godot-demo/summary.json` |
| Fixture PCK SHA-256 | `71c0c1c4bd71f66291311f77bb89b4633793fb6de49dd6632d5de864985dc329` | `benchmarks/raw/godot-demo/build-idempotence.txt` |
| Deterministic rebuild | identical bytes/SHA-256 on rebuild | `benchmarks/raw/godot-demo/build-idempotence.txt` |
| PCK entries parsed | 10 (4 runtime resources + 6 intentional exposures) | `benchmarks/raw/godot-demo/scan-baseline.json` |
| Fixture self-test | `PASS 15/15 checks` (runtime resource `res://data/catalog.json` read + MD5 checks) | `benchmarks/raw/godot-demo/fixture-self-test.txt` |
| Baseline scan | 11 findings: 6 high, 4 medium, 1 low; exit code 1 | `benchmarks/raw/godot-demo/scan-baseline.json` |
| PCK-internal findings | 7 findings: `NREA-PCK-001` x1 (High), `NREA-PCK-002` x4 (2 High dev config, 2 Medium debug/map), `NREA-PCK-003` x1 (Medium), `NREA-PCK-004` x1 (High, redacted) | `benchmarks/raw/godot-demo/scan-baseline.json` |
| Baseline completeness | `complete=true` (valid fixture) | `benchmarks/raw/godot-demo/scan-baseline.json` |
| `nrea protect` staged output | loose exposures removed (3 remove actions + manifest write; 4 actions total), `game.pck` copied byte-for-byte, after-scan 7 findings (4 high, 3 medium, 0 low), exit code 1 | `benchmarks/raw/godot-demo/protect.json` |
| Protected scan | 7 PCK-only findings, `complete=true`, exit code 1 | `benchmarks/raw/godot-demo/scan-protected.json` |
| `nrea verify` | `ok=true`, exit code 0 | `benchmarks/raw/godot-demo/verify.json` |
| Corrupt temp PCK scan | `complete=false`, clear note/limitation, exit code 0 (no panic, no invented PCK findings) | `benchmarks/raw/godot-demo/scan-corrupt.json` |
| Dashboard | `benchmarks/results/godot-demo-dashboard.html` | generated by `nrea report` |

Raw evidence lives under `benchmarks/raw/godot-demo/`; the dashboard is
`benchmarks/results/godot-demo-dashboard.html`. Evidence is scrubbed and
asserted to contain no personal, repository, absolute drive, or temp paths
and no unredacted synthetic secret marker.

### Synthetic format 4 fixture and real Godot 4.7.2 validation

All numbers below are **MEASURED**:

| Measurement | Result | Source |
| --- | --- | --- |
| Synthetic format 4 fixture | `fixtures/godot-demo/format4/game.pck`, 1,948 bytes, 10 entries, SHA-256 `e6e1fb4b52e64c4a855da96f725e420c292f1d0af4d2c64c7f11a57645e6711a`, deterministic rebuild | `fixtures/godot-demo/build-pck-v4.mjs` |
| Synthetic format 4 scan | `complete=true`; 10 entries parsed, 6 text entries inspected; 7 PCK findings (4 high, 3 medium) | `cargo test -p nrea-scan --lib godot::` (`format_4_synthetic_fixture_parses_with_expected_entries_and_findings`) |
| Real Godot 4.7.2 export | 3,152-byte format 4 PCK, engine `4.7.2`, pack flags `2`, file base `112`, directory offset `2368`, 12 entries; Godot `--main-pack` ran it | `benchmarks/raw/godot-real/` |
| Real format 4 scan | `complete=true`; 7 PCK findings (4 high, 3 medium) plus 1 low missing-manifest advisory; `NREA-PCK-004` redacted | `benchmarks/raw/godot-real/scan-baseline.json`, `summary.json` |

The real export details, measured paths, protect/protected-scan/verify results,
and limitations are documented in `docs/godot-real-validation.md`.

## Fixture and reproduction

`fixtures/godot-demo/` is a first-party synthetic fixture:

- `build-pck.mjs` deterministically builds `release/game.pck` in Godot pack
  format version 2 (committed bytes; no Godot runtime required).
- `build-pck-v4.mjs` deterministically builds `format4/game.pck` in Godot pack
  format version 4 with the same synthetic entries (committed bytes; no Godot
  runtime required).
- `self-test.mjs` parses the format 2 PCK independently and verifies the synthetic
  runtime resource `res://data/catalog.json` exists and reads correctly,
  `res://project.binary` and `res://data/level_01.scn` exist, stored MD5
  hashes match, and the intentional exposures exist; prints
  `PASS 15/15 checks`.
- Intentional synthetic exposures inside `release/game.pck`:
  - `res://scripts/PricingEngine.gd` -> `NREA-PCK-001`,
  - `res://project.godot` and `res://config/application-dev.cfg` ->
    `NREA-PCK-002` (High),
  - `res://debug/game.pdb` and `res://debug/source.map` -> `NREA-PCK-002`
    (Medium),
  - `res://docs/design-notes.md` -> `NREA-PCK-003`,
  - `res://config/application-dev.cfg` with the invented fake marker
    `DEMO_ONLY_NOT_A_REAL_SECRET_0000` as `api_key = "..."` -> `NREA-PCK-004`
    (High, redacted evidence).
- Loose exposures in `release/` removed by `nrea protect`:
  - `release/scripts/legacy_export_tool.py` -> `NREA-SRC-001`,
  - `release/config/dev.json` -> `NREA-CFG-001`,
  - `release/docs/design-notes.md` -> `NREA-DOC-001`.
- No real secrets, credentials, or personal paths exist in the fixture.

Reproduction (from the repository root):

```powershell
node fixtures/godot-demo/build-pck.mjs
node fixtures/godot-demo/build-pck-v4.mjs
node fixtures/godot-demo/self-test.mjs
cargo test -p nrea-scan --lib godot::
cargo test -p nrea-cli --test godot_audit
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/godot-e2e.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/godot-real-e2e.ps1
```

`scripts/godot-e2e.ps1` runs the fixture build-idempotence check and
self-test, baseline `nrea scan`, `nrea protect --output`, protected scan,
`nrea verify`, a corrupt temp PCK fail-closed scan, and `nrea report`, then
writes raw evidence under `benchmarks/raw/godot-demo/` and the dashboard at
`benchmarks/results/godot-demo-dashboard.html`.

## Recommended Godot release export settings

1. Review the export preset's **exclude filters** / resource export mode and
   remove plaintext source scripts, debug symbols, source maps, internal docs,
   and development configuration. Do not export `project.godot`,
   `export_presets.cfg`, `application-dev.*`, `.env*`, `*.pdb`, or internal
   design notes; exported games use `project.binary` and imported runtime
   resources. Do not rely on the editor's default resource selection for
   sensitive files.
2. Treat GDScript in the PCK as readable unless you apply script/PCK
   encryption. Godot's PCK/script encryption is a deterrent, not a strong
   client-side boundary: the decryption key must be available to the game
   executable on the user's machine, so a determined analyst can recover it.
   Keep key material out of source control and CI logs, rotate it if leaked,
   and never put authoritative secrets or entitlement decisions in the PCK.
3. For C#/.NET projects, export release builds without debug symbols,
   consider .NET trimming/obfuscation and keep authoritative logic and
   secrets server-side; do not ship `.pdb` or source maps in the PCK.
4. Keep secrets, authoritative pricing, and entitlement decisions on a server
   you control. Client-side checks can be inspected and modified; treat
   client integrity as tamper evidence, not proof of trust.
5. Verify the result with your exact Godot version: export, run
   `nrea scan <release>`, confirm `completeness.complete=true`, and check the
   `NREA-PCK-*` findings. If your Godot version emits PCK format version 3 or an
   unknown newer format, NREA will fail closed as unsupported until support is
   added. Format 4 (Godot 4.7+) is supported metadata-only; encrypted
   directories, sparse bundles, delta patches, and encrypted entries still fail
   closed or mark the scan incomplete.

## Limitations

- NREA does not decrypt, decompress, extract, disassemble, or rewrite PCK
  files; it reads header/directory metadata, entry names/byte ranges, and
  bounded text-like entry bytes for pattern matching only. Encrypted
  directories cause the archive to be reported as uninspectable; encrypted
  entries are not decrypted (path-based findings still apply, and the scan is
  marked incomplete). PCK encryption/DRM is not implemented in NREA.
- Only standalone `.pck` files are discovered. Embedded PCK sections appended
  to Godot executables (self-contained exports) are not searched or parsed.
- Only PCK format versions 1 (Godot 3.x), 2 (Godot 4.x), and 4 (Godot 4.7+)
  are supported. Format 3 and any unknown version are rejected fail-closed.
  Format 4 sparse bundles (`PACK_SPARSE_BUNDLE`) and encrypted directories are
  rejected fail-closed; delta patches (`PACK_FILE_DELTA`), encrypted entries,
  and unknown pack/entry flags are noted fail-closed and mark the scan
  incomplete. Format 4 entry ranges overlapping each other, the header, or the
  directory region are noted as incomplete.
- Entry MD5 hashes are parsed but not verified; content integrity is covered
  by the NREA manifest for the outer PCK file, not per-entry.
- Content-based secret detection is pattern-based and only runs on text-like
  entries up to the per-entry/total byte bounds; binary resources, custom
  encodings, or novel secret formats can be missed. It can also match
  synthetic placeholder strings (as in the fixture).
- PCK inspection is bounded; very large or high-entry-count archives may be
  reported as truncated/incomplete (`completeness.complete=false`), and
  findings for uninspected entries are not claimed.
- `.gdshader` is treated as a runtime resource and is not flagged as source;
  `.tscn`/`.tres`/`.scn` resources are not flagged as source either. NREA does
  not reconstruct scene logic or inspect binary resources.
- Finding classification is heuristic: `project.godot` is flagged because
  exported games use `project.binary`; if your build intentionally ships a
  custom non-secret `project.godot`, review/suppress with policy
  `scan.ignore_globs`.
- NREA reports observable exposure only. It cannot make a client impossible to
  analyze and does not prove that a client is trustworthy.
