# Real Godot export validation (Godot 4.7.2, PCK format 4)

> **Status: MEASURED real export; PCK format 4 audited read-only (`complete=true`).**
> A real local Godot 4.7.2 editor/export binary was found and used offline to export a
> minimal first-party project to a real `.pck`. The export succeeded and Godot ran the
> exported pack. The real PCK uses **pack format version 4**. NREA now supports PCK
> format versions **1, 2, and 4**; `nrea scan` parsed the format 4 header/directory
> metadata and bounded text-entry byte ranges, reported the expected synthetic-class
> exposures, and returned `completeness.complete=true` with 12 parsed entries.
>
> NREA does **not** extract, decrypt, disassemble, repack, or rewrite PCK contents. It
> reads header/directory metadata, entry paths, byte ranges, and bounded text-entry
> content for pattern matching only. No Godot download, installer, network call, or
> package installation was used. The existing format 2 fixture
> (`fixtures/godot-demo/release/game.pck`) was not modified; a separate deterministic
> synthetic format 4 fixture was added under `fixtures/godot-demo/format4/`.

## 1. Result summary

| Item | Result | Evidence |
|---|---|---|
| Local Godot binary | **AVAILABLE** — `Godot_v4.7.2-stable_win64_console.exe`, version `4.7.2.stable.official.ed1daf0bf` | `benchmarks/raw/godot-real/godot-version.txt` |
| Minimal first-party project | **MEASURED** — 9 temporary source files; tracked fixtures untouched | `benchmarks/raw/godot-real/project-manifest.txt` |
| Real Godot `--export-pack` | **PASS** — exit 0; real `game.pck` produced (3,152 bytes, SHA-256 `98ede4395ac798d3328b955dc900585f1e0ec3f79acde04b3f14fa12bd20053c`) | `benchmarks/raw/godot-real/godot-export.txt`, `pck-header.txt` |
| Real PCK header | **MEASURED** — magic `GDPC`, format version **4**, engine `4.7.2`, pack flags `2`, file base `112`, directory offset `2368` | `benchmarks/raw/godot-real/pck-header.txt` |
| Exported pack loadability | **PASS** — Godot `--headless --main-pack game.pck` printed `NREA_GODOT_REAL_PACK_OK` and exited 0 | `benchmarks/raw/godot-real/godot-run-pack.txt` |
| `nrea scan` baseline on real export | **PASS / COMPLETE** — exit 1; 8 findings (4 high, 3 medium, 1 low `NREA-INT-001`); **7 PCK findings**; `complete=true`; 12 entries audited | `benchmarks/raw/godot-real/scan-baseline.json` |
| `nrea protect` on real export | **PASS** — exit 1 (high PCK findings remain); staged copy with `game.pck` byte-for-byte identical, manifest written; 1 action; findings 8 -> 7 (4 high, 3 medium, 0 low) | `benchmarks/raw/godot-real/protect.json` |
| Protected `nrea scan` | **PASS / COMPLETE** — exit 1; 7 PCK findings; `complete=true`; no loose files removed; same 7 exposures remain in the unchanged PCK | `benchmarks/raw/godot-real/scan-protected.json` |
| `nrea verify` on protected export | **PASS** — exit 0; `ok=true`, `manifest_ok=true`, 1/1 file verified | `benchmarks/raw/godot-real/verify.json` |
| Real PCK contents audited by NREA | **YES — METADATA/TEXT-ENTRY READ-ONLY** — format 4 directory parsed, 12 entries, expected 7 PCK findings, `complete=true` | `benchmarks/raw/godot-real/summary.json` |
| Synthetic fixture comparison | Format 2 fixture is audited (7 PCK findings, `complete=true`); new synthetic format 4 fixture is also audited (7 PCK findings, `complete=true`) | `benchmarks/raw/godot-demo/summary.json`, `fixtures/godot-demo/format4/game.pck` |
| Script / evidence / this document | `scripts/godot-real-e2e.ps1`, `benchmarks/raw/godot-real/` (14 files), `docs/godot-real-validation.md` | — |

The PCK SHA-256 above is the measured value from the evidence run recorded in
`pck-header.txt` / `summary.json`; Godot export output bytes can vary between runs
(for example generated caches), so re-running the script rewrites the evidence with
that run's measured size and SHA-256.

## 2. Local toolchain checks performed

All checks were local and read-only. No installer, launcher, download, or network access was
used.

| Check | Command / method | Observed result |
|---|---|---|
| Command lookup | `Get-Command godot, godot4, godot.exe, godot4.exe, Godot* -ErrorAction SilentlyContinue` | No Godot command on `PATH` |
| WinGet link aliases | `Test-Path` for `%LOCALAPPDATA%\Microsoft\WinGet\Links\godot.exe`, `godot4.exe`, `Godot.exe` | All absent |
| WinGet package directories | Listing `%LOCALAPPDATA%\Microsoft\WinGet\Packages` entries matching `godot` | Found `GodotEngine.GodotEngine_Microsoft.Winget.Source_8wekyb3d8bbwe` containing `Godot_v4.7.2-stable_win64.exe` (180,858,888 bytes) and `Godot_v4.7.2-stable_win64_console.exe` (198,152 bytes) |
| Common install directories | Checked `%ProgramFiles%\Godot`, `%ProgramFiles(x86)%\Godot`, `%LOCALAPPDATA%\Godot`, `%APPDATA%\Godot`, `%LOCALAPPDATA%\Programs\Godot`, `%USERPROFILE%\scoop\apps\godot`, Chocolatey `bin`/`lib`, and bounded `godot*.exe` searches | WinGet package is the available install; no other Godot binary was needed or used |
| Version check | `Godot_v4.7.2-stable_win64_console.exe --version` | `4.7.2.stable.official.ed1daf0bf` (exit 0) |
| Export capability | `--help` output | Editor build with `--headless`, `--export-pack <preset> <path>`, `--export-release`, `--main-pack` |
| Existing fixtures | `rg --files` for `*godot*`, `*.pck`, `*.tscn`, `*.godot` | Existing synthetic fixture `fixtures/godot-demo/release/game.pck` (format 2) left untouched; separate synthetic format 4 fixture added at `fixtures/godot-demo/format4/game.pck` |

The script `scripts/godot-real-e2e.ps1` performs the same local discovery automatically:
explicit `NREA_GODOT_PATH`, `PATH`, WinGet package directories, Program Files, Chocolatey,
and Scoop patterns. It fails clearly if no local binary is found and never downloads one.

## 3. Real first-party project and export

The validation script created a unique temporary directory outside the repository and wrote a
minimal first-party Godot project there. The temporary directory was removed after the run
(unless `NREA_GODOT_KEEP_TEMP=1`).

### 3.1 Temporary project files

| Relative path | Purpose |
|---|---|
| `project.godot` | Minimal project (`config_version=5`, `run/main_scene="res://main.tscn"`) |
| `main.tscn` | One `Node2D` scene referencing `res://scripts/main.gd` |
| `scripts/main.gd` | Minimal script that prints `NREA_GODOT_REAL_PACK_OK` and quits |
| `data/catalog.json` | Small runtime JSON asset |
| `config/application-dev.cfg` | Synthetic development config with invented marker `DEMO_ONLY_NOT_A_REAL_SECRET_0000` |
| `docs/design-notes.md` | Synthetic internal documentation exposure |
| `debug/game.pdb` | Synthetic debug-symbol exposure |
| `debug/source.map` | Synthetic JSON source-map exposure |
| `export_presets.cfg` | Windows Desktop export preset with `export_filter="all_resources"`, `include_filter="config/*,docs/*,debug/*,data/*,export_presets.cfg"`, `script_export_mode=0` |

### 3.2 Export command and observed stored entries

Command pattern (paths were temporary and are scrubbed in evidence):

```powershell
godot --headless --language en --path <TEMP_PROJECT> --export-pack "Windows Desktop" <TEMP_EXPORT>/game.pck
```

Observed Godot export result: exit code 0; 12 stored-file log entries:

- `res://data/catalog.json`
- `res://scripts/main.gd` (plaintext script; `script_export_mode=0`)
- `res://.godot/exported/133200997/export-3070c538c03ee49b7677ff960a3f5195-main.scn`
- `res://export_presets.cfg` (real editor preset exposure; included by the explicit filter)
- `res://config/application-dev.cfg`
- `res://debug/game.pdb`
- `res://debug/source.map`
- `res://docs/design-notes.md`
- `res://main.tscn.remap`
- `res://.godot/global_script_class_cache.cfg`
- `res://.godot/uid_cache.bin`
- `res://project.binary` (Godot converts `project.godot`; `res://project.godot` was not stored)

The real PCK header observed from the exported file:

| Field | Value |
|---|---|
| Magic | `GDPC` |
| Format version | `4` |
| Engine version | `4.7.2` |
| Pack flags | `2` (`PACK_REL_FILEBASE`; not encrypted, not sparse bundle) |
| File base | `112` (first 16-byte aligned offset after the 104-byte header) |
| Directory offset | `2368` (directory after the data area) |
| Size | `3,152` bytes |
| SHA-256 | `98ede4395ac798d3328b955dc900585f1e0ec3f79acde04b3f14fa12bd20053c` |
| First 32 header bytes | `47 44 50 43 04 00 00 00 04 00 00 00 07 00 00 00 02 00 00 00 02 00 00 00 70 00 00 00 00 00 00 00` |

The format 4 layout matches the public Godot engine source
(`core/io/file_access_pack.cpp`, `core/io/file_access_pack.h`,
`editor/export/editor_export_platform.cpp`, `core/io/pck_packer.cpp`): magic, version,
engine major/minor/patch, pack flags, `file_base` (u64), `dir_offset` (u64), 16 reserved
`u32` values (64 bytes); the directory at `dir_offset` starts with `file_count (u32)`
followed by entry records `path_len (u32)`, NUL-padded path bytes, `offset (u64, relative
to file_base)`, `size (u64)`, `md5 (16 bytes)`, `flags (u32)`. Godot's writer pads entry
paths to 4-byte alignment and aligns file data to 16 bytes for editor exports (32 bytes
for `PCKPacker` default alignment).

Godot successfully loaded and ran the exported pack:

```powershell
godot --headless --language en --main-pack <TEMP_EXPORT>/game.pck
# Godot Engine v4.7.2.stable.official.ed1daf0bf - https://godotengine.org
# NREA_GODOT_REAL_PACK_OK
# exit code 0
```

## 4. NREA results on the real export

### 4.1 Baseline `nrea scan`

```powershell
target\release\nrea.exe scan <TEMP_EXPORT> --no-config --json <TEMP_OUT>\scan-baseline.json
```

Observed result: exit code 1 (high findings); scanned 1 file (3,152 bytes); 8 findings
(4 high, 3 medium, 1 low); **7 PCK findings**; `completeness.complete = true`;
`completeness.notes = []`; `capabilities[id=godot-pck-auditing]`:
`status = supported`, `detail = "Audited 1 Godot PCK archive(s) (12 entries; 0 archive(s)
could not be opened). PCK contents are reported, not rewritten."`

Real format 4 entry findings reported by NREA:

| Rule | Severity | Category | Finding path | Note |
|---|---|---|---|---|
| `NREA-PCK-001` | high | `source-exposure` | `game.pck!scripts/main.gd` | Plaintext GDScript stored in the real format 4 PCK |
| `NREA-PCK-002` | high | `config-exposure` | `game.pck!export_presets.cfg` | Real export preset stored inside the PCK |
| `NREA-PCK-002` | high | `config-exposure` | `game.pck!config/application-dev.cfg` | Synthetic dev config |
| `NREA-PCK-004` | high | `secret-exposure` | `game.pck!config/application-dev.cfg` | Synthetic marker match, evidence redacted (`[redacted ...]`), raw marker not present in evidence |
| `NREA-PCK-002` | medium | `debug-symbol-exposure` | `game.pck!debug/game.pdb` | Synthetic debug symbols |
| `NREA-PCK-002` | medium | `debug-symbol-exposure` | `game.pck!debug/source.map` | Synthetic JSON source map |
| `NREA-PCK-003` | medium | `documentation-exposure` | `game.pck!docs/design-notes.md` | Synthetic internal notes |

The remaining low finding is `NREA-INT-001` (missing `nrea-manifest.json` in the
unprotected export directory). Runtime entries (`project.binary`, `data/catalog.json`,
generated `.scn`/`.remap`/cache files) are parsed but not flagged.

### 4.2 `nrea protect`, protected scan, and `nrea verify`

```powershell
target\release\nrea.exe protect <TEMP_EXPORT> --no-config --output <TEMP_PROTECTED> --json <TEMP_OUT>\protect.json
target\release\nrea.exe scan <TEMP_PROTECTED> --no-config --json <TEMP_OUT>\scan-protected.json
target\release\nrea.exe verify <TEMP_PROTECTED> --no-config --json <TEMP_OUT>\verify.json
```

Observed results:

- `protect`: exit code 1 (high PCK findings remain in the staged output); copied 1 file
  (3,152 bytes), removed 0, archived 0; wrote `nrea-manifest.json`; 1 action
  (`write_manifest`); `before_findings` 8 -> `after_findings` 7 (4 high, 3 medium, 0 low);
  staged `game.pck` SHA-256 equals the original (`pck_copied_byte_for_byte=true`). NREA
  does not rewrite the PCK, so the PCK-internal exposures remain and the policy gate stays
  red.
- Protected scan: exit code 1; scanned 3 files (5,042 bytes: `game.pck`,
  `nrea-manifest.json`, `nrea-actions.json`); 7 findings (all `NREA-PCK-*`, 4 high, 3
  medium); `completeness.complete=true`; `completeness.notes=[]`.
- `verify`: exit code 0; `ok=true`, `manifest_ok=true`, `files_expected=1`,
  `files_verified=1`, missing 0, modified 0, unexpected 0; manifest unsigned (integrity
  only).

## 5. Comparison with synthetic expectations

The synthetic fixture `fixtures/godot-demo/release/game.pck` is a first-party synthetic
archive in PCK **format version 2** (engine `4.3.0`). Its committed evidence remains
unchanged under `benchmarks/raw/godot-demo/`; it is not a real Godot export. A separate
deterministic synthetic format 4 fixture was added at
`fixtures/godot-demo/format4/game.pck` (10 entries, 1,948 bytes, SHA-256
`e6e1fb4b52e64c4a855da96f725e420c292f1d0af4d2c64c7f11a57645e6711a`, built by
`fixtures/godot-demo/build-pck-v4.mjs`) to exercise the format 4 layout without a Godot
runtime.

| Measurement | Synthetic format 2 fixture | Synthetic format 4 fixture | Real Godot 4.7.2 export (format 4) |
|---|---|---|---|
| PCK format version | 2 | 4 | 4 |
| Baseline `completeness.complete` | `true` | `true` | `true` |
| Baseline PCK findings | 7 (4 high, 3 medium) | 7 (4 high, 3 medium) | 7 (4 high, 3 medium) |
| Protected scan PCK findings | 7 (4 high, 3 medium) | not run in that fixture script | 7 (4 high, 3 medium) |
| `protect` exit code | 1 (PCK findings remain) | not run in that fixture script | 1 (PCK findings remain) |
| `verify` | `ok=true`, 1/1 | not run in that fixture script | `ok=true`, 1/1 |
| PCK contents audited | Yes | Yes (unit test) | Yes (metadata/text-entry read-only) |

The real format 4 export produced exactly the expected synthetic-class exposures:
`NREA-PCK-001` (`scripts/main.gd`), `NREA-PCK-002` (`export_presets.cfg`,
`config/application-dev.cfg`, `debug/game.pdb`, `debug/source.map`), `NREA-PCK-003`
(`docs/design-notes.md`), and `NREA-PCK-004` (`config/application-dev.cfg`, redacted).
This matches `summary.json` `expected_findings_if_format_supported`; those fields are now
paired with measured `baseline_scan.pck_findings` and `pck_findings_total = 7`.

## 6. Resolution and remaining limitations

**Resolved:** Godot 4.7.2 writes PCK pack format version 4. NREA's bounded parser in
`crates/nrea-scan/src/godot.rs` now supports format versions 1, 2, and 4. Format 4 parsing
is metadata-only and fail-closed:

- Header/offset validation: `file_base` and `dir_offset` must be within the archive and
  cannot overlap the 104-byte format 4 header; directory reads are bounded by the existing
  path/entry/byte caps.
- Entry flags: bit 0 encrypted entries skip content inspection and mark the audit
  incomplete (path findings still apply); bit 1 removal markers are noted/skipped; bit 2
  `PACK_FILE_DELTA` marks the audit incomplete and skips content inspection; unknown entry
  flags mark the audit incomplete.
- Pack flags: encrypted directories and sparse bundles (`PACK_SPARSE_BUNDLE`) are
  rejected fail-closed; unknown pack flags are rejected. Format 3 remains unsupported and
  fail-closed.
- Format 4 entry data ranges that overlap each other, the header, or the directory region
  mark the audit incomplete; out-of-bounds ranges skip content inspection and mark the
  audit incomplete.
- No extraction, decryption, disassembly, repacking, rewriting, or execution of PCK
  contents. Only header/directory metadata, entry names/byte ranges, and bounded text-like
  entry bytes for pattern matching are read.

Remaining limitations: embedded PCK sections appended to exported executables are still
not discovered; encrypted directories/entries and sparse bundles are not decrypted or
read externally; delta patches are not reconstructed; entry MD5 hashes are parsed but not
verified; and pattern-based secret detection can miss novel or binary-encoded values.
See `docs/godot-auditing.md` for the full bounds and limitations.

## 7. Reproduction and evidence

From the repository root:

```powershell
cargo build --release -p nrea-cli
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/godot-real-e2e.ps1
```

Optional environment variables:

- `NREA_GODOT_PATH`: full path to a local Godot 4.x console/editor executable.
- `NREA_GODOT_KEEP_TEMP=1`: keep the temporary project/export directory.

The script:

1. Locates a local Godot binary offline (no install/download).
2. Creates the temporary first-party project and exports `export/game.pck` with `--export-pack`.
3. Checks the PCK magic/header (including `file_base`/`dir_offset` for format 3/4) and runs
   the exported pack with Godot to confirm it loads.
4. Runs `nrea scan`, `nrea protect`, protected `nrea scan`, and `nrea verify`.
5. For supported formats 1/2/4, asserts the expected 7 PCK findings and `complete=true`;
   for an unsupported newer format, asserts fail-closed behavior (`complete=false`, 0 PCK
   findings, unsupported-version note, 1 unreadable archive) and records
   `blocked-unsupported-pck-format-*`.
6. Writes path-scrubbed evidence to `benchmarks/raw/godot-real/` and verifies that no
   absolute/temp/repo/user/Godot paths, unredacted synthetic marker, or invalid JSON remain.

Evidence files written by the run (14 files):

`godot-version.txt`, `project-manifest.txt`, `godot-export.txt`, `godot-run-pack.txt`,
`pck-header.txt`, `scan-baseline.json`, `scan-baseline.txt`, `protect.json`, `protect.txt`,
`scan-protected.json`, `scan-protected.txt`, `verify.json`, `verify.txt`, `summary.json`.

The measured run's path hygiene check passed: no absolute/temp/repo/user/Godot paths,
unredacted synthetic marker, or invalid JSON in the 14 evidence files.

## 8. What was deliberately not done

- No Godot or export-template download/installation was attempted; no network access was
  used for the validation.
- No PCK contents were extracted, repacked, decrypted, disassembled, or rewritten; NREA
  only read header/directory metadata, entry names/byte ranges, and bounded text-like
  entry bytes.
- No real secrets, credentials, third-party assets, or personal paths were placed in the
  temporary project or evidence.
- No claim is made that the real export is clean; the 7 PCK findings are paired with
  `complete=true` and the unchanged PCK bytes (protect/verify copy the PCK byte-for-byte).
