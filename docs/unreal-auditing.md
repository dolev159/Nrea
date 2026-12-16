# Unreal Engine release auditing (experimental)

> **Status: Experimental.** The optional Unreal adapter was tested on the first-party synthetic
> fixture `fixtures/unreal-demo/` (Node 24, no external dependencies) and on temporary synthetic
> `.pak` archives in its `node:test` suite. It has **not** been run against a real Unreal Engine
> project, editor, runtime, or a `.pak` produced by UnrealPak. The Rust core scanner is unchanged by
> this work.

## 1. Unreal packaging exposure model

A packaged Unreal Engine game is a directory tree (for example `Game/Binaries/Win64/Game.exe`,
`Game/Content/...`) plus one or more `.pak` archives under `Content/Paks/`. In older UE4/UE5
projects the `.pak` file is an archive, **not encryption, signing, or DRM**: any user can list or
extract it. Newer UE5 projects may use IoStore (`.utoc`/`.ucas`) containers instead; those are not
parsed by this adapter.

Common accidental exposures in Unreal releases:

- debug symbols (`.pdb`, `.debug`, `.sym`) and linker/source maps (`.map`);
- shipped C/C++ sources and headers (`.cpp`, `.cc`, `.cxx`, `.c`, `.h`, `.hpp`, `.inl`, …);
- build/import artifacts (`.lib`, `.exp`, `.obj`, `.pch`, `.ilk`, …);
- staging/development directories (`Intermediate/`, `Saved/`, `DerivedDataCache/`, `Build/`);
- editor/dev configuration (`Config/DefaultEditor*.ini`, `Config/*Dev*.ini`), `.env` files and
  the `.uproject` project descriptor (while `Config/DefaultGame.ini` and `Config/DefaultEngine.ini`
  are usually runtime configuration and are not flagged);
- internal developer notes (`docs/dev-notes.md`, `*-internal.md`, `internal/…`);
- accidental keys or credential-like assignments in text files.

Everything inside a `.pak` ships to every user. Client-side pricing, licensing, and entitlement
checks can be inspected and modified; authoritative decisions and secrets belong on a trusted
server.

The Rust core scanner (`nrea scan`) walks directories and reads files. To it, a `.pak` file is an
opaque binary. This adapter bridges that gap without changing the core scanner.

## 2. What the adapter audits

`integrations/unreal/scan-unreal.mjs` is an optional Node 22+ adapter using only the Node standard
library:

1. Accepts a release directory (scans loose files and discovers `*.pak` files bounded by recursion
   depth, skipping `.git` and symlinks) or a single `.pak` file.
2. Audits loose files in the release tree with the same path and text rules as archive entries.
3. Parses the `.pak` footer and index **in memory** (no extraction to disk): verifies the index
   SHA-1 against the footer, bounds every read, lists entries (bounded), sanitizes entry paths to
   forward-slash relative labels, and records archive metadata/counters.
4. Applies path rules to every audited entry (reported as `<relative-pak-path>!<entry>`, for
   example `Content/Paks/Game-Windows.pak!Source/Game/Pricing.cpp`).
5. For uncompressed, unencrypted, text-like entries within the size/budget limits, reads the entry
   bytes in memory and scans for credential patterns and the synthetic fixture marker. Matched
   secret values are redacted; only pattern labels are reported.
6. Compressed or encrypted entries are **not** decompressed or decrypted. They are counted in
   `entries_compressed` / `entries_encrypted` / `entries_uninspected` and reported in a note
   (`contents were not inspected (path rules only)`); path rules still apply. The report never
   claims such entries are clean.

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

`NREA-PAK-010` exists only to prove bounded text extraction ran on the synthetic fixture. It is
informational and never fails the default gate.

### CLI and report

```text
node integrations/unreal/scan-unreal.mjs <release-dir|archive.pak> [options]

  --json <file>                  Write the JSON report to this path
  --fail-on <level>              info | low | medium | high | critical | none (default: high)
  --max-archives <n>             default 16
  --max-search-depth <n>         default 6
  --max-entries <n>              default 50000
  --max-dir-files <n>            default 5000
  --max-text-files <n>           default 200
  --max-text-bytes <n>           default 262144 (256 KiB per entry/file)
  --max-total-text-bytes <n>     default 2097152 (2 MiB per archive / loose tree)
  --max-archive-bytes <n>        default 268435456 (256 MiB; larger archives skipped before hashing)
  --max-index-bytes <n>          default 33554432 (32 MiB; bounds index and FDI reads)
  --max-path-length <n>          default 512 characters per index string
```

Exit codes: `0` pass, `1` findings at or above `--fail-on`, `2` usage or IO error. The JSON report
is a NREA-style subset with `schema_version`, `tool`, `generated_utc`, `experimental: true`,
`root_label` (basename only), `target_kind` (`release-directory` or `pak-archive`), `limits`,
`files` (loose-file counts and text counters), `archives_found`, `archives_scanned`,
`archives_truncated`, `archives` (size, SHA-256, pak version/layout, sanitized mount point, entry
counts, compressed/encrypted/uninspected/read-error counters, text counters, optional `error`),
`findings` (`id`, `rule_id`, `title`, `severity`, `category`, `path`, `origin`, `evidence`,
`remediation`), `summary`, and `notes`. Archive and file paths are relative to the target; no
absolute local paths are written.

### Bounds and limits

| Limit | Default | Behavior when reached |
|---|---|---|
| Archives scanned | 16 | Extra archives skipped; `archives_truncated: true` and a note |
| Directory recursion depth | 6 | Deeper files/`*.pak` are not discovered |
| File entries audited per archive | 50,000 | Extra entries skipped; `entries_truncated: true` and a note |
| Loose files audited | 5,000 | Extra files skipped; `files_truncated: true` and a note |
| Archive file size | 268,435,456 (256 MiB) | Skipped before hashing; archive `error`, `NREA-PAK-009`, note |
| Pak index / FDI bytes read | 33,554,432 (32 MiB) | Archive `error` + `NREA-PAK-009` (fail-closed) |
| Index string length | 512 chars | Archive `error` + `NREA-PAK-009` (fail-closed) |
| Text entries/files scanned | 200 | Extra text entries counted in `skipped_file_budget` |
| Bytes per text entry/file | 262,144 | Larger entries counted in `skipped_size_limit` |
| Total text bytes | 2,097,152 | Further entries counted in `skipped_byte_budget` |
| Read error | — | Counted in `skipped_read_error` / `entries_read_errors`, with notes |

Additional safety properties:

- The adapter never writes extracted archive contents to disk and never executes archive or game
  code.
- All numeric fields read from a `.pak` are bounds-checked; 64-bit values above
  `Number.MAX_SAFE_INTEGER` are rejected as malformed.
- Entry paths are sanitized before reporting: backslashes become `/`, drive prefixes are stripped,
  control characters become `?`, `..`/`.` segments are dropped, and `:` becomes `_`.
- Findings never echo matched secret values; evidence contains only pattern labels and counts.
- All temp directories created by adapter tests are removed after use (asserted by a test); the e2e
  script checks every evidence file for local user-profile/drive/temp/repo paths.

## 3. Measured fixture results (MEASURED)

All numbers below were measured on the first-party synthetic fixture on 2026-12-16 UTC; no real
Unreal project, editor, runtime, or UnrealPak binary was involved. Raw evidence is under
`benchmarks/raw/unreal-demo/`.

- `fixtures/unreal-demo/release/Game/Content/Paks/Game-Windows.pak`: **3,042 bytes**, SHA-256
  `5d46c3fbd68b937dcd25424fa0600b7aa05955f57d6b372b8a2ebe9dac9a13bf`; pak version 8 (8B layout),
  8 entries, uncompressed/unencrypted, deterministic rebuild reproduces identical bytes; no local
  absolute paths; entry names are clean relative paths.
- Adapter on `fixtures/unreal-demo/release/Game`: 1 archive (8/8 entries scanned, 6 text entries,
  1,498 text bytes), 11 loose files, **19 findings** — high 9 (`NREA-PAK-001` ×2,
  `NREA-PAK-003` ×2, `NREA-PAK-004` ×1, `NREA-PAK-005` ×2, `NREA-PAK-006` ×2), medium 5
  (`NREA-PAK-006` ×3, `NREA-PAK-007` ×2), info 5 (`NREA-PAK-010` ×5); exit code 1 at
  `--fail-on high`.
- Adapter on the single `.pak`: 8 entries, **7 findings** — high 3 (`NREA-PAK-001` ×1,
  `NREA-PAK-003` ×1, `NREA-PAK-006` ×1), medium 2 (`NREA-PAK-006` ×1, `NREA-PAK-007` ×1), info 2
  (`NREA-PAK-010` ×2); exit code 1 at `--fail-on high`.
- Fixture self-tests: **5 passed** (`benchmarks/raw/unreal-demo/fixture-test.txt`).
- Adapter tests: **15 passed** (`benchmarks/raw/unreal-demo/adapter-test.txt`), covering
  classifiers, fixture findings, single-pak label, clean pak/dir, hostile entry-name sanitization,
  secret redaction, size skip before hashing, entry cap/truncation, corrupt/truncated/unsupported/
  encrypted-index/frozen-index fail-closed behavior, layout variants 8A/9/10/11, encrypted/
  compressed uninspected entries, index/path limits, CLI exit codes, directory/archive/depth
  bounds, report path hygiene, and temp cleanup.
- Core `nrea scan` on `fixtures/unreal-demo/release/Game`: 12 files (4,839 bytes), **5 findings** —
  high 2 (`NREA-CFG-001` ×1, `NREA-SRC-001` ×1), medium 2 (`NREA-DBG-001` ×1, `NREA-DOC-001` ×1),
  low 1 (`NREA-INT-001` ×1); exit code 1 at the default policy gate. The core scanner treats the
  `.pak` as an opaque binary, which is why the adapter is needed.
- HTML dashboard generated by `nrea report` from the fixture-tree scan:
  `benchmarks/results/unreal-demo-dashboard.html`.
- Summary: `benchmarks/raw/unreal-demo/summary.json` (labeled `MEASURED`).
- Path hygiene: the e2e script checked all 10 evidence files for local user-profile, drive-letter,
  temp and repo paths and found none. The e2e script creates no temp extraction tree; tests remove
  their temp directories.

## 4. Limitations

- **Not validated on real Unreal output.** All testing used the first-party synthetic fixture and
  synthetic test archives built by our own writer. Real UnrealPak/IoStore variations, platform
  quirks, signed pak trailers, and UE5-only index variants have not been tested.
- **No encryption/signing support.** Encrypted indexes and encrypted or compressed entries are
  not decrypted or decompressed; the index-encrypted case fails closed with `NREA-PAK-009`, and
  encrypted/compressed entries are reported as uninspected with path rules only. Pak signing
  (`.sig` / RSA signatures) is not verified.
- **IoStore not parsed.** UE5 `.utoc`/`.ucas` containers are not supported; only the classic
  `.pak` archive is parsed. Loose files are still audited in directory mode.
- **No binary/asset analysis.** `.uasset`, `.umap`, `.exe`, Blueprints, C++ IL/code, shaders, and
  obfuscation are not inspected or rewritten; the adapter only lists entries and scans bounded
  text-like entries.
- **Heuristics, not proof.** Path rules can produce false positives (for example a third-party
  header or a non-source `.map` file) and false negatives (files beyond size/entry budgets,
  obfuscated or split secrets, nested archives, non-text content). Content checks are regex
  pattern checks, not entropy analysis or secret validation.
- **Bounded coverage.** Entries/files above limits, compressed/encrypted entries, and deleted
  entries are not inspected; the report records counters and notes, and the gate only fails on
  findings at/above `--fail-on`.
- **Core scanner unchanged.** `nrea scan` still treats `.pak` as an opaque binary; run the adapter
  separately (see below).
- **No protection guarantee.** Unreal client binaries and paks are client-side; shipping without
  debug symbols/source is hygiene, not secrecy. Keep authoritative logic and secrets server-side.

Recommended release hygiene: package with UnrealPak/Project Launcher from a clean staging
directory; ship `Shipping` builds without `.pdb`/`.debug`/`.map`/`.lib`/`.exp`/`.pch`; exclude
`Intermediate/`, `Saved/`, `DerivedDataCache/`, `Build/`, `.uproject`, `.env`, editor/dev configs,
sources, headers and internal docs; enable pak signing/encryption where appropriate while
remembering the key ships to clients; keep real secrets off the client.

## 5. Dependency and license

- Adapter: `integrations/unreal/scan-unreal.mjs` uses only the Node.js (>= 22) standard library.
  No npm dependency, no native module, no external Unreal tool is required or bundled.
- The synthetic fixture `fixtures/unreal-demo/` (including `build-pak.mjs`, `pak-src/`, the
  generated `Game-Windows.pak`, and the release tree) is first-party and invented for NREA; all
  "sensitive" values are synthetic placeholders (`DEMO_ONLY_NOT_A_REAL_SECRET_0000`). No personal
  paths, credentials, or real game assets are included.
- The `.pak` layout was implemented from the public Unreal Engine pak format description and
  cross-checked against the format tables of open-source Unreal pak tooling for layout reference
  only; no third-party code is vendored, imported, or required. NREA itself is MIT.

## 6. Reproduction

From the repository root (Windows PowerShell):

```powershell
node fixtures/unreal-demo/build-pak.mjs
node --test fixtures/unreal-demo/test-fixture.mjs
node --test integrations/unreal/scan-unreal.test.mjs
node integrations/unreal/scan-unreal.mjs fixtures/unreal-demo/release/Game --json benchmarks/raw/unreal-demo/pak-scan.json --fail-on high
node integrations/unreal/scan-unreal.mjs fixtures/unreal-demo/release/Game/Content/Paks/Game-Windows.pak --json benchmarks/raw/unreal-demo/pak-single-scan.json --fail-on high
powershell -ExecutionPolicy Bypass -File scripts/unreal-e2e.ps1
```

The adapter commands exit `1` on the fixture because it contains high-severity findings. To run the
core scanner on the fixture release tree manually:

```powershell
target\release\nrea.exe scan fixtures/unreal-demo/release/Game --json benchmarks/raw/unreal-demo/scan-fixture.json
target\release\nrea.exe report --input benchmarks/raw/unreal-demo/scan-fixture.json --format html --output benchmarks/results/unreal-demo-dashboard.html
```
