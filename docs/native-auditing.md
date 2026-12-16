# Native binary auditing (PE/ELF)

Status: **Supported** for read-only, bounded PE/ELF metadata auditing
(verified on Windows 11 with first-party fixture binaries in
`fixtures/native-audit-demo/`). **Unsupported**: Mach-O inspection (planned),
disassembly, decompilation, unpacking, execution, and binary rewriting. NREA
reports metadata-level debug exposure and adds integrity evidence; it never
executes or modifies native binaries.

This document describes what `nrea scan` checks in PE and ELF binaries, the
exact parser bounds and fail-closed behavior, the findings, measured fixture
results, honest limitations, and how to rebuild releases without native debug
metadata. For build-level hardening measurements see
[`docs/native-hardening.md`](native-hardening.md).

Parser bounds and fail-closed behavior (verified by
`crates/nrea-scan/src/native.rs` unit tests and
`crates/nrea-cli/tests/native_audit.rs`): native files up to 256 MiB, at most
96 PE sections and 64 PE debug-directory entries, at most 4,096 ELF sections,
4 MiB ELF section-name string table, 4 KiB CodeView/debuglink path reads, and
strictly bounded header/section reads. Corrupt, empty, truncated, oversized,
unsupported (Mach-O), or internally inconsistent native candidates mark the
scan **incomplete** (`completeness.complete=false` plus limitations, notes,
and capability detail) — never silently clean.

## What is audited

### Classification

Native inspection runs for files whose relative path has a recognized native
extension and whose magic bytes are then validated by the parser:

- PE: `.exe`, `.dll`, `.sys`
- ELF: `.so` (including versioned names such as `libdemo.so.1`), `.elf`, `.out`
- Mach-O extensions (`.dylib`, `.macho`) are recognized as native candidates
  but reported as **unsupported/planned** and mark the scan incomplete.

Extensionless native executables (for example a Linux binary named `quote`)
are not classified or parsed; this keeps arbitrary release files from being
parsed by magic alone. Files with recognized extensions that do not start
with `MZ` or ELF magic are reported as uninspectable native candidates
(`completeness.complete=false`), not silently skipped.

### Loose release-tree rules still apply

Existing release-tree rules continue to apply to native releases: shipped
source files (`NREA-SRC-001`), development configuration (`NREA-CFG-001`),
internal documentation (`NREA-DOC-001`), loose debug symbol files such as
`.pdb` (`NREA-DBG-001`), architecture advisories (`NREA-ARCH-001`), and the
missing-manifest advisory (`NREA-INT-001`). Native binaries themselves are
binary assets: they are included in the asset inventory and are not treated
as text or source files.

### Inside PE images

NREA opens the file read-only and reads only bounded header and metadata
regions (never the whole file):

1. **DOS/PE validation**: file length at least 64 bytes, `MZ` magic,
   `e_lfanew` at offset `0x3C` at least `0x40` and within the file, `PE\0\0`
   signature, and a 20-byte COFF header.
2. **COFF header**: machine, section count, `PointerToSymbolTable`,
   `NumberOfSymbols`, `SizeOfOptionalHeader`, and characteristics. At least
   one section must be declared.
3. **Optional header**: magic must be PE32 (`0x10b`) or PE32+ (`0x20b`);
   size must meet the 96-byte (PE32) or 112-byte (PE32+) minimum and lie
   within the file. `NumberOfRvaAndSizes` is read (clamped to 16 directories)
   and data directory 6 (`IMAGE_DIRECTORY_ENTRY_DEBUG`) is used when present.
4. **Section table**: up to 96 section headers (40 bytes each). Section
   names are sanitized; COFF string-table long names (`/nnn`) are resolved
   from the bounded string table when available (up to 256 bytes read) and
   otherwise mark the audit incomplete. Each section's raw file range
   (`PointerToRawData` + `SizeOfRawData`) is checked against the file length
   (except zero-sized sections).
5. **Debug sections**: section names beginning `.debug` or `.zdebug`, or
   named `.stab`, `.stabstr`, or `.pdb`, produce `NREA-NATIVE-001`. Only
   names and raw byte sizes are reported; section contents are not read.
6. **COFF symbol table**: a non-zero `PointerToSymbolTable` and
   `NumberOfSymbols` produce `NREA-NATIVE-003` with the declared symbol count
   and 18-byte-per-entry table size. The symbol table range is checked
   against the file length; symbol names are not read.
7. **Debug directory and CodeView**: each 28-byte debug directory entry is
   inspected (up to 64 entries). `IMAGE_DEBUG_TYPE_CODEVIEW` (type 2) records
   are read from `PointerToRawData` (or the RVA-mapped file offset) up to
   4,096 bytes. `RSDS` (24-byte header + GUID/age + NUL-terminated path) and
   `NB10` (16-byte header + NUL-terminated path) are parsed. A non-empty PDB
   reference produces `NREA-NATIVE-002`. Evidence contains only the sanitized
   basename (for example `'native-audit-debug.pdb'`) and notes when directory
   components were redacted; the raw path is never stored or echoed.
   Other debug types (for example Repro type 16 or PGO type 13) are counted
   as entries but do not produce findings. Exported symbol names, Rich header
   data, and resource/version metadata are not inspected.

### Inside ELF images

NREA opens the file read-only and reads the ELF header, bounded section
header table, bounded section-name string table, and bounded
`.gnu_debuglink` content:

1. **Identification**: `\x7fELF`, class 32-bit (`1`) or 64-bit (`2`),
   little-endian (`1`) or big-endian (`2`), identification version `1`.
2. **ELF header**: standard 52-byte (ELF32) or 64-byte (ELF64) header;
   section header offset, entry size, count, and section-name table index
   are read with endianness awareness. A missing section header table
   (`e_shoff == 0`) is reported as uninspectable/incomplete because
   section-level metadata cannot be checked.
3. **Section header table**: entry size must be at least 40 (ELF32) or 64
   (ELF64) and at most 256 bytes; declared count is validated against the
   file length, extended numbering (`e_shnum == 0`, `SHN_XINDEX`) is
   supported, and inspection is capped at 4,096 sections. Above the cap the
   audit is marked truncated and incomplete.
4. **Section-name string table**: `e_shstrndx` (or section 0 `sh_link` for
   extended numbering) must be in range; the table type is checked
   (`SHT_STRTAB`) and its size/offset must lie within the file. At most 4 MiB
   is read; names beyond the cap, out-of-range name offsets, missing
   `e_shstrndx == 0`, and unterminated names mark the audit incomplete.
5. **Section data bounds**: every non-`SHT_NOBITS` section with non-zero size
   must have `sh_offset + sh_size` within the file; otherwise the audit is
   marked incomplete.
6. **Debug sections**: section names beginning `.debug` or `.zdebug`, or
   named `.stab`, `.stabstr`, or `.pdb`, produce `NREA-NATIVE-001` with
   section names (up to 8) and total declared size. Section contents are not
   read.
7. **Symbol tables**: a `.symtab` section with non-zero size produces
   `NREA-NATIVE-004`. The evidence reports the entry count derived from
   `sh_size / sh_entsize`, the `.symtab` byte size, and the `.strtab` byte
   size when present; symbol names are not read. Normal dynamic-linking
   sections (`.dynsym`, `.dynstr`) are not flagged.
8. **Debug link**: a non-empty `.gnu_debuglink` section is read up to 4,096
   bytes and the NUL-terminated debug file name produces `NREA-NATIVE-002`.
   Evidence contains only the sanitized basename (and notes redacted
   directory components if any); the referenced debug file is not opened or
   followed.
9. **Build ID**: a non-empty `.note.gnu.build-id` section is recorded as
   present in the audit result but does **not** produce a finding (it is a
   build identifier, not debug metadata). Stripped binaries that retain only
   dynamic symbols and a build ID produce zero native findings.

## Findings

All native findings use category `debug-symbol-exposure`, origin
`builtin-scanner`, path = relative file path inside the release root, and id
`<rule_id>:<relative path>`.

| Rule | Severity | Format | What triggers it | Evidence |
| --- | --- | --- | --- | --- |
| `NREA-NATIVE-001` | Medium | PE, ELF | Debug sections present (`.debug*`, `.zdebug*`, `.stab`, `.stabstr`, `.pdb`). | Count, total bytes, up to 8 sanitized section names. |
| `NREA-NATIVE-002` | High | PE, ELF | PE debug directory CodeView (`RSDS`/`NB10`) PDB reference, or ELF `.gnu_debuglink` reference. | Reference count, sanitized basename(s), redaction note; directory components are never echoed. |
| `NREA-NATIVE-003` | Medium | PE | Non-zero COFF symbol table pointer and symbol count. | Declared symbol count and table byte size; no symbol names read. |
| `NREA-NATIVE-004` | Medium | ELF | `.symtab` section with non-zero size. | Symbol entry count, `.symtab` bytes, `.strtab` bytes when present; no symbol names read. |

Report details:

- A capability entry with id `native-binary-metadata`, status `supported`, is
  always present. When no native candidates are present its detail says so;
  otherwise it reports inspected PE/ELF counts, how many binaries could not
  be inspected, and the native finding count, and notes when bounds or
  inconsistent metadata made native results incomplete.
- Findings are sorted deterministically (severity, path, rule id, id) with all
  other NREA findings. Policy `scan.ignore_globs` applies to native findings
  by their relative file path like any other finding.
- `nrea protect` copies native binaries byte-for-byte and writes the manifest;
  it does not rewrite binaries, so native findings remain in the staged
  output and the policy gate stays red if high native findings remain. This
  is deliberate and honest: NREA does not silently modify runtime code.
  Rebuild release binaries to clear native findings.

## Parser bounds and fail-closed behavior

Implementation: `crates/nrea-scan/src/native.rs` (standard library only; no
new dependencies).

| Bound | Value | Behavior when exceeded |
| --- | --- | --- |
| Native file size | 256 MiB | Rejected as uninspectable; scan incomplete. Empty files are rejected. |
| PE sections | 96 | First 96 inspected; audit marked truncated and incomplete. |
| PE debug directory entries | 64 | First 64 inspected; audit marked truncated and incomplete. |
| PE optional header read | 4,096 bytes | Only the bounded prefix needed for magic, counts, and directory 6 is read; size must still fit the file. |
| PE CodeView data read | 4,096 bytes | Data is capped; a PDB path without NUL within the cap marks the audit truncated and incomplete. |
| PE COFF long-name read | 256 bytes | Unresolvable `/nnn` section names mark the audit incomplete. |
| ELF sections | 4,096 | First 4,096 inspected; audit marked truncated and incomplete. |
| ELF section header entry size | 40/64..=256 bytes | Rejected as malformed; scan incomplete. |
| ELF section-name string table | 4 MiB | Bounded prefix read; audit marked truncated and incomplete. |
| ELF `.gnu_debuglink` read | 4,096 bytes | Bounded read; oversized section marks the audit truncated and incomplete. |

Additional fail-closed rules:

- Top-level structural failures (empty file, unrecognized magic, Mach-O,
  truncated headers/section tables, unsupported PE optional-header magic,
  unsupported ELF class/endianness/version, out-of-range ELF section-name
  table index) return an inspection error: the scan records a per-file
  `completeness.notes` entry (`Native binary '<path>' could not be inspected:
  ...`), increments the failure count in the `native-binary-metadata`
  capability, adds a limitation, and sets `completeness.complete = false`.
  No findings are invented for that file.
- Inconsistent metadata inside an otherwise parseable image (PE debug
  directory RVA unmapped, malformed/unknown CodeView record, zero-sized
  CodeView entry, empty PDB path, out-of-range section raw data or COFF
  symbol table, ELF section data out of bounds, missing/out-of-range section
  names, empty/unterminated `.gnu_debuglink`) sets `incomplete` and adds
  per-file notes, while findings from other metadata in the same binary
  survive. Bounds hits set `truncated` as well.
- All reads use bounded `seek` + `read_exact` with checked offset arithmetic
  and size caps; the parser never allocates based on unbounded declared
  lengths. Malformed and mutated inputs are covered by unit tests and must
  never panic.
- No binary is executed, disassembled, decompiled, unpacked, extracted, or
  rewritten. External PDB/debug files are never opened or followed.

## Measured fixture results

All numbers below are **MEASURED** on the recorded toolchains and committed
fixture binaries. Sizes and SHA-256 hashes are recorded in
`benchmarks/raw/native-audit-demo/build-info.json`; scan/protect/verify/compare
evidence is under `benchmarks/raw/native-audit-demo/` and rendered to
`benchmarks/results/native-audit-demo-dashboard.html`.

Toolchain (MEASURED):

- PE: MSVC `cl.exe` 19.44.35230 for x64 (Visual Studio Build Tools
  14.44.35207), flags `/O2 /MT /Brepro`; debug variant adds `/Zi` and linker
  `/DEBUG /PDBALTPATH:native-audit-debug.pdb /Brepro /INCREMENTAL:NO`;
  stripped variant omits `/Zi` and `/DEBUG`.
- ELF: `gcc (Ubuntu 13.3.0-6ubuntu2~24.04.2) 13.3.0`, GNU ld/strip/objcopy
  2.42, WSL2 Linux `6.18.58.1-microsoft-standard-WSL2 x86_64`; debug/symbols
  variants `-O2` (+ `-g` for debug), stripped `-O2 -s`, debuglink built with
  `objcopy --only-keep-debug`, `strip --strip-all`, and
  `objcopy --add-gnu-debuglink=native-audit-debuglink.debug`. All ELF builds
  use `-fdebug-prefix-map=<work>=. -ffile-prefix-map=<work>=.` and
  `-Wl,--build-id=sha1` so no personal/build paths are embedded.
- `rustc 1.100.0 (0ef1bc386 2026-11-09)` and WSL `gcc` were both available;
  the PE fixture uses MSVC `cl` because it produces a clean stripped PE
  without a CodeView debug directory. (In a local probe, `rustc
  -C debuginfo=0 -C strip=symbols` on `x86_64-pc-windows-msvc` still emitted
  a CodeView debug directory; always re-scan release binaries after changing
  toolchains or flags.)
- `nrea 0.2.0`.

### Per-binary measurements

| Fixture binary | Bytes | Sections | Debug sections | Symbol table / debug reference | Native findings |
| --- | ---: | ---: | ---: | --- | --- |
| `release/baseline/win/native-audit-debug.exe` (MSVC debug) | 495,104 | 6 | 0 | CodeView RSDS PDB reference `native-audit-debug.pdb`; COFF symbols 0 | `NREA-NATIVE-002` High |
| `release/stripped/win/native-audit-stripped.exe` (MSVC release) | 140,800 | 6 | 0 | no CodeView PDB reference; COFF symbols 0 | none |
| `release/baseline/linux/native-audit-debug.elf` (`gcc -O2 -g`) | 18,568 | 39 | 8 (1,916 bytes) | `.symtab` 37 entries / 888 bytes; `.strtab` 514 bytes; build-id present | `NREA-NATIVE-001` Medium, `NREA-NATIVE-004` Medium |
| `release/baseline/linux/native-audit-symbols.elf` (`gcc -O2`) | 16,024 | 31 | 0 | `.symtab` 37 entries / 888 bytes; `.strtab` 514 bytes; build-id present | `NREA-NATIVE-004` Medium |
| `release/baseline/linux/native-audit-debuglink.elf` (stripped + debuglink) | 14,592 | 30 | 0 | `.gnu_debuglink` -> `native-audit-debuglink.debug` (36 bytes); no `.symtab`; build-id present | `NREA-NATIVE-002` High |
| `release/stripped/linux/native-audit-stripped.elf` (`gcc -O2 -s`) | 14,472 | 29 | 0 | no `.symtab`; no `.gnu_debuglink`; build-id present | none |
| `release/synthetic/native-audit-synthetic.exe` (synthetic PE32+) | 2,344 | 3 | 1 (`.debug`, 256 bytes) | COFF symbol table 2 entries (36 bytes); CodeView RSDS generic absolute placeholder path ending in `synthetic-app.pdb` (directory redacted in evidence) | `NREA-NATIVE-001` Medium, `NREA-NATIVE-002` High, `NREA-NATIVE-003` Medium |

The ELF debug binary's eight debug sections are `.debug_aranges`,
`.debug_info`, `.debug_abbrev`, `.debug_line`, `.debug_str`,
`.debug_line_str`, `.debug_loclists`, and `.debug_rnglists` (matching the
GCC 13 Ubuntu 24.04 defaults also recorded in `docs/native-hardening.md`).

### Scan, protect, verify, compare (MEASURED)

| Step | Result |
| --- | --- |
| Fixture self-test (`fixtures/native-audit-demo/self-test.ps1`) | `native-audit-demo self-test: 9/9 checks passed` (2 PE self-test + 2 PE default + 1 synthetic PE magic + 4 ELF self-test via WSL); `self-test.sh` `4/4` ELF checks passed. |
| `nrea scan release/baseline` | 4 files, 544,288 bytes; 6 findings total: high 2, medium 3, low 1 (missing manifest); 5 native findings; exit 1; `completeness.complete=true`; capability: `Inspected 4 native binary/binaries (1 PE, 3 ELF; 0 could not be inspected) with 5 native metadata finding(s)`. |
| `nrea scan release/stripped` | 2 files, 155,272 bytes; 1 finding total: low 1 (missing manifest); 0 native findings; exit 0; `completeness.complete=true`; capability: `Inspected 2 native binary/binaries (1 PE, 1 ELF; 0 could not be inspected) with 0 native metadata finding(s)`. |
| `nrea scan release/synthetic` | 1 file, 2,344 bytes; 4 findings total: high 1, medium 2, low 1; 3 native findings (`001`, `002`, `003`); exit 1; `completeness.complete=true`; capability reports 1 PE, 3 native findings. |
| `nrea protect release/baseline` | Copied 4 files (544,288 bytes), removed 0, archived 0, manifest written; findings 6 -> 5 (missing-manifest low cleared; 5 native findings remain); exit 1 (high 2 remain). PE/ELF bytes unchanged. |
| `nrea verify protected-baseline` | OK: expected 4, verified 4, missing 0, modified 0, unexpected 0; integrity-only (no signature). |
| `nrea scan protected-baseline` | 6 files (includes manifest/actions metadata), 546,708 bytes; 5 findings (high 2, medium 3), all `NREA-NATIVE-*`; `completeness.complete=true`. |
| `nrea protect release/stripped` | Copied 2 files (155,272 bytes), removed 0, archived 0, manifest written; findings 1 -> 0; exit 0. |
| `nrea verify protected-stripped` | OK: expected 2, verified 2; integrity-only. |
| `nrea scan protected-stripped` | 4 files, 157,156 bytes; 0 findings. |
| `nrea compare baseline stripped` | 4 -> 2 files, 544,288 -> 155,272 bytes (delta −389,016); findings 6 -> 1 (resolved 5, remaining 1); exit 0. |

### Test coverage

- `crates/nrea-scan/src/native.rs`: **15** unit tests covering candidate
  extension classification, debug-path sanitization/redaction, synthetic PE32
  and PE32+ with RSDS/NB10 CodeView records, debug sections, COFF symbol
  table, clean PE, bad debug-directory range, section cap, corrupt/truncated
  and mutated PE inputs, synthetic ELF64 debug/stripped/ELF32 big-endian
  inputs, ELF section cap, corrupt/unsupported ELF inputs, Mach-O rejection,
  oversized/empty files. All 15 pass; all 57 `nrea-scan` unit tests pass.
- `crates/nrea-cli/tests/native_audit.rs`: **5** integration tests using the
  committed fixture: baseline vs stripped scans, synthetic PE findings and
  path redaction, protect/verify byte-preservation and honest remaining
  findings, corrupt/unsupported candidates marking the scan incomplete, and
  corrupt-next-to-valid keeping valid findings. All 5 pass.
- Full workspace verification in an isolated target directory:
  `cargo test --workspace` passed 189 tests across 29 suites with 0 failures;
  `cargo clippy -p nrea-scan -p nrea-cli --all-targets -- -D warnings` and
  `cargo fmt --all -- --check` passed.
- Fixture binaries are committed; tests and the e2e script require no
  compiler or WSL. Rebuilding fixtures requires MSVC Build Tools and WSL
  `gcc`/`binutils` (documented in `fixtures/native-audit-demo/README.md`).

## Recommended release settings

1. Build release native binaries without debug information: for GCC/Clang
   use `-O2 -s` (or `strip --strip-debug`/`strip --strip-all` on a copy),
   for MSVC omit `/Zi` and `/DEBUG` in release links and keep PDBs in a
   private symbol store, and for Rust verify the linked PE/ELF with
   `nrea scan` after changing `-C debuginfo`/`-C strip` flags. See
   [`docs/native-hardening.md`](native-hardening.md) for measured flags
   (visibility, stack protector, fortify, LTO, RELRO/NOW) and their limits.
2. Do not ship `.pdb`, `.debug`, `.sym`, `.dbg` files or separate debug
   files referenced by `.gnu_debuglink`; archive them privately for
   crash symbolication. `/PDBALTPATH` only rewrites the path embedded in the
   PE debug directory — it does not remove the debug reference, and NREA
   still reports it.
3. Keep secrets, authoritative pricing, and entitlement decisions
   server-side. Stripping removes metadata and symbol names, not runtime
   strings, logic, or executable code.

## Honest limitations

- **Metadata/section-level only.** NREA parses headers, section tables, PE
  debug-directory CodeView records, ELF `.gnu_debuglink`, and section
  presence/sizes. It does not disassemble, decompile, disassemble DWARF, read
  symbol names, or analyze code, strings, relocations, or exported names.
- **Not protection.** Native findings describe observable debug exposure;
  fixing them raises reverse-engineering effort but does not protect code.
  Stripped binaries remain executable and fully analyzable; disassembly,
  decompilation, tracing, and patching remain possible. NREA does not claim
  native code protection or rewriting (`binary-rewriting` capability stays
  `unsupported`).
- **Packer/obfuscator/protector out of scope.** Packed, encrypted, or
  obfuscated binaries may have no section table or unusual headers and will
  be reported as incomplete/uninspectable rather than unpacked. NREA does
  not detect or unpack packers.
- **Heuristics and supported formats.** Debug section detection is by
  section name (`.debug*`, `.zdebug*`, `.stab*`, `.pdb`). PE CodeView records
  support `RSDS` and `NB10`; unknown CodeView signatures mark the audit
  incomplete rather than guessing. ELF requires a section header table;
  binaries with section headers stripped entirely are reported incomplete.
  Mach-O is not parsed (planned/unsupported). Extensionless native
  executables are not classified. PE exports, Rich header, and managed .NET
  IL metadata are not inspected; .NET PE assemblies are parsed only as PE
  metadata and may report CodeView PDB references or debug sections.
- **External debug files are not followed.** `.gnu_debuglink`/PDB references
  are reported by sanitized basename only; NREA never resolves or opens the
  referenced file.
- **Bounds can make results incomplete.** Very large or hostile binaries may
  hit section/debug-directory/string-table caps; the scan reports
  `completeness.complete=false` and does not claim findings for uninspected
  metadata.
- **`protect` does not rewrite binaries.** Native findings remain in staged
  output by design; rebuild release binaries to clear them.

## Reproduction

From the repository root:

```powershell
# Fixture self-test (PE natively; ELF via WSL when available)
powershell -NoProfile -ExecutionPolicy Bypass -File fixtures/native-audit-demo/self-test.ps1

# Rebuild fixtures (requires MSVC Build Tools and WSL gcc/binutils)
powershell -NoProfile -ExecutionPolicy Bypass -File fixtures/native-audit-demo/build.ps1 `
  -ReportPath benchmarks/raw/native-audit-demo/build-info.json

# Unit and integration tests (no compiler/WSL required; committed fixtures)
cargo test -p nrea-scan native::
cargo test -p nrea-cli --test native_audit

# Full end-to-end evidence and dashboard
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/native-audit-e2e.ps1
```

On Linux/WSL the ELF fixture self-test can also be run with:

```bash
bash fixtures/native-audit-demo/self-test.sh
```

The e2e script builds `target\release\nrea.exe` if missing or older than the
native scanner sources (retrying if another build holds the target), runs the
fixture self-test, scans baseline/stripped/synthetic trees, runs
`protect`/`verify`/`compare`, writes sanitized raw JSON/text under
`benchmarks/raw/native-audit-demo/`, renders
`benchmarks/results/native-audit-demo-dashboard.html` with `nrea report`, and
fails if any raw evidence or dashboard file contains a drive, user, temp, or
repository absolute path.

## Fixture and evidence

- `fixtures/native-audit-demo/src/native_audit_demo.c`: first-party synthetic
  C program (deterministic seat-quote calculation and 5-check self-test).
- `fixtures/native-audit-demo/build.ps1`: builds the MSVC PE variants and WSL
  ELF variants in temporary directories, generates the deterministic
  synthetic PE parser fixture, checks binaries for personal/local path
  leakage, and optionally writes `build-info.json`.
- `fixtures/native-audit-demo/self-test.ps1` and `self-test.sh`: functional
  self-tests for the committed fixture binaries.
- `benchmarks/raw/native-audit-demo/`: `build-info.json`, `summary.json`,
  `fixture-self-test.txt`, `scan-{baseline,stripped,synthetic}.json`,
  `scan-protected-{baseline,stripped}.json`,
  `protect-{baseline,stripped}.json`, `verify-{baseline,stripped}.json`, and
  `compare-baseline-stripped.json`.
- `benchmarks/results/native-audit-demo-dashboard.html`: dashboard generated
  by `nrea report`.

## Toolchain and license

The fixture source and generated binaries are first-party synthetic artifacts
released under the repository's MIT license. Build toolchains are used only
to compile the fixtures and are not vendored or redistributed: MSVC Build
Tools (`cl.exe` 19.44.35230, PE fixtures built with `/MT` static CRT) and GCC
13.3.0 / GNU binutils 2.42 (ELF fixtures). No third-party source code is
included in the fixture, and no real secrets, credentials, customer data, or
personal paths are present.
