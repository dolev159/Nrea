# Native binary auditing (PE/ELF/Mach-O)

Status: **Supported** for read-only, bounded PE/ELF/Mach-O metadata auditing
(verified on Windows 11 with first-party synthetic/fixture binaries in
`fixtures/native-audit-demo/`, `fixtures/macho-audit-demo/`, and
`fixtures/native-exports-demo/`). **Unsupported**: disassembly, decompilation,
unpacking, execution by the scanner, signing verification, and binary rewriting.
The historical Mach-O measurements use synthetic fixtures. Development builds
also cover [macOS app bundles](#macos-app-bundles) and compiler-generated
objects. The Mach-O exports trie is not inspected. NREA reports metadata-level debug and
exported-symbol exposure and adds integrity evidence; it never executes or
modifies native binaries.

This document describes what `nrea scan` checks in PE, ELF, and Mach-O
binaries, the exact parser bounds and fail-closed behavior, the findings,
measured fixture results, honest limitations, and how to rebuild releases
without native debug metadata. For build-level hardening measurements see
[`docs/native-hardening.md`](native-hardening.md).

## Rust shared library replay

Development checkout, Linux x86_64, Rust with bundled `rust-lld` and Python 3:

```bash
python3 scripts/rust-abi-check.py
cargo test -p nrea-cli --test native_audit rust_cdylib
```

The Python replay compiles the same [first-party source](../fixtures/rust-abi-demo/quote.rs) three times in temporary storage. Each build uses a fixed optimization level. The fixture is a small, allocation-free Rust library with a C calling convention. The replay checks the exact named exports using the fixture ELF reader, looks up the helpers via the dynamic loader, and calls `quote_cents` against fixed prices, discount thresholds, invalid tiers and seat limits. Only the replay executes freshly built fixture code; NREA never loads the scanned libraries.

**MEASURED** ([raw flags, versions and hashes](../benchmarks/raw/README.md)): stripping removed the symbol table and debug sections but left all three public names. Omitting the helpers' `no_mangle` attributes left only the required entry point. A real consumer of either removed helper would break. Decide and test the public ABI **before** reducing exports. Pricing logic is still in every build. Performance, other targets and AI reconstruction are **NOT MEASURED**.

The separate Cargo regression compiles both stripped variants on x86_64 Linux GNU, scans the versioned files and checks that both retain a low-level export advisory (`NREA-NATIVE-007`), with the correct names and counts, and no debug/symbol-table findings. It does not compare toolchain-dependent hashes.

## Parser bounds

Parser bounds and fail-closed behavior (verified by
`crates/nrea-scan/src/native.rs` unit tests and
`crates/nrea-cli/tests/native_audit.rs`): native files up to 256 MiB, at most
96 PE sections, 64 PE debug-directory entries, 10,000 PE export names, a
4 MiB PE export directory, 256-byte PE exported-name reads, at most 4,096
ELF sections, 4 MiB ELF section-name string table, 20,000 ELF `.dynsym`
symbols, 4 MiB ELF `.dynstr`, 4 KiB CodeView/debuglink path reads, at most
64 exported names reported per finding, at most 4,096 Mach-O load commands
and 4,096 sections per image/slice, 4 MiB Mach-O load-command bytes per
image/slice, at most 32 fat/universal slices, and strictly bounded
header/section reads. Corrupt, empty, truncated, oversized, unsupported, or
internally inconsistent native candidates mark the scan **incomplete**
(`completeness.complete=false` plus limitations, notes, and capability
detail) — never silently clean.

## What is audited

### Classification

Native inspection normally uses recognized extensions followed by magic checks:

- PE: `.exe`, `.dll`, `.sys`
- ELF: `.so` (including versioned names such as `libdemo.so.1`), `.elf`, `a.out`
- Mach-O: `.dylib`, `.macho`, `.bundle`, `.o` (thin 32/64-bit, little/big
  endian, and fat/universal binaries; parser magic is still validated)

Files with recognized native extensions that do not start with `MZ`, ELF magic,
or a recognized Mach-O/fat magic are reported as uninspectable native candidates
(`completeness.complete=false`), not silently skipped. A `.out` file that is
not named `a.out` and does not carry native magic is treated as ordinary
content, because `.out` is also used for compiler and analyzer expected-output
text. Git bundles (`# v2 git bundle` / `# v3 git bundle`) and Mercurial
bundles (`HG10`/`HG20`) named `.bundle` are not treated as Mach-O candidates.

### macOS app bundles

**Development only.** Run `nrea scan Demo.app --json app.json` or scan its parent directory. The scanner checks the first four bytes of dotless files directly in `Contents/MacOS` at the scan root or under a directory ending in `.app`. Matching is ASCII case-insensitive. Thin and universal Mach-O magic selects the existing bounded parser; a matching but truncated header marks the report incomplete. Shorter files, shell launchers and unrelated data without matching magic are ignored by this check. Dotted names still follow normal extension rules. This is a layout heuristic, not `Info.plist` parsing, signature validation or verification of which file the OS launches. Arbitrary extensionless files elsewhere, including framework binaries and Linux programs, are not classified.

```bash
cargo test -p nrea-cli --test native_audit extensionless
python scripts/macho-toolchain-check.py
```

The portable layout test uses synthetic thin and universal modules plus negative controls. On macOS the same filter also runs a Clang test: compile the existing first-party C fixture with and without debug info, link the release object as a dotless app executable, scan, stage, verify and compare bytes. The test runs only its own compiled program before and after staging; the scanner never executes input. This is not a Finder launch or a signed app distribution test.

The separate Python replay requires `zig` on PATH. It builds arm64 and x86_64 Mach-O objects from that C source and checks architecture, debug sections and symbol tables using the existing independent fixture reader. Pass `--nrea /path/to/nrea` to require matching CLI findings for both pairs. [Recorded cross-build](../benchmarks/raw/README.md) used the object reader only, without a CLI. `-g0` removes debug info, not the linker's symbols.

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
   and data directory 0 (`IMAGE_DIRECTORY_ENTRY_EXPORT`) and data directory 6
   (`IMAGE_DIRECTORY_ENTRY_DEBUG`) are used when present.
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
   as entries but do not produce findings.
8. **Export directory**: when data directory 0 has a non-zero RVA and size,
   the 40-byte `IMAGE_EXPORT_DIRECTORY` header is mapped through the
   inspected sections and read through bounded reads. The declared export
   directory size is capped at 4 MiB (an oversized declaration is not
   inspected and marks the audit truncated and incomplete). The library name
   RVA, function address table (`NumberOfFunctions * 4`), name pointer table
   (`NumberOfNames * 4`), and ordinal table (`NumberOfNames * 2`) are
   validated against section raw ranges. Up to 10,000 exported names are
   inspected; each name is read with a 256-byte bound and must be
   NUL-terminated, non-empty, and backed by file data. Ordinals must be
   below `NumberOfFunctions`. A valid export directory with at least one
   readable name produces `NREA-NATIVE-006` (Low) with the library name,
   declared name/function counts, ordinal base, and up to 64 sanitized
   exported names (control characters, `/`, `\`, and `:` stripped; displayed
   names capped at 64 characters; remaining names summarized as
   `(+N more)`). Unmapped RVAs, inconsistent RVA/size pairs, zero tables,
   out-of-range ordinals, oversized/truncated names, or unreadable names mark
   the audit incomplete with notes and never invent findings. Rich header
   data, resource/version metadata, and .NET IL metadata are not inspected.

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
   size when present; `.symtab` symbol names are not read.
8. **Dynamic exports (`.dynsym`/`.dynstr`)**: a `.dynsym` section with
   non-zero size must have type `SHT_DYNSYM`, entry size 24 bytes (ELF64) or
   16 bytes (ELF32) up to 256 bytes, a size that is a multiple of the entry
   size, and file-backed data. The symbol count is capped at 20,000; the
   linked string table (`sh_link`) must be a non-empty in-range
   `SHT_STRTAB` section read up to 4 MiB. `SHN_UNDEF` imports and local
   symbols are skipped; defined global/weak symbols with readable,
   NUL-terminated, non-empty names are counted as exported symbols and up to
   64 sanitized names are reported. One or more defined exported symbols
   produce `NREA-NATIVE-007` (Low) with the declared `.dynsym` entry count,
   the defined-export count, and the sanitized name sample. Invalid links,
   wrong section types, malformed entry sizes, unreadable/unterminated names,
   or out-of-range tables mark the audit incomplete with notes; caps mark it
   truncated and incomplete. Undefined dynamic imports alone produce no
   finding.
9. **Debug link**: a non-empty `.gnu_debuglink` section is read up to 4,096
   bytes and the NUL-terminated debug file name produces `NREA-NATIVE-002`.
   Evidence contains only the sanitized basename (and notes redacted
   directory components if any); the referenced debug file is not opened or
   followed.
10. **Build ID**: a non-empty `.note.gnu.build-id` section is recorded as
    present in the audit result but does **not** produce a finding (it is a
    build identifier, not debug metadata). Stripped binaries that retain only
    undefined dynamic imports and a build ID produce zero native findings;
    stripped binaries that still define dynamic exports produce the Low
    `NREA-NATIVE-007` advisory.

### Inside Mach-O images

NREA opens the file read-only and reads bounded Mach-O headers, bounded load
commands, and inline section headers from the inspected load-command bytes;
section contents, symbol names, string tables, and code-signature blobs are
never read:

1. **Magic and header**: thin Mach-O 32/64-bit little-endian or big-endian
   (`MH_MAGIC`, `MH_CIGAM`, `MH_MAGIC_64`, `MH_CIGAM_64`) and fat/universal
   (`FAT_MAGIC`, `FAT_CIGAM`, `FAT_MAGIC_64`, `FAT_CIGAM_64`). Header fields
   `filetype`, `ncmds`, `sizeofcmds`, and `flags` are read with endianness
   awareness. `filetype == 0` is rejected; unknown filetypes above the known
   range mark the audit incomplete with a note. The header must fit in the
   slice/file, and `header_size + sizeofcmds` must lie within the slice/file;
   otherwise the candidate fails closed with an inspection error.
2. **Load commands**: up to 4,096 commands per image/slice; at most 4 MiB of
   load-command bytes are read. Every command must declare `cmdsize >= 8`,
   be a multiple of 4, fit within the declared `sizeofcmds`, and fit within
   the inspected command bytes. Invalid command sizes or gaps mark the audit
   incomplete (with a note) and stop command inspection; bounds hits mark the
   audit truncated and incomplete. Commands other than the ones below are
   ignored and their payloads are never echoed.
3. **Segments and sections**: `LC_SEGMENT` and `LC_SEGMENT_64` segment
   `fileoff + filesize` ranges must lie within the slice/file. Up to 4,096
   sections are inspected per image/slice; declared sections must fit in the
   segment command. Section names (and segment names) are sanitized before
   they appear in notes or evidence. Every non-zerofill section with non-zero
   size must have `offset + size` within the slice/file;
   `S_ZEROFILL`, `S_GB_ZEROFILL`, and `S_THREAD_LOCAL_ZEROFILL` sections are
   exempt from file-range checks.
4. **Debug sections**: a section in a `__DWARF` segment (or whose section
   segment field is `__DWARF`) or whose name starts with `__debug`,
   `__zdebug`, `.debug`, or `.zdebug` (or is `__DWARF`) produces
   `NREA-NATIVE-001` with sanitized section names (up to 8) and total declared
   bytes. Section contents are not read.
5. **Symbol table (`LC_SYMTAB`)**: `symoff`, `nsyms`, `stroff`, and `strsize`
   are read. `symoff + nsyms * nlist_size` (16 bytes per entry for 64-bit,
   12 bytes for 32-bit) and `stroff + strsize` are validated against the
   slice/file length. A non-zero `nsyms` produces `NREA-NATIVE-005` with the
   symbol count, table byte size, bytes-per-entry, and string-table size;
   symbol names are not read. `LC_SYMTAB` with zero symbols and normal
   dynamic-linking commands (`LC_DYSYMTAB`) are not flagged.
6. **Info-only commands**: `LC_UUID` sets the audit `build_id` flag and
   `LC_CODE_SIGNATURE` sets `has_code_signature`; both are range-checked but
   do **not** produce findings. Code signatures are not parsed or verified,
   and signature blobs are never read.
7. **Fat/universal binaries**: the fat header and architecture table are
   bounded (at most 32 slices inspected; table must fit the file). Each
   slice must start with a thin Mach-O magic (nested fat slices are not
   inspected and mark the audit incomplete), must lie within the file, and
   must not overlap the fat header table. Each slice is parsed with the same
   bounds as a thin image; slice notes are prefixed with the slice index.
   Findings are aggregated per rule across slices, with evidence stating
   `Mach-O universal binary (N slice(s))`; `fat_slices` records the number of
   inspected slices. Bad slices mark the audit incomplete while findings from
   other inspected slices survive.
8. **No rewriting or execution**: Mach-O binaries are never executed,
   disassembled, decompiled, bitcode-analyzed, signed, or rewritten.

## Findings

All native findings use category `debug-symbol-exposure`, origin
`builtin-scanner`, path = relative file path inside the release root, and id
`<rule_id>:<relative path>`.

| Rule | Severity | Format | What triggers it | Evidence |
| --- | --- | --- | --- | --- |
| `NREA-NATIVE-001` | Medium | PE, ELF, Mach-O | Debug sections present: PE/ELF `.debug*`, `.zdebug*`, `.stab`, `.stabstr`, `.pdb`; Mach-O `__DWARF` segment or `__debug*`/`__zdebug*`/`.debug*`/`.zdebug*` section names. | Count, total bytes, up to 8 sanitized section names. |
| `NREA-NATIVE-002` | High | PE, ELF | PE debug directory CodeView (`RSDS`/`NB10`) PDB reference, or ELF `.gnu_debuglink` reference. | Reference count, sanitized basename(s), redaction note; directory components are never echoed. |
| `NREA-NATIVE-003` | Medium | PE | Non-zero COFF symbol table pointer and symbol count. | Declared symbol count and table byte size; no symbol names read. |
| `NREA-NATIVE-004` | Medium | ELF | `.symtab` section with non-zero size. | Symbol entry count, `.symtab` bytes, `.strtab` bytes when present; no symbol names read. |
| `NREA-NATIVE-005` | Medium | Mach-O | `LC_SYMTAB` with non-zero `nsyms` (unstripped symbols). | Declared symbol count, table bytes, bytes per entry (16 for 64-bit / 12 for 32-bit), string-table bytes; no symbol names read. |
| `NREA-NATIVE-006` | Low | PE | Export directory (data directory 0) with at least one readable exported name. | Library name, declared name/function counts, ordinal base, up to 64 sanitized exported names (`(+N more)` beyond 64). |
| `NREA-NATIVE-007` | Low | ELF | `.dynsym` with at least one defined global/weak non-`SHN_UNDEF` named export. | Declared `.dynsym` symbol count, defined-export count, up to 64 sanitized exported names (`(+N more)` beyond 64); imports/local symbols skipped. |

Mach-O findings are Medium (there is no Mach-O equivalent of an embedded PDB
or `.gnu_debuglink` reference, so `NREA-NATIVE-002` is not emitted). PE and
ELF exported-symbol findings (`NREA-NATIVE-006`/`NREA-NATIVE-007`) are Low
advisories: exported names are often the intentional public API and are not
secrets, so normal stripped binaries with defined dynamic exports report a
Low advisory while the default `standard` profile (which fails on High
findings) keeps exit code 0. Mach-O Medium findings are reported but also do
not fail the default gate; use `--fail-on medium`, `--fail-on low`, or the
`hardened` profile when these advisories should gate.

Report details:

- A capability entry with id `native-binary-metadata`, status `supported`, is
  always present. When no native candidates are present its detail says so;
  otherwise it reports inspected PE/ELF/Mach-O counts (the Mach-O count is
  shown when Mach-O binaries were inspected), how many binaries could not be
  inspected, and the native finding count, and notes when bounds or
  inconsistent metadata made native results incomplete. It states that only
  headers, section tables, load commands, debug-directory metadata, PE
  export-directory names, and ELF `.dynsym` defined exports are inspected.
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
| PE export names | 10,000 | First 10,000 inspected; audit marked truncated and incomplete. |
| PE export directory declared bytes | 4 MiB | Oversized export directory is not inspected; audit marked truncated and incomplete. |
| PE exported-name read | 256 bytes | Name without NUL within the bound marks the audit truncated and incomplete. |
| Exported names reported per finding | 64 | Extra names are summarized as `(+N more)`; displayed name length capped at 64 characters. |
| ELF sections | 4,096 | First 4,096 inspected; audit marked truncated and incomplete. |
| ELF section header entry size | 40/64..=256 bytes | Rejected as malformed; scan incomplete. |
| ELF section-name string table | 4 MiB | Bounded prefix read; audit marked truncated and incomplete. |
| ELF `.dynsym` symbols | 20,000 | First 20,000 inspected; audit marked truncated and incomplete. |
| ELF `.dynsym` entry size | 16/24..=256 bytes | Rejected as malformed; audit marked incomplete. |
| ELF `.dynstr` bytes | 4 MiB | Bounded prefix read; audit marked truncated and incomplete. |
| ELF `.gnu_debuglink` read | 4,096 bytes | Bounded read; oversized section marks the audit truncated and incomplete. |
| Mach-O load commands | 4,096 per image/slice | First 4,096 inspected; audit marked truncated and incomplete. |
| Mach-O sections | 4,096 per image/slice | First 4,096 inspected; audit marked truncated and incomplete. |
| Mach-O load-command bytes | 4 MiB per image/slice | Bounded prefix read; audit marked truncated and incomplete. |
| Mach-O fat/universal slices | 32 | First 32 inspected; audit marked truncated and incomplete. |
| Mach-O file size | 256 MiB | Shared native file-size cap; rejected as uninspectable, scan incomplete. |

Additional fail-closed rules:

- Top-level structural failures (empty file, unrecognized magic, truncated
  headers/section tables, unsupported PE optional-header magic, unsupported
  ELF class/endianness/version, out-of-range ELF section-name table index,
  truncated Mach-O header/load-command range, Mach-O filetype 0, malformed or
  truncated fat Mach-O header/architecture table) return an inspection error:
  the scan records a per-file `completeness.notes` entry (`Native binary
  '<path>' could not be inspected: ...`), increments the failure count in the
  `native-binary-metadata` capability, adds a limitation, and sets
  `completeness.complete = false`. No findings are invented for that file.
- Inconsistent metadata inside an otherwise parseable image (PE debug
  directory RVA unmapped, malformed/unknown CodeView record, zero-sized
  CodeView entry, empty PDB path, out-of-range section raw data or COFF
  symbol table, PE export directory RVA unmapped, inconsistent export
  RVA/size, export directory smaller than 40 bytes or larger than 4 MiB,
  zero export function/name/ordinal table RVA, out-of-range export function
  or name tables, out-of-range export ordinals, unreadable/empty/unterminated
  export names or names over the 256-byte read bound, ELF section data out of
  bounds, missing/out-of-range section names, empty/unterminated
  `.gnu_debuglink`, `.dynsym` wrong type/malformed entry size/non-multiple
  size/out-of-range data, invalid or non-`SHT_STRTAB` or empty `.dynstr`
  link, unreadable/empty/unterminated defined export names, Mach-O invalid
  command size or declared-size gap, out-of-bounds
  segment/section/symbol/string/signature ranges, unrecognized Mach-O
  filetype, fat slice out of range/overlapping the fat table/nested fat) sets
  `incomplete` and adds per-file notes, while findings from other metadata in
  the same binary survive. Bounds hits set `truncated` as well.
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

### Mach-O fixture measurements (MEASURED)

Mach-O measurements use deterministic first-party synthetic binaries generated
by `fixtures/macho-audit-demo/build.py` (Python 3.12.10; no compiler, Xcode,
macOS, or real Mach-O binary involved) and `nrea 0.3.0`. Sizes and SHA-256
hashes are recorded in `benchmarks/raw/macho-audit-demo/build-info.json`;
scan/protect/verify/compare evidence is under
`benchmarks/raw/macho-audit-demo/` and rendered to
`benchmarks/results/macho-audit-demo-dashboard.html`.

| Fixture binary | Bytes | Format | Debug sections | Symbol table / info-only | Native findings |
| --- | ---: | --- | ---: | --- | --- |
| `release/baseline/macho/native-audit-debug.macho` | 960 | Mach-O 64-bit LE executable | 3 (224 bytes: `__debug_info`, `__debug_line`, `__debug_abbrev`) | `LC_SYMTAB` 3 symbols (48 bytes; 48-byte string table); `LC_UUID`, `LC_CODE_SIGNATURE` info-only | `NREA-NATIVE-001` Medium, `NREA-NATIVE-005` Medium |
| `release/baseline/macho/native-audit-symbols.macho` | 496 | Mach-O 64-bit LE executable | 0 | `LC_SYMTAB` 2 symbols (32 bytes; 32-byte string table); `LC_UUID` info-only | `NREA-NATIVE-005` Medium |
| `release/baseline/macho/native-audit-debug.dylib` | 544 | Mach-O 64-bit LE dylib | 1 (64 bytes: `__debug_info`) | `LC_SYMTAB` 1 symbol (16 bytes; 16-byte string table); `LC_UUID`, `LC_CODE_SIGNATURE` info-only | `NREA-NATIVE-001` Medium, `NREA-NATIVE-005` Medium |
| `release/baseline/macho/native-audit-fat.macho` | 8,656 | Fat/universal Mach-O (2 slices: debug+symbols x86_64, clean arm64) | 1 (96 bytes in debug slice) | `LC_SYMTAB` 2 symbols (32 bytes; 24-byte string table) in debug slice; `LC_UUID`, `LC_CODE_SIGNATURE` info-only | `NREA-NATIVE-001` Medium, `NREA-NATIVE-005` Medium (aggregated) |
| `release/stripped/macho/native-audit-stripped.macho` | 496 | Mach-O 64-bit LE executable | 0 | no `LC_SYMTAB`; `LC_UUID`, `LC_CODE_SIGNATURE` info-only | none |
| `release/stripped/macho/native-audit-stripped.dylib` | 288 | Mach-O 64-bit LE dylib | 0 | no `LC_SYMTAB`; `LC_UUID`, `LC_CODE_SIGNATURE` info-only | none |
| `release/synthetic/native-audit-object.o` | 564 | Mach-O 32-bit BE object (`MH_OBJECT`) | 2 (60 bytes: `__debug_info`, `__debug_line`) | `LC_SYMTAB` 4 symbols (48 bytes at 12 bytes/entry; 64-byte string table) | `NREA-NATIVE-001` Medium, `NREA-NATIVE-005` Medium |
| `release/synthetic/native-audit-bundle.bundle` | 424 | Mach-O 64-bit LE bundle (`MH_BUNDLE`) | 1 (24 bytes: `__debug_line`) | no `LC_SYMTAB`; `LC_UUID` info-only | `NREA-NATIVE-001` Medium |

| Step | Result |
| --- | --- |
| Fixture self-test (`fixtures/macho-audit-demo/self-test.py`) | `macho-audit-demo self-test: 10/10 checks passed` (presence, magic/header/load-command bounds, debug sections, `LC_SYMTAB` counts, fat slices, info-only commands, clean paths). |
| `nrea scan release/baseline` | 4 files, 10,656 bytes; 8 findings total: high 0, medium 7, low 1 (missing manifest); 7 native findings (`NREA-NATIVE-001` x3, `NREA-NATIVE-005` x4); exit 0; `completeness.complete=true`; capability: `Inspected 4 native binary/binaries (0 PE, 0 ELF, 4 Mach-O; 0 could not be inspected) with 7 native metadata finding(s)`. |
| `nrea scan release/stripped` | 2 files, 784 bytes; 1 finding total: low 1 (missing manifest); 0 native findings; exit 0; `completeness.complete=true`; capability: `Inspected 2 native binary/binaries (0 PE, 0 ELF, 2 Mach-O; 0 could not be inspected) with 0 native metadata finding(s)`. |
| `nrea scan release/synthetic` | 2 files, 988 bytes; 4 findings total: medium 3, low 1; 3 native findings (`001` x2, `005` x1); exit 0; `completeness.complete=true`; capability reports 2 Mach-O, 3 native findings. |
| `nrea protect release/baseline` | Copied 4 files (10,656 bytes), removed 0, archived 0, manifest written; findings 8 -> 7 (medium 7; missing-manifest low cleared; 7 native findings remain); exit 0 (Medium findings do not trip the default High gate). Mach-O bytes unchanged. |
| `nrea verify protected-baseline` | OK: expected 4, verified 4, missing 0, modified 0, unexpected 0; integrity-only (no signature). |
| `nrea scan protected-baseline` | 6 files (includes manifest/actions metadata), 13,070 bytes; 7 findings (medium 7), all `NREA-NATIVE-*`; `completeness.complete=true`. |
| `nrea protect release/stripped` | Copied 2 files (784 bytes), removed 0, archived 0, manifest written; findings 1 -> 0; exit 0. |
| `nrea verify protected-stripped` | OK: expected 2, verified 2; integrity-only. |
| `nrea scan protected-stripped` | 4 files, 2,663 bytes; 0 findings. |
| `nrea compare baseline stripped` | 4 -> 2 files, 10,656 -> 784 bytes (delta −9,872); findings 8 -> 1 (resolved 7, remaining 1); exit 0. |

### Exported-symbol fixture measurements (MEASURED)

Exported-symbol measurements use deterministic first-party synthetic binaries
generated by `fixtures/native-exports-demo/build.py` (Python 3.12.10; no
compiler, linker, WSL, or Xcode involved) and `nrea 0.4.0`. Sizes and SHA-256
hashes are recorded in `benchmarks/raw/native-exports-demo/build-info.json`;
scan/protect/verify/compare evidence is under
`benchmarks/raw/native-exports-demo/` and rendered to
`benchmarks/results/native-exports-demo-dashboard.html`.

| Fixture binary | Bytes | Format | Exported-symbol metadata | Native findings |
| --- | ---: | --- | --- | --- |
| `release/baseline/win/native-exports-pe.dll` | 1,536 | PE32+ with `.edata` export directory | Library `demo-pricing.dll`; 3 exported names (`DemoPricingEngine`, `ComputeQuote`, `InternalSeatRate`), ordinal base 1, 3 exported functions | `NREA-NATIVE-006` Low |
| `release/baseline/linux/native-exports-elf.so` | 704 | ELF64 `ET_DYN` with linked `.dynsym`/`.dynstr` | 4 `.dynsym` entries; 3 defined exports (`DemoPricingEngine`, `ComputeQuote`, weak `SeatRateLookup`); 1 undefined import (`__libc_start_main`) skipped; `.note.gnu.build-id` info-only | `NREA-NATIVE-007` Low |
| `release/stripped/win/native-exports-clean.dll` | 1,536 | PE32+ with `.text`/`.rdata` | no export directory | none |
| `release/stripped/linux/native-exports-clean.so` | 616 | ELF64 `ET_DYN` with `.dynsym`/`.dynstr` | only undefined dynamic imports (`__libc_start_main`, `strcmp`), 0 defined exports; `.note.gnu.build-id` info-only | none |
| `release/corrupt/native-exports-bad-export.dll` | 1,536 | PE32+ with export-directory RVA `0x7fff0000` | unmapped export directory -> incomplete, no finding | none (fail closed) |
| `release/corrupt/native-exports-bad-dynsym.so` | 704 | ELF64 with `.dynsym` linked to invalid section index `999` | invalid `.dynstr` link -> incomplete, no finding | none (fail closed) |

| Step | Result |
| --- | --- |
| Fixture self-test (`fixtures/native-exports-demo/self-test.py`) | `native-exports-demo self-test: 13/13 checks passed` (presence, PE32+ export directory/names, ELF64 `.dynsym`/`.dynstr` linkage and defined exports, clean controls, corrupt fixtures, byte hygiene). |
| `nrea scan release/baseline` | 2 files, 2,240 bytes; 3 findings total: high 0, medium 0, low 3 (2 native Low advisories + missing-manifest low); 2 native findings (`NREA-NATIVE-006`, `NREA-NATIVE-007`); exit 0; `completeness.complete=true`; capability: `Inspected 2 native binary/binaries (1 PE, 1 ELF; 0 could not be inspected) with 2 native metadata finding(s)`. |
| `nrea scan release/stripped` | 2 files, 2,152 bytes; 1 finding total: low 1 (missing manifest); 0 native findings; exit 0; `completeness.complete=true`; capability: `Inspected 2 native binary/binaries (1 PE, 1 ELF; 0 could not be inspected) with 0 native metadata finding(s)`. |
| `nrea scan release/corrupt` | 2 files, 2,240 bytes; 1 finding total: low 1 (missing manifest); 0 native findings; exit 0; `completeness.complete=false` (notes: unmapped PE export directory RVA, invalid ELF `.dynsym` string-table link, incomplete-inspection summary). |
| `nrea protect release/baseline` | Copied 2 files (2,240 bytes), removed 0, archived 0, manifest written; findings 3 -> 2 (Low native advisories remain); exit 0. Protected PE/ELF bytes SHA-256-identical to originals. |
| `nrea verify protected-baseline` | OK: expected 2, verified 2, missing 0, modified 0, unexpected 0; integrity-only (no signature). |
| `nrea scan protected-baseline` | 4 files (includes manifest/actions metadata), 4,108 bytes; 2 findings (low 2), both `NREA-NATIVE-*`; `completeness.complete=true`. |
| `nrea protect release/stripped` | Copied 2 files (2,152 bytes), removed 0, archived 0, manifest written; findings 1 -> 0; exit 0; bytes preserved. |
| `nrea verify protected-stripped` | OK: expected 2, verified 2; integrity-only. |
| `nrea scan protected-stripped` | 4 files, 4,025 bytes; 0 findings. |
| `nrea compare baseline stripped` | 2 -> 2 files, 2,240 -> 2,152 bytes (delta −88); findings 3 -> 1 (resolved 2, remaining 1); exit 0. |

### Test coverage

- `crates/nrea-scan/src/native.rs`: **27** unit tests covering candidate
  extension classification (including `.macho`, `.bundle`, `.o`), debug-path
  sanitization/redaction, synthetic PE32 and PE32+ with RSDS/NB10 CodeView
  records, debug sections, COFF symbol table, clean PE, bad debug-directory
  range, section cap, corrupt/truncated and mutated PE inputs, PE export
  directory parsing with sanitized names and 64-name reporting cap, PE export
  malformed/bad-RVA/oversized/huge-count/long-name/truncated fail-closed
  cases, synthetic ELF64 debug/stripped/ELF32 big-endian inputs, ELF section
  cap, corrupt/unsupported ELF inputs, ELF `.dynsym` defined global/weak
  exports vs skipped imports/local symbols, ELF `.dynsym` clean/undefined-only
  controls, ELF `.dynsym` symbol/name/strtab caps and malformed link/type/
  entsize/unterminated-name cases, ELF32 big-endian `.dynsym`, Mach-O 64-bit
  LE debug sections + `LC_SYMTAB`, clean stripped Mach-O with info-only
  `LC_UUID`/`LC_CODE_SIGNATURE`, Mach-O 32-bit big-endian object parsing,
  fat/universal 32/64 handling, Mach-O load-command/section caps,
  malformed/truncated Mach-O and fat errors, out-of-bounds section/symbol
  ranges, name sanitization and zerofill sections, Mach-O
  truncation/mutation fuzzing without panics, and oversized/empty files. All
  27 pass; all 69 `nrea-scan` unit tests pass.
- `crates/nrea-cli/tests/native_audit.rs`: **12** integration tests using the
  committed fixtures: PE/ELF baseline vs stripped scans, synthetic PE findings
  and path redaction, protect/verify byte-preservation and honest remaining
  findings, corrupt/unsupported candidates marking the scan incomplete,
  corrupt-next-to-valid keeping valid findings, Mach-O baseline vs stripped
  scans, Mach-O synthetic object/bundle fixtures, corrupt/truncated/fat Mach-O
  candidates marking the scan incomplete, Mach-O protect/verify
  byte-preservation, exported-symbol baseline/stripped scans (`NREA-NATIVE-006`
  and `NREA-NATIVE-007` Low advisories, clean controls), exports
  protect/verify byte preservation, and corrupt/truncated exports marking the
  scan incomplete. All 12 pass.
- Full workspace verification: `cargo test --workspace` passed 233 tests
  across 23 test suites with 0 failures; `cargo clippy --workspace
  --all-targets -- -D warnings` and `cargo fmt --all -- --check` passed.
- Historical fixture binaries are committed. The additional macOS-only
  app staging test requires Clang. Rebuilding PE/ELF fixtures requires MSVC Build
  Tools and WSL `gcc`/`binutils` (documented in
  `fixtures/native-audit-demo/README.md`); rebuilding Mach-O fixtures requires
  only Python 3 (documented in `fixtures/macho-audit-demo/README.md`); and
  rebuilding exported-symbol fixtures requires only Python 3 (documented in
  `fixtures/native-exports-demo/README.md`).

## Recommended release settings

1. Build release native binaries without debug information: for GCC/Clang
   use `-O2 -s` (or `strip --strip-debug`/`strip --strip-all` on a copy),
   for MSVC omit `/Zi` and `/DEBUG` in release links and keep PDBs in a
   private symbol store, for Xcode/Clang Mach-O keep dSYMs private and strip
   debug/symbol metadata from the shipped binary (`strip -S`/`strip -x` or
   equivalent release settings; verify the actual binary with `nrea scan`),
   and for Rust verify the linked PE/ELF/Mach-O with `nrea scan` after
   changing `-C debuginfo`/`-C strip` flags. See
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
  debug-directory CodeView records, bounded PE export-directory tables and
  names, ELF `.gnu_debuglink`, bounded ELF `.dynsym`/`.dynstr` defined
  exports, Mach-O load commands/section headers/`LC_SYMTAB` counts, and
  section presence/sizes. It does not disassemble, decompile, parse DWARF or
  bitcode, read `.symtab`/COFF/`LC_SYMTAB` symbol names, verify code
  signatures, or analyze code, strings, or relocations. Mach-O exports trie
  metadata is not inspected. PE Rich header, resource/version metadata, and
  .NET IL metadata are not inspected.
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
  section/segment name (PE/ELF `.debug*`, `.zdebug*`, `.stab*`, `.pdb`;
  Mach-O `__DWARF` segment or `__debug*`/`__zdebug*`/`.debug*`/`.zdebug*`
  section names). PE CodeView records support `RSDS` and `NB10`; unknown
  CodeView signatures mark the audit incomplete rather than guessing. ELF
  requires a section header table; binaries with section headers stripped
  entirely are reported incomplete. Mach-O `LC_UUID` and `LC_CODE_SIGNATURE`
  are info-only (code signatures are not verified); `LC_DYSYMTAB` is not
  flagged; fat/universal binaries are inspected slice-by-slice up to the
  slice cap, while nested fat slices are reported incomplete. Mach-O
  fixture measurements do not validate App Store packages. Extensionless
  files outside the [app executable layout](#macos-app-bundles) are not classified. PE exports are inspected as bounded
  export-directory names (`NREA-NATIVE-006`), ELF `.dynsym` defined
  global/weak non-`SHN_UNDEF` names are inspected (`NREA-NATIVE-007`), and
  local/undefined ELF symbols are skipped; Mach-O exports trie, Rich header,
  and managed .NET IL metadata are not inspected. .NET PE assemblies are
  parsed only as PE metadata and may report CodeView PDB references, debug
  sections, or PE export-directory names.
- **Exported-symbol findings are Low advisories.** Exported symbol names are
  often the intentional public API surface and are not secrets. A normal
  stripped ELF shared library with defined dynamic exports still reports
  `NREA-NATIVE-007` (Low), and a PE DLL with an export directory reports
  `NREA-NATIVE-006` (Low); both are reported but do not fail the default
  `standard` High gate. Use `--fail-on medium`, `--fail-on low`, or the
  `hardened` profile when these advisories should gate.
- **Mach-O findings are Medium.** There is no Mach-O embedded-debug-path
  rule equivalent to PE CodeView or ELF `.gnu_debuglink`, so Mach-O findings
  are `NREA-NATIVE-001`/`NREA-NATIVE-005` (Medium). The default `standard`
  profile fails on High findings, so Medium Mach-O findings are reported but
  do not fail the default gate; use `--fail-on medium` or the `hardened`
  profile to gate on them.
- **External debug files are not followed.** `.gnu_debuglink`/PDB references
  are reported by sanitized basename only; NREA never resolves or opens the
  referenced file.
- **Bounds can make results incomplete.** Very large or hostile binaries may
  hit section/debug-directory/export/`.dynsym`/string-table caps; the scan
  reports `completeness.complete=false` and does not claim findings for
  uninspected metadata.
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

# Unit and integration tests (macOS app staging requires Clang)
cargo test -p nrea-scan native::
cargo test -p nrea-cli --test native_audit

# Full end-to-end evidence and dashboard (PE/ELF)
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/native-audit-e2e.ps1

# Mach-O fixture self-test, deterministic rebuild, tests, and e2e dashboard
python fixtures/macho-audit-demo/self-test.py
python fixtures/macho-audit-demo/build.py --report benchmarks/raw/macho-audit-demo/build-info.json
cargo test -p nrea-scan native::tests::macho
cargo test -p nrea-cli --test native_audit macho_
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/macho-audit-e2e.ps1

# Exported-symbol fixture self-test, deterministic rebuild, tests, and e2e dashboard
python fixtures/native-exports-demo/self-test.py
python fixtures/native-exports-demo/build.py --report benchmarks/raw/native-exports-demo/build-info.json
cargo test -p nrea-scan native::tests::pe_export
cargo test -p nrea-scan native::tests::elf_dynsym
cargo test -p nrea-cli --test native_audit native_exports
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/native-exports-e2e.ps1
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
- `fixtures/macho-audit-demo/`: `build.py` (deterministic synthetic Mach-O
  builder), `self-test.py` (magic/load-command/debug/symbol/clean-path
  checks), `README.md`, and eight committed synthetic binaries under
  `release/baseline/macho/`, `release/stripped/macho/`, and
  `release/synthetic/` (Mach-O 64-bit LE, Mach-O 32-bit BE, and
  fat/universal; `.macho`, `.dylib`, `.bundle`, `.o`).
- `fixtures/native-exports-demo/`: `build.py` (deterministic synthetic
  PE32+/ELF64 exported-symbol builder), `self-test.py` (export/dynsym/clean/
  corrupt/hygiene checks), `README.md`, and six committed synthetic binaries
  under `release/baseline/`, `release/stripped/`, and `release/corrupt/`
  (PE32+ export directory, ELF64 `.dynsym`/`.dynstr`, clean controls, and two
  malformed fixtures).
- `benchmarks/raw/native-audit-demo/`: `build-info.json`, `summary.json`,
  `fixture-self-test.txt`, `scan-{baseline,stripped,synthetic}.json`,
  `scan-protected-{baseline,stripped}.json`,
  `protect-{baseline,stripped}.json`, `verify-{baseline,stripped}.json`, and
  `compare-baseline-stripped.json`.
- `benchmarks/results/native-audit-demo-dashboard.html`: dashboard generated
  by `nrea report`.
- `benchmarks/raw/macho-audit-demo/`: `build-info.json`, `summary.json`,
  `fixture-self-test.txt`, `scan-{baseline,stripped,synthetic}.json`,
  `scan-protected-{baseline,stripped}.json`,
  `protect-{baseline,stripped}.json`, `verify-{baseline,stripped}.json`, and
  `compare-baseline-stripped.json`.
- `benchmarks/results/macho-audit-demo-dashboard.html`: Mach-O dashboard
  generated by `nrea report` via `scripts/macho-audit-e2e.ps1`.
- `benchmarks/raw/native-exports-demo/`: `build-info.json`, `summary.json`,
  `fixture-self-test.txt`, `scan-{baseline,stripped,corrupt}.json`,
  `scan-protected-{baseline,stripped}.json`,
  `protect-{baseline,stripped}.json`, `verify-{baseline,stripped}.json`, and
  `compare-baseline-stripped.json`.
- `benchmarks/results/native-exports-demo-dashboard.html`: exported-symbol
  dashboard generated by `nrea report` via `scripts/native-exports-e2e.ps1`.

## Toolchain and license

The fixture source and generated binaries are first-party synthetic artifacts
released under the repository's MIT license. Build toolchains are used only
to compile or generate the fixtures and are not vendored or redistributed:
MSVC Build Tools (`cl.exe` 19.44.35230, PE fixtures built with `/MT` static
CRT), GCC 13.3.0 / GNU binutils 2.42 (ELF fixtures), and Python 3.12.10
(`fixtures/macho-audit-demo/build.py` and
`fixtures/native-exports-demo/build.py`, deterministic synthetic bytes; no
external compiler, linker, Xcode, or real binary). No third-party source code
is included in the fixtures, and no real secrets, credentials, customer data,
or personal paths are present.
