# Unity IL2CPP metadata auditing adapter (experimental)

Status: **experimental**. This adapter inspects `global-metadata.dat` and IL2CPP player layout with bounded, metadata-only parsing. Full metadata parsing is supported for versions `27`, `29` and `31`; metadata version **108** (Unity `6000.6.11f1`) is observed **partially** with a validated 500-byte header/section table, bounded string table, string-literal offset/data sample, image definitions and bounded structural metadata records (definitions, parameters, events, properties, generics, nested/interface/assembly/default-value/field-ref/static-constructor/invoker/marshaled-size/inline-array/attribute-range/unresolved-call/exported-type/method-spec/generic-method/rgctx), and is explicitly marked `partial_version: true`, `complete: false`, `limited_reasons: ["partial-version-108"]`. Windows-runtime tables, raw attribute-data payload interpretation and native-code layouts are not decoded for version 108. The adapter has been run against a real Unity `6000.6.11f1` IL2CPP Release build (`benchmarks/raw/unity-il2cpp-real/`, script `scripts/unity-il2cpp-real-e2e.ps1`): the real `2,168,570`-byte `global-metadata.dat` (SHA-256 `158ba486...`) yielded **21,515 NUL-terminated strings (14 invalid UTF-8 entries counted/skipped), 3,538 string literals, 92,201 literal data bytes, 49 image definitions, 2,929 type definitions, 13,454 methods, 11,444 fields, 16,318 parameters, 26 events, 2,130 properties, 487 generic containers, 648 generic parameters, 823 nested types, 725 interfaces, 2,313 interface offsets, 19,431 vtable methods, 49 assemblies, 245 referenced assemblies, 4,159 field defaults, 165 parameter defaults, 184 field refs, 21 static-constructor type indices, 13,454 invoker indices, 648 field marshaled sizes, 161 generic parameter constraints, 3,318 attribute data ranges, 1,755 unresolved virtual-call types, 575 unresolved virtual-call ranges, 1,666 exported types, 13,778 method specs on generic type, 3,808 generic method specs on type, 45 method specs, 10,959 generic method functions, 1,670 generic method functions with adjustor, 376 rgctx ranges, 1,960 rgctx values and 41 validated sections**, plus sanitized samples; the single-metadata scan exited `0` at `--fail-on high` with three info findings, while the build-directory scan exited `1` because of the separate layout finding `NREA-IL2CPP-005` (backup folder/PDB/generated sources). Positive full-table parsing evidence remains limited to the first-party synthetic fixtures under `fixtures/unity-demo/il2cpp/`; the real-build v108 result is a bounded partial observation, not full metadata decoding. The separate, real-build IL2CPP hardening evidence (Unity `6000.6.11f1`, Windows Standalone player, `nrea scan`/`protect`/`verify`/`benchmark`) is recorded in `docs/unity-il2cpp.md` and is not repeated or replaced here.

Adapter: `integrations/unity/scan-il2cpp.mjs` (Node >= 22 stdlib, `nrea-unity-il2cpp-adapter` `0.1.0`). Fixtures: `fixtures/unity-demo/il2cpp/`. Tests: `integrations/unity/scan-il2cpp.test.mjs` (26 tests) and `fixtures/unity-demo/il2cpp/test-fixture.mjs` (5 tests). E2E: `scripts/unity-il2cpp-audit-e2e.ps1`. Evidence: `benchmarks/raw/unity-demo-il2cpp-audit/` and `benchmarks/results/unity-il2cpp-audit-dashboard.html`. Real-build adapter validation: `scripts/unity-il2cpp-real-e2e.ps1` and `benchmarks/raw/unity-il2cpp-real/` (see below).

## What the adapter does

`scan-il2cpp.mjs <dir|global-metadata.dat>` accepts either a Unity IL2CPP release directory or a single `global-metadata.dat` file:

- **Directory target:** discovers `global-metadata.dat` files (expected layout `<Player>_Data/il2cpp_data/Metadata/global-metadata.dat`, but any `global-metadata.dat` within the bounded search depth is a candidate), groups candidates by release root, and inspects each release root for:
  - native IL2CPP/player binaries by filename only (`GameAssembly.dll`, `GameAssembly.so`, `GameAssembly.dylib`, `UnityPlayer.dll`, `UnityFramework`, `UnityFramework.framework` directory);
  - `*_Data/Managed/*.dll` managed assemblies;
  - debug symbols (`*.pdb`, `*.debug`, `*.dSYM` bundles);
  - Unity's generated IL2CPP backup folder (`*_BackUpThisFolder_ButDontShipItWithYourGame`), `il2cppOutput` folders and generated `.cpp`/`.c`/`.h` files under them;
  - `il2cpp_data/Resources` presence and file count/bytes.
- **Single-file target:** audits only the metadata file and records a note that the release layout was not inspected.
- **No extraction, execution, decompilation, disassembly or rewriting.** Native binaries are never opened or parsed. No native code, asset or metadata content is modified. Only bounded metadata bytes are read.

### Metadata format subset

Format facts were derived from public source/format descriptions (see sources at the end); no third-party code is vendored or imported.

- **Magic:** `global-metadata.dat` starts with little-endian `0xFAB11BAF` (bytes `AF 1B B1 FA`), verified in both Perfare/Il2CppDumper (`Metadata.cs`) and djkaty/Il2CppInspector (`Il2CppConstants.MetadataSignature`). An earlier task note mentioned `0xAF1B88CA`; that value does not match these public format sources and is not accepted by this adapter.
- **Supported versions:** full parsing for `27`, `29`, `31` (64-word/256-byte header) and **bounded partial observation for version `108`** (Unity `6000.6.11f1`): 8-byte magic/version prefix plus 41 sections of 12-byte `(offset, size, count)` entries (500-byte header), following the public Cpp2IL `Il2CppGlobalMetadataHeader` v108 description. The v108 observer validates non-negative section ranges, header/overlap bounds, string-table NUL termination and size bounds, monotonic literal offsets spanning the literal data section, image record sizes/indexes, and bounded structural metadata records with derived 1/2/4-byte variable index widths (sections may have small alignment gaps; record sizes are checked against derived layouts; real 6000.6.11f1 records include 61/28/10-byte types/methods/fields, 10/16/16-byte parameters/events/properties, 9/14-byte generic containers/parameters, 68-byte assemblies, 8-byte marshaled sizes/attribute ranges and 6-byte inline arrays). Older/newer versions (for example `24`, `30`, `32+`, or a real Unity `6000.7.0f1` build that reports version `112`) are unsupported and fail closed with `NREA-IL2CPP-004` (high); corrupt/truncated v108 headers or malformed records also fail closed with `NREA-IL2CPP-004`.
- **Header validation:** magic, version, 256-byte header size, every offset/size pair in the header (non-negative size, non-empty section must not overlap the header, `offset + size` must be within file size), `stringLiteralOffset == 256` (generated metadata writes the first block directly after the header; public format descriptions use this to verify header size/sub-version), string-literal table size divisible by 8, image table size divisible by 40, image `token == 1` sanity check, image `nameIndex` pointing to a string-table entry start, string table NUL-terminated and valid UTF-8, string-literal `dataIndex + length` within string-literal data size.
- **Parsed tables (versions 27/29/31):** string table (NUL-terminated UTF-8; name indexes are byte offsets), string-literal table (`uint32 length`, `int32 dataIndex` entries), bounded string-literal data sample, and image definitions (40-byte entries: `nameIndex`, `assemblyIndex`, `typeStart`, `typeCount`, ..., `token`, `customAttributeStart/Count`). `image_type_count_total` is the declared sum of image `typeCount` values, not a count of parsed type definitions.
- **Parsed tables (version 108 partial):** header/section table (41 sections with offset/size/count), bounded NUL-terminated string table (invalid UTF-8 entries are counted and skipped for samples), string-literal offset table (32-bit offsets, validated monotonic and spanning the data section) plus a bounded sanitized literal sample, image definitions (record size validated from declared type/method index widths, 52 bytes on the real build; name index, assembly index bounds and declared type range `firstTypeIndex`/`typeCount` validated), and bounded records for **types, methods, fields, parameters, events, properties, generic containers, generic parameters, generic constraints, nested types, interfaces, interface offsets, vtable methods, assemblies, referenced assemblies, field/parameter default values, field marshaled sizes, field refs, type inline arrays, attribute data ranges, unresolved virtual-call types/ranges, exported types, static-constructor type indices, invoker indices, method specs on generic type, generic method specs on type, method specs, generic method functions (plain and with adjustor) and rgctx ranges/values** using Cpp2IL v108 layouts with derived variable index widths (type width derived from `interface_offsets` record size minus 4; other widths from declared section counts and record-size equations for generic-inst/method-spec/generic-method-pointer/adjustor-thunk/invoker indices). Records validate string indexes, exact section/record sizes, generic/type/field/method/parameter/event/property/nested/interface/interface-offset/assembly/vtable/default-value/method-spec/rgctx bounds, method declaring types, attribute-range offsets, and section caps; name samples are sanitized and redacted. On the real 6000.6.11f1 build all parsed table counts matched their header-declared counts (2,929 types, 13,454 methods, 11,444 fields, 16,318 parameters, 26 events, 2,130 properties, 487 generic containers, 648 generic parameters, 161 generic constraints, 823 nested types, 725 interfaces, 2,313 interface offsets, 19,431 vtable methods, 49 assemblies, 245 referenced assemblies, 4,159 field defaults, 165 parameter defaults, 184 field refs, 648 field marshaled sizes, 0 type inline arrays, 3,318 attribute data ranges, 1,755 unresolved virtual-call types, 575 unresolved virtual-call ranges, 1,666 exported types, 13,778 method specs on generic type, 3,808 generic method specs on type, 45 method specs, 10,959 generic method functions, 1,670 generic method functions with adjustor, 376 rgctx ranges, 1,960 rgctx values, 21 static-constructor indices, 13,454 invoker indices); `image_type_count_total` 2,929 matches declared types. Windows-runtime tables (empty on the measured build), raw attribute-data payload interpretation, raw default-value data interpretation and native code remain undecoded.
- **Bounds-checked only (not interpreted):** windows-runtime type-name/string tables (empty on the measured build), raw `attribute_data` payload bytes (only bounds-checked and referenced by validated attribute ranges), raw `field_and_parameter_default_value_data` bytes (only bounds-checked; indexed by validated default records) and native-code sections. Header ranges are validated against file size and configured caps.
- **Fail-closed:** missing magic, unsupported version, corrupt or truncated header/sections, negative sizes, failed integrity checks, or any section exceeding a configured bound (including the string-table entry count cap `--max-strings`) produce `NREA-IL2CPP-004` (high) and `complete: false`. A missing magic could also mean third-party modified/encrypted metadata; the adapter does not decrypt and does not claim the metadata is clean or encrypted, only that it was not audited.

### Limits and CLI

Defaults (all overridable with `--max-*` flags):

| Limit | Default | Flag |
|---|---|---|
| Metadata files scanned per directory | 8 | `--max-metadata-files` |
| Directory search depth | 8 | `--max-search-depth` |
| Directory entries visited per walk | 50000 | `--max-entries-visited` |
| Metadata file size before hashing/opening | 512 MiB | `--max-metadata-bytes` |
| String table bytes read | 4 MiB | `--max-string-table-bytes` |
| String-table entries parsed | 100000 (maximum 1000000) | `--max-strings` |
| String-literal table bytes read | 4 MiB | `--max-string-literal-table-bytes` |
| String-literal data bytes declared/read | 4 MiB | `--max-string-literal-data-bytes` |
| String-literal entries parsed | 100000 | `--max-string-literals` |
| Image definitions parsed | 4096 | `--max-images` |
| v108 type definition records parsed | 100000 (maximum 500000) | `--max-type-definitions` |
| v108 method definition records parsed | 200000 (maximum 1000000) | `--max-methods` |
| v108 field definition records parsed | 200000 (maximum 1000000) | `--max-fields` |
| v108 records parsed from each additional table | 500000 (maximum 2000000) | `--max-definition-records` |
| v108 bytes read per definition section | 32 MiB (maximum 64 MiB) | `--max-definition-section-bytes` |
| Path samples listed per layout | 16 | `--max-reported-paths` |
| Identifier samples listed | 8 | `--max-identifier-samples` |
| String-literal samples listed | 5 | `--max-literal-samples` |
| Sample string length / literal read bytes | 80 / 256 | fixed caps |

Files larger than `--max-metadata-bytes` are not opened or hashed (`sha256: null`). Exceeding a metadata section bound fails closed with `NREA-IL2CPP-004`; this includes the string-table entry cap: parsing stops at `--max-strings` entries, the table is reported as truncated/incomplete with `complete: false`, `limited_reasons: ["bounds-exceeded"]` and a high finding, so a compact all-NUL or very large string table cannot amplify memory/time beyond the cap. Hitting a directory traversal/metadata-count bound fails closed with `NREA-IL2CPP-008` (medium). Symlinks are skipped. `.dSYM` bundles are recorded and not descended into.

CLI:

```powershell
node integrations/unity/scan-il2cpp.mjs <dir|global-metadata.dat> [--json <file>] [--fail-on info|low|medium|high|critical|none] [--max-* <n>]
```

Exit codes: `0` no findings at/above threshold (default `high`), `1` findings at/above threshold, `2` usage/IO error. Output is sanitized: relative POSIX-style paths only, no absolute/temp/repo paths. No full definition dump, no decompilation.

### Privacy and sampling

Reports never include raw absolute paths. Identifier samples come only from string-table entries matching a conservative identifier pattern and length cap; image names and v108 type/method/field name samples are sanitized (path/secret/email/control characters redacted or replaced, length-capped). String-literal samples are capped, truncated and redacted when the decoded text looks path-like (`[redacted-path]`), email-like (`[redacted-email]`) or secret-like (`[redacted-secret-like]`). Raw literal values matching those heuristics are not echoed. Redaction is a best-effort heuristic, **not a secret scanner**; it can miss secrets or redact harmless strings. The raw metadata file itself is never rewritten.

## Findings

| Rule | Severity | Category | Meaning | Remediation |
|---|---|---|---|---|
| `NREA-IL2CPP-001` | info | metadata-exposure | Readable `global-metadata.dat` with valid header magic/bounds (for v108: partial header/section/string/literal-sample/image/type/method/field-record observation). IL2CPP metadata is readable by design; not by itself a vulnerability or protection claim. | Treat metadata as client-visible; keep authoritative logic/secrets server-side. Do not rely on metadata secrecy as DRM. |
| `NREA-IL2CPP-002` | info | metadata-summary | Metadata version, string/string-literal/image counts, bounded parsed type/method/field record counts and bounded sanitized samples. | Informational; understand what names/literals the player ships. |
| `NREA-IL2CPP-003` | info | string-literal-exposure | Readable string literals exist in metadata (count, bounded sanitized sample, redaction/truncation counts). Omitted with a note when count is 0. | Do not ship secrets, credentials, internal URLs or authoritative business rules in client string literals. |
| `NREA-IL2CPP-004` | high | audit-coverage | Metadata could not be audited (fail-closed): bad/missing magic, unsupported version, corrupt/truncated/oversized/inconsistent metadata or section bounds exceeded (including corrupt/truncated v108 headers or malformed v108 definition records). | Audit an intact supported metadata version (27/29/31 or partial v108) within `--max-*` bounds. Modified/encrypted metadata is reported uninspected, not clean; no decryption is attempted. |
| `NREA-IL2CPP-005` | high if source exposure, else medium | debug-source-exposure | Debug symbols (`*.pdb`, `*.debug`, `*.dSYM`) and/or generated IL2CPP backup/source artifacts (`*_BackUpThisFolder_ButDontShipItWithYourGame`, `il2cppOutput`, `.cpp`/`.c`/`.h` under them) are shipped in the release layout. | Remove backup folder/generated sources and debug symbols from shipped releases; build release without symbols. |
| `NREA-IL2CPP-006` | medium | mixed-scripting-layout | Managed DLLs under `*_Data/Managed` are present alongside IL2CPP metadata/native artifacts. | Verify a consistent IL2CPP build; remove leftover `Managed/*.dll` from the release if not needed. |
| `NREA-IL2CPP-007` | low | audit-coverage | No `global-metadata.dat` found under a directory target within bounds (layout uninspected, fail-closed note). Not triggered for a single-file target. | Point at a Unity IL2CPP release directory or `global-metadata.dat`; verify the IL2CPP backend is used. |
| `NREA-IL2CPP-008` | medium | audit-coverage | Inspection incomplete because a traversal/metadata-file bound was reached (`max-entries-visited`, `max-search-depth`, `max-metadata-files`, unreadable directory). | Re-run with deliberate higher bounds or narrow the target; missing findings do not mean clean. |

## Synthetic fixture

`fixtures/unity-demo/il2cpp/` contains a deterministic builder (`build-fixtures.mjs`), a self-test (`test-fixture.mjs`), and 13 small generated files (2,669 bytes total, no real Unity binaries/assets/secrets):

- `clean/`: metadata version 29 (672 bytes; 8 strings, 5 string literals, 2 images, 3 declared image types), placeholder `GameAssembly.dll` / `UnityPlayer.dll` (tiny text placeholders, not real PE files), `Demo_Data/boot.config`, `Demo_Data/il2cpp_data/Resources/mscorlib.dll-resources.dat`.
- `leaky/`: metadata version 31 (672 bytes; same counts), native placeholders plus synthetic placeholder `GameAssembly.pdb`, backup-folder `GameAssembly.pdb`, `Demo_Data/Managed/Assembly-CSharp.dll` placeholder, and `Demo_BackUpThisFolder_ButDontShipItWithYourGame/il2cppOutput/Generics__1.cpp` placeholder.
- Synthetic metadata strings include `DemoPricingEngine`, `DemoPricingEngine.ComputeQuote`, `DemoQuoteRequest`, `Assembly-CSharp.dll`; literals include safe demo text, a synthetic `/home/ci/build/DemoPricingEngine.cs` path and `demo-user@example.invalid` email to exercise redaction. No personal paths or real secrets.
- `build-fixtures.mjs --emit-case <unsupported-version|unsupported-version-108|corrupt-magic|truncated|bad-literal-range> <outfile>` creates deterministic fail-closed test cases in a temporary location.

Fixture files are rebuilt idempotently (SHA-256 unchanged across two builds) and the `.gitignore` in that folder re-includes only the tiny synthetic `.pdb` placeholders (the parent Unity demo `.gitignore` ignores `*.pdb`). `.gitattributes` pins the fixture text files to LF (`fixtures/unity-demo/il2cpp/** text eol=lf`) so default Windows checkouts match the builder byte-for-byte, while `global-metadata.dat` remains binary (`-text -eol`).

## Measured fixture results (2026-12-16)

All numbers below are **MEASURED** from `scripts/unity-il2cpp-audit-e2e.ps1` on the synthetic fixture only; see `benchmarks/raw/unity-demo-il2cpp-audit/summary.json`. The core `nrea` commands used the existing release binary in `target/release/nrea.exe` (reported version `0.5.0`); the adapter is version `0.1.0`.

| Measurement | Result |
|---|---|
| Fixture files / bytes | 13 files / 2,669 bytes; rebuild idempotent for all 13 (SHA-256 unchanged) |
| Fixture self-test | 5 passed, 0 failed |
| Adapter tests (`scan-il2cpp.test.mjs`) | 21 passed, 0 failed (re-run after round-10 R10-5/R10-1 fixes) |
| Clean fixture scan (`--fail-on high`) | 1/1 metadata file, 1 layout, 3 findings (0 high / 0 medium / 0 low / 3 info: `001`, `002`, `003`), exit `0`; metadata version 29, 8 strings, 5 string literals, 2 images, 3 declared types, 2 literal samples redacted; layout `clean` entries 9, `GameAssembly.dll`/`UnityPlayer.dll` present, 0 managed DLLs, 0 symbols, no source exposure, resources present |
| Clean fixture scan (`--fail-on info`) | 3 info findings, exit `1` |
| Leaky fixture scan (`--fail-on high`) | 1 metadata (version 31, 672 bytes), 1 layout (`leaky`, entries 15), 5 findings (1 high `005`, 1 medium `006`, 3 info), exit `1`; 2 debug symbol files, 1 backup folder, 1 `il2cppOutput` folder, 1 generated `.cpp`, 1 managed DLL |
| Fixture parent directory scan (`--fail-on high`) | 2/2 metadata files, 2 layouts (`clean`, `leaky`), 8 findings (1 high / 1 medium / 6 info), exit `1` |
| Single clean metadata file scan (`--fail-on high`) | 1 metadata file (version 29), 0 layouts, 3 info findings, layout-not-inspected note, exit `0` |
| Fail-closed temp cases (`--fail-on high`) | 3/3 exit `1` with 1 high `NREA-IL2CPP-004` each: unsupported version 24 (magic `0xfab11baf`), corrupt magic `0xdeadbeef`, truncated 120-byte file (version 29) |
| Core `nrea scan` on clean fixture dir | 5 files / 1,089 bytes, 1 finding (`NREA-INT-001` low: no integrity manifest), exit `0`; completeness `complete: false` because the two placeholder DLLs are not real PE binaries (expected for synthetic placeholders) |
| Core `nrea report` dashboard | `benchmarks/results/unity-il2cpp-audit-dashboard.html` (29,360 bytes) generated from the core scan JSON |
| Raw evidence | 21 files under `benchmarks/raw/unity-demo-il2cpp-audit/` plus the dashboard (22 evidence files total); evidence path hygiene passed (no user/drive/temp/repo absolute paths) |
| Temp cleanup | no `nrea-il2cpp-test-*` or `nrea-il2cpp-e2e-*` temp directories left behind |

Core scan output warning (`scan was incomplete`) is honest and unrelated to the adapter: `GameAssembly.dll` and `UnityPlayer.dll` in the fixture are text placeholders, so NREA's native PE/ELF/Mach-O scanner correctly marks them uninspected. The IL2CPP adapter never opens those files.

## Real Unity IL2CPP build validation (2026-12-17)

All numbers below are **MEASURED** from `scripts/unity-il2cpp-real-e2e.ps1` on a real Unity `6000.6.11f1` Windows Standalone IL2CPP Release build of `fixtures/unity-demo` (built in a temporary copy; IL2CPP module present, MSVC `14.44.35207`, Windows SDK `10.0.26100.0`). Raw evidence is in `benchmarks/raw/unity-il2cpp-real/` (7 path-hygienic files). The adapter did not disassemble, decompile, decrypt, rewrite or execute the player.

| Measurement | Result |
|---|---|
| Build method / settings (read back) | `Nrea.DemoEditor.NreaDemoBuild.BuildWindows64Il2Cpp`; `scriptingBackend: IL2CPP`, `il2cppCompilerConfiguration: Release`, `managedStrippingLevel: High`, `stripEngineCode: true`, `development: false` |
| Unity batchmode build | exit `0`, `Succeeded`, compile errors `0`, warnings `0`, wall `69.778 s`; build output `237,554,295` bytes / `233` runtime files |
| Real `global-metadata.dat` | `NreaUnityDemo_Data/il2cpp_data/Metadata/global-metadata.dat`, `2,168,570` bytes, SHA-256 `158ba486333d4322b99dfc1b905ca4da81e44135527228d0f246d6565b17cf6e` (same size/hash as the real build recorded in `docs/unity-il2cpp.md`) |
| Adapter metadata result | magic `0xfab11baf`, **metadata version `108`**, `supported_version: true`, `partial_version: true`, `complete: false`, `limited_reasons: ["partial-version-108"]`, `header_size: 500`, `header_valid: true`, `error: null`; partial observation parsed **21,515 strings** (14 invalid UTF-8 entries counted/skipped), **3,538 string literals** (92,201 data bytes), **49 image definitions** (52-byte records; names, assembly indexes and type ranges validated; `image_type_count_total` 2,929 matching declared types), **41 sections**, **2,929 type definitions** (61-byte records), **13,454 methods** (28-byte records), **11,444 fields** (10-byte records), **16,318 parameters** (10-byte records), **26 events** (16-byte records), **2,130 properties** (16-byte records), **487 generic containers** (9-byte records), **648 generic parameters** (14-byte records), **161 generic constraints**, **823 nested types**, **725 interfaces**, **2,313 interface offsets**, **19,431 vtable methods**, **49 assemblies** (68-byte records), **245 referenced assemblies**, **4,159 field defaults**, **165 parameter defaults**, **184 field refs**, **648 field marshaled sizes** (8-byte records), **0 type inline arrays** (6-byte layout validated), **3,318 attribute data ranges** (8-byte records), **1,755 unresolved virtual-call types**, **575 unresolved virtual-call ranges**, **1,666 exported types**, **13,778 method specs on generic type**, **3,808 generic method specs on type**, **45 method specs**, **10,959 generic method functions**, **1,670 generic method functions with adjustor**, **376 rgctx ranges**, **1,960 rgctx values**, **21 static-constructor type indices**, **13,454 invoker indices**, and sanitized samples; all parsed counts matched header-declared counts; derived widths: type 2, type-definition 2, generic-container 2, parameter 2, interface-offset 2, event 1, property 2, nested-type 2, method 2, generic-parameter 2, field 2, default-value-data 2, generic-inst 2, method-spec 2, invoker 2, generic-method-pointer 2, adjustor-thunk 2; windows-runtime/raw attribute-data payload/native code not decoded |
| Adapter real build dir scan (`--fail-on high`) | 1/1 metadata file, 1 layout (`Windows64-Il2Cpp`), `4` findings (`0` critical, `1` high, `0` medium, `0` low, `3` info), exit `1`: `NREA-IL2CPP-001/002/003` info for the partial v108 observation and `NREA-IL2CPP-005` high (layout backup folder/PDB/generated sources) |
| Adapter single metadata file scan (`--fail-on high`) | 1 metadata file, 0 layouts, `3` info findings (`001/002/003`), exit `0`; notes say the metadata observation is partial and the release layout was not inspected |
| Real layout inspection (metadata still failed closed) | `244` entries visited, complete; native binaries `GameAssembly.dll`, `UnityPlayer.dll` detected; `0` managed DLLs; `1` debug symbol (`NreaUnityDemo_BackUpThisFolder_ButDontShipItWithYourGame/GameAssembly.pdb`); backup folder `NreaUnityDemo_BackUpThisFolder_ButDontShipItWithYourGame` and `il2cppOutput` present; `159` generated `.cpp`/`.c` source files; `source_exposure: true`; `il2cpp_data/Resources` present with `1` file / `337,563` bytes |
| Evidence path hygiene | 7 evidence files; no absolute/user/temp/repo paths found; temporary project/build folder removed before exit; the local Unity package is copied into the temp project so Unity writes no `.meta` files into the repository's `integrations/unity/` directory |

Interpretation: the adapter performs a **real, validated bounded partial observation** of a real Unity `6000.6.11f1` metadata version 108 file: header/section bounds, string table, string-literal offset table/data sample, image definitions and bounded structural metadata records (including generics, assemblies, method specs, generic method functions and rgctx) match the public Cpp2IL v108 descriptions, and the layout inspection correctly identifies the real Unity IL2CPP backup folder, generated sources and PDB. This is still **not full version-108 metadata decoding**: windows-runtime tables (empty on the measured build), raw attribute-data/default-value payload interpretation and native code are not decoded, 14 string-table entries were invalid UTF-8 and skipped for samples, and `complete` remains `false` with `limited_reasons: ["partial-version-108"]`. Corrupt or truncated v108 metadata and malformed records fail closed with `NREA-IL2CPP-004` high. The layout finding `NREA-IL2CPP-005` is high because Unity emitted its `*_BackUpThisFolder_ButDontShipItWithYourGame` folder (159 generated sources plus `GameAssembly.pdb`) into the build output; `nrea protect` (documented in `docs/unity-il2cpp.md`) removes/archives it. The adapter never opened or parsed `GameAssembly.dll`, `UnityPlayer.dll`, `GameAssembly.pdb` or the generated sources.

## Honest limitations

- **IL2CPP metadata is not secrecy.** `global-metadata.dat` is readable by design and IL2CPP compiles managed code to native code rather than hiding it. Metadata encryption/obfuscation tools exist, but client-side keys and decryption routines are extractable; do not claim protection from this adapter or from metadata encryption. Keep authoritative logic, pricing/business rules and secrets on a server you control. The existing `docs/unity-il2cpp.md` states the same conclusion for the real-build hardening evidence.
- **No decompilation/disassembly/rewriting.** The adapter parses bounded structural metadata records for v108 (including method-spec/generic-method/rgctx structures) but does not parse method bodies, interpret raw attribute/default-value payloads or native binaries; it does not extract, decrypt, modify or execute anything. It cannot tell whether code is obfuscated, tampered with or vulnerable, and it does not scan string literals for real secrets (sample redaction is heuristic).
- **Strict fail-closed parsing.** Full metadata parsing is limited to versions 27, 29 and 31; version 108 is a partial observation only. The header sanity check `stringLiteralOffset == 256` (v27/29/31) or `== 500` (v108) follows generated-metadata layout descriptions; metadata repacked/reordered by a third-party tool may fail closed as `NREA-IL2CPP-004` even if a different parser could read it. Missing magic cannot distinguish corruption, truncation or third-party encryption; all fail closed as uninspected.
- **Declared counts vs parsed content.** On the real v108 build, all parsed table record counts match their header-declared counts and `image_type_count_total` matches the declared type count; on synthetic fixtures `image_type_count_total` remains declared by image headers and is only range-checked against declared type definitions. String-literal totals are computed from table entries; only a bounded sanitized sample is decoded. Remaining header section ranges are bounds-checked only.
- **Layout heuristics.** Native binary detection is filename-based; managed DLLs are counted under `*_Data/Managed`; source exposure is limited to `.cpp`/`.c`/`.h` under Unity backup/`il2cppOutput` folders; symbols are `*.pdb`, `*.debug`, `*.dSYM`. Symlinks are skipped and traversal is depth/entry bounded; `.dSYM` bundles are not descended into. Missing findings at bounds mean uninspected (`NREA-IL2CPP-008`), not clean.
- **Real build v108 is partially observed, not fully decoded.** The adapter was run on a real Unity `6000.6.11f1` IL2CPP Release build (`benchmarks/raw/unity-il2cpp-real/`). That build's `global-metadata.dat` declares metadata version `108`; the adapter validated the 500-byte header/section table (41 sections), parsed the bounded string table (21,515 entries; 14 invalid UTF-8 skipped for samples), string-literal offset table/data sample (3,538 literals, 92,201 bytes), 49 image definitions (names, assembly indexes and type ranges; `image_type_count_total` 2,929), and bounded structural metadata records (all parsed table counts matched declared counts; derived generic-inst/method-spec/invoker/generic-method-pointer/adjustor-thunk widths all 2 bytes on this build), and reports `partial_version: true`, `complete: false`, `limited_reasons: ["partial-version-108"]`. It does not interpret raw attribute-data/default-value payloads, does not decode windows-runtime tables (empty on this build) or native code, and treats the public Cpp2IL layouts as format descriptions; corrupt/truncated v108 headers or malformed records fail closed. The real-build IL2CPP evidence in `docs/unity-il2cpp.md` (Unity `6000.6.11f1`, 233 as-built files, 2,168,570-byte `global-metadata.dat`, `GameAssembly.dll`, backup folder/PDB findings) was produced by the core NREA scanner and build hardening script; this adapter's layout inspection independently reproduced the backup-folder/generated-source/PDB findings on a fresh real build.
- **Recommendations:** use IL2CPP with Release compiler configuration, high managed stripping and `stripEngineCode`, exclude Unity's backup folder and symbols from releases, remove unnecessary `Managed/*.dll`, keep authoritative logic/secrets server-side, and treat any client metadata/obfuscation as tamper evidence at best. See `docs/unity-il2cpp.md` for the verified build hardening workflow.

## Reproduction

From the repository root:

```powershell
node fixtures/unity-demo/il2cpp/build-fixtures.mjs
node --test fixtures/unity-demo/il2cpp/test-fixture.mjs
node --test integrations/unity/scan-il2cpp.test.mjs

node integrations/unity/scan-il2cpp.mjs fixtures/unity-demo/il2cpp/clean --fail-on high
node integrations/unity/scan-il2cpp.mjs fixtures/unity-demo/il2cpp/leaky --fail-on high --json benchmarks/raw/unity-demo-il2cpp-audit/adapter-leaky-scan.json
node integrations/unity/scan-il2cpp.mjs fixtures/unity-demo/il2cpp/clean/Demo_Data/il2cpp_data/Metadata/global-metadata.dat --fail-on high

powershell -ExecutionPolicy Bypass -File scripts/unity-il2cpp-audit-e2e.ps1
```

The e2e script rebuilds fixtures twice (idempotence check), runs the fixture self-test and adapter tests, scans clean/leaky/parent/single-metadata fixtures, generates temporary unsupported-version/corrupt-magic/truncated cases and removes them, runs `nrea scan` + `nrea report` on the clean fixture directory, writes raw evidence and the dashboard, and rejects absolute/user/temp/repo paths in evidence.

Real-build adapter validation (requires an installed Unity editor with a complete Windows IL2CPP module and MSVC C++ toolchain):

```powershell
powershell -ExecutionPolicy Bypass -File scripts/unity-il2cpp-real-e2e.ps1
```

This script copies `fixtures/unity-demo` to a temporary folder, builds the real IL2CPP Release player in batchmode with Unity `6000.6.11f1` (preferred when installed; `NREA_UNITY_PATH` overrides), runs `node integrations/unity/scan-il2cpp.mjs` on the produced build directory and on the single real `global-metadata.dat`, writes path-hygienic evidence to `benchmarks/raw/unity-il2cpp-real/`, checks evidence hygiene and removes the temporary build folder unless `NREA_UNITY_KEEP_TEMP=1`. On the measured build it exits `0` with summary `status: "real-build-validated-metadata-partial-v108"`, `metadata_audited: false` and `partial_version: true` because version `108` is partially observed (not fully decoded).

## Evidence files

- `benchmarks/raw/unity-demo-il2cpp-audit/summary.json` — combined measured summary (`label: "MEASURED"`).
- `benchmarks/raw/unity-demo-il2cpp-audit/fixture-test.txt`, `adapter-test.txt` — test output.
- `benchmarks/raw/unity-demo-il2cpp-audit/adapter-clean-scan.json`, `adapter-clean-gate-info-scan.json`, `adapter-leaky-scan.json`, `adapter-fixture-root-scan.json`, `adapter-single-metadata-scan.json` — adapter reports.
- `benchmarks/raw/unity-demo-il2cpp-audit/adapter-unsupported-version-scan.json`, `adapter-corrupt-magic-scan.json`, `adapter-truncated-scan.json` — fail-closed temp case reports.
- `benchmarks/raw/unity-demo-il2cpp-audit/scan-fixture.json`, `core-scan-output.txt` — core `nrea scan` on the clean fixture directory.
- `benchmarks/results/unity-il2cpp-audit-dashboard.html` — self-contained HTML dashboard generated by `nrea report`.
- `benchmarks/raw/unity-il2cpp-real/summary.json` ? combined real-build summary (`label: "MEASURED"`, `status: "real-build-validated-metadata-partial-v108"`, `metadata_audited: false`, `partial_version: true`, metadata version `108` partial observation).
- `benchmarks/raw/unity-il2cpp-real/build-summary.json`, `hardening-metadata.json` — real IL2CPP build log/settings metadata with paths scrubbed.
- `benchmarks/raw/unity-il2cpp-real/adapter-real-build-scan.json`, `adapter-real-build-scan-output.txt` ? adapter scan of the real build directory (`4` findings: 3 info `NREA-IL2CPP-001/002/003` for the partial v108 observation + 1 high `NREA-IL2CPP-005` backup folder/PDB/generated sources; exit `1`).
- `benchmarks/raw/unity-il2cpp-real/adapter-real-metadata-scan.json`, `adapter-real-metadata-scan-output.txt` ? single real `global-metadata.dat` scan (`3` info findings `NREA-IL2CPP-001/002/003`; layout not inspected; exit `0` at `--fail-on high`).

## Sources (accessed 2026-12-16)

- Perfare/Il2CppDumper, `Il2CppDumper/Il2Cpp/Metadata.cs` (magic `0xFAB11BAF`, supported versions, string/string-literal/image reading): https://github.com/Perfare/Il2CppDumper/blob/master/Il2CppDumper/Il2Cpp/Metadata.cs
- Perfare/Il2CppDumper, `Il2CppDumper/Il2Cpp/MetadataClass.cs` (header field order and version-specific fields, string literal/image definition layouts): https://github.com/Perfare/Il2CppDumper/blob/master/Il2CppDumper/Il2Cpp/MetadataClass.cs
- djkaty/Il2CppInspector, `Il2CppInspector.Common/IL2CPP/Il2CppConstants.cs` (`MetadataSignature = 0xFAB11BAF`): https://github.com/djkaty/Il2CppInspector/blob/master/Il2CppInspector.Common/IL2CPP/Il2CppConstants.cs
- djkaty/Il2CppInspector, `Il2CppInspector.Common/IL2CPP/Metadata.cs` (header length/`stringLiteralOffset` sanity check, image token sanity check, string and string-literal reading): https://github.com/djkaty/Il2CppInspector/blob/master/Il2CppInspector.Common/IL2CPP/Metadata.cs
- djkaty/Il2CppInspector `README.md` (version support table, public description of metadata formats and client-side encryption/obfuscation limits): https://github.com/djkaty/Il2CppInspector/blob/master/README.md
- Unity Manual, "IL2CPP scripting back end" (Unity 6.0): https://docs.unity3d.com/6000.0/Documentation/Manual/il2cpp.html
- SamboyCoding/Cpp2IL, `LibCpp2IL/Metadata/Il2CppGlobalMetadataHeader.cs` and `Il2CppGlobalMetadataSectionHeader.cs` (public version-108 header field order and 12-byte offset/size/count section entries, accessed 2026-12-17): https://github.com/SamboyCoding/Cpp2IL/blob/development/LibCpp2IL/Metadata/Il2CppGlobalMetadataHeader.cs
- Internal related evidence: `docs/unity-il2cpp.md` (verified real-build Unity IL2CPP hardening evidence, separate from this synthetic-fixture adapter); `benchmarks/raw/unity-il2cpp-real/` (real Unity `6000.6.11f1` build adapter validation: bounded partial v108 observation with parsed definition/parameter/event/property/generic/nested/interface/assembly/default-value/field-ref/static-constructor/invoker records and `complete=false`; layout findings separately).
