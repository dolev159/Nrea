# Unity AssetBundle (UnityFS) metadata auditing (experimental)

> **Status: Experimental.** The optional UnityFS adapter was tested on the first-party synthetic
> fixture bundles under `fixtures/unity-demo/assetbundles/` (Node 24, no external dependencies),
> on temporary synthetic bundles created inside its `node:test` suite, and on real AssetBundles
> built by a real Unity 6000.6.11f1 Editor (`BuildPipeline.BuildAssetBundles`,
> `scripts/unity-assetbundle-real-e2e.ps1`, evidence under `benchmarks/raw/unity-assetbundle-real/`).
> All three real bundles (including `UncompressedAssetBundle`) declare LZ4HC-compressed blocks-info
> (`flags_raw` 579 = `0x243`); the adapter decompresses only the bounded blocks-info table in memory
> (pure-JS LZ4 block decoder capped at the declared uncompressed size and `maxBlocksInfoBytes`) and
> parses the block/node tables completely: **3/3 complete, block counts 1/1/5, 2 nodes each**
> (`BuildPlayer-Demo.sharedAssets`, `BuildPlayer-Demo`), **3 `NREA-UNITYFS-001` medium findings**,
> exit 0 at `--fail-on high`. Data blocks are never read, decompressed, decrypted or extracted and
> serialized assets are not parsed; no real encrypted bundle or Addressables build was tested. The
> Rust core scanner is unchanged by this work.

## 1. Unity AssetBundle exposure model

Unity AssetBundles are UnityFS archive containers (signature `UnityFS\0`) holding serialized files
and resource streams (`CAB-*` SerializedFiles, `.resS` / `.resource` streams, `assets/...` nodes).
Compression (LZMA/LZ4/LZ4HC) reduces size and bundle "encryption" flags can wrap content, but
**neither is DRM**: any client that loads the bundle must carry or derive the decoder/key, so a
determined user can list and extract the content. Everything shipped in an AssetBundle should be
treated as client-visible.

Common exposure concerns:

- uncompressed, unencrypted bundles expose node/asset names and data without any key;
- node paths in the blocks-info directory reveal internal asset naming and structure
  (`assets/...`, `CAB-...`);
- bundle compression/encryption can create a false sense of protection;
- client-side pricing, entitlement, or license checks stored in bundles can be inspected and
  modified; authoritative decisions and secrets belong on a trusted server.

The Rust core scanner (`nrea scan`) treats a `.bundle` as an opaque binary (in the fixture run it
notes the six bundles as uninspected native binaries). This adapter bridges that gap without
changing the core scanner.

## 2. What the adapter audits

`integrations/unity/scan-unityfs.mjs` is an optional Node 22+ adapter using only the Node standard
library:

1. Accepts a directory (discovers `*.bundle`, `*.ab`, `*.assetbundle`, `*.unity3d`, `*.unityfs`
   bounded by recursion depth, skipping `.git` and symlinks) or a single file target (scanned as a
   UnityFS candidate regardless of extension).
2. Reads only the bounded big-endian UnityFS header: signature `UnityFS\0`, format version, Unity
   version string, Unity revision string, declared bundle size, compressed blocks-info size,
   uncompressed blocks-info size, and flags. Header strings are capped by `maxStringLength`.
3. Validates bounds before any larger read: declared size must fit the real file size and be at
   least the (16-byte aligned for format >= 7 / Unity >= 2019.4.15) header; blocks-info range must
   lie inside the declared bundle; blocks-info compressed and uncompressed sizes must each be
   `> 0` and `<= maxBlocksInfoBytes`; data blocks must fit the declared bundle; node ranges must fit
   the declared uncompressed data stream.
4. When the blocks-info compression mode is `none` or LZ4/LZ4HC (`flags & 0x3F` = 2/3) and the
   bundle is not flagged encrypted, reads the bounded blocks-info table in memory: 16-byte hash,
   block table (uncompressed size, compressed size, flags per block; capped by `maxBlocks`), and
   directory node table (offset, size, flags, NUL-terminated path; capped by `maxNodes`). For
   LZ4/LZ4HC, the compressed blocks-info bytes are decompressed in memory with a bounded pure-JS
   LZ4 block decoder whose output is capped at the header-declared uncompressed size (already
   checked against `maxBlocksInfoBytes`) and must match it exactly; malformed streams never produce
   parsed metadata. Node paths are sanitized to relative forward-slash labels; counts and a bounded
   sanitized sample (`maxReportedNodes`) are reported; data contents are never dumped.
5. When the blocks-info is LZMA/LZHAM, an LZ4 stream fails bounded decompression, or the bundle
   encryption flag is set/ambiguous, reports the header facts and marks the bundle
   **partial/uninspected** (`complete: false`, `blocks_info_readable: false`, `limited_reasons`)
   with `NREA-UNITYFS-002` (`blocks-info-compressed`, `blocks-info-decompression-failed`,
   `bundle-encrypted`, or `encryption-status-unknown`). No LZMA/LZHAM decompression or any
   decryption is implemented or attempted; data blocks are never read or decompressed.
6. Never extracts to disk, executes, rewrites, or parses serialized asset objects.

### Format notes and flag verification

The official Unity Manual pages ("AssetBundle file format reference" and "AssetBundle compression
formats") describe the archive concept and compression modes but do **not** publish the binary
header field layout or flag bit values. The binary layout and flags used here were derived from
public community format descriptions:

- imbushuo.net, "Deep dive into UnityFS: structure and implementation":
  <https://imbushuo.net/blog/archives/505/> — header field order, big-endian block/node tables,
  `flags & 0x3F` compression (0 none, 1 LZMA, 2/3 LZ4/LZ4HC), `0x40` directory info, `0x80`
  blocks/directory at end.
- morluto/rea, `docs/unityfs.md`: <https://github.com/morluto/rea/blob/main/docs/unityfs.md> —
  format versions 6-8 (version 9 has a different block table and is unsupported), declared-size
  bounds, LZ4/LZMA compression notes, and the reused `0x200` encryption/padding flag caveat.
- UnityPy public enum `ArchiveFlags` / `ArchiveFlagsOld` (format description only, no code
  imported): modern archive flags use `0x400`/`0x1000` (`0x1400`) for `UsesAssetBundleEncryption`
  and `0x200` for blocks-info padding at start; pre-2020.3.34 / 2021.3.2 / 2022.1.1 versions used
  `0x200` for bundle encryption.

Because the encryption flag meaning depends on the Unity version era, the adapter is conservative:

- Unity version >= 2020.3.34 (and 2021.3.2+, 2022.1.1+, 2023+/6000+): encryption = flags `0x1400`
  set; `0x200` is treated as blocks-info padding.
- Older parsed versions: encryption = `0x200` or `0x1400` bits set.
- Real Unity 6 bundles keep the compatibility string `5.x.x` in `unity_version` and put the actual
  editor version (`6000.6.11f1`) in `unity_revision`; when `unity_version` is not numeric the
  adapter uses `unity_revision` for version-era flag semantics (the real bundles' `0x243` flags are
  therefore interpreted as modern padding `0x200` + compression `0x03` + directory `0x40`, i.e.
  `unencrypted`, not legacy encryption).
- When neither version string is parseable: `0x400`/`0x1000` is reported encrypted; `0x200` alone
  is reported `encryption_status: "unknown"` (ambiguous legacy encryption vs padding) and treated
  as partial/uninspected. Never claimed clean.

Supported UnityFS format versions are **6, 7 and 8**. Format version 9+ and versions < 6 fail
closed.

### Fail-closed behavior and limits

| Limit | Default | Behavior when exceeded / violated |
|---|---|---|
| Bundles scanned in a directory | 16 (`--max-bundles`) | Extra bundles skipped; `bundles_truncated: true` and a note |
| Directory discovery candidates | `max(64, 4 × max-bundles)` | Discovery stops before sorting more candidates; `bundles_found` is a lower bound, `bundles_truncated: true`, and a candidate-cap note is recorded |
| Directory recursion depth | 4 (`--max-search-depth`) | Deeper bundles not discovered |
| Bundle file size | 512 MiB (`--max-bundle-bytes`) | Skipped before hashing; `sha256: null`, `NREA-UNITYFS-003` high |
| Blocks-info bytes (compressed and declared uncompressed, including bounded LZ4/LZ4HC decompressed output) | 16 MiB (`--max-blocks-info-bytes`) | `NREA-UNITYFS-003` high (fail closed); malformed LZ4 decompression is partial/uninspected `NREA-UNITYFS-002` (`blocks-info-decompression-failed`), never clean |
| Blocks in blocks-info | 20,000 (`--max-blocks`) | `NREA-UNITYFS-003` high (fail closed) |
| Nodes in directory | 50,000 (`--max-nodes`) | `NREA-UNITYFS-003` high (fail closed) |
| Header string length | 4,096 bytes (`--max-string-length`, max 32,768) | `NREA-UNITYFS-003` high (fail closed) |
| Reported node path length | 512 chars (`--max-path-length`, max 32,768) | Longer paths flagged unsafe and truncated with `...` |
| Suspicious compression ratio | 100 (`--max-compression-ratio`) | `NREA-UNITYFS-004` medium (metadata heuristic) |
| Declared uncompressed data bytes | 4 GiB (`--max-uncompressed-bytes`) | `NREA-UNITYFS-004` medium (metadata heuristic) |
| Reported node path samples | 32 (`--max-reported-nodes`, max 1,024) | `node_paths_truncated: true` |

Fail-closed `NREA-UNITYFS-003` (high) is emitted for: missing/unsupported magic (`UnityWeb` /
`UnityRaw` legacy signatures included), unsupported format version, truncated declared size,
blocks-info range overlapping header or extending outside bundle/file, blocks-info sizes zero or
over limit, flag `0x40` clear (no combined blocks/directory info), unsupported compression code
(> 4), unknown block compression code (> 4), zero data blocks, block table/node table outside
blocks-info bounds, block with compressed size 0 and non-zero uncompressed size, node range outside
declared data stream, data blocks extending beyond declared bundle size, header string unterminated
or over `maxStringLength`, and IO/stat failures. A skipped oversized bundle is not hashed
(`sha256: null`). Corrupt/partial metadata is never reported as clean.

### Rules

| Rule | Severity | Trigger | Evidence |
|---|---|---|---|
| `NREA-UNITYFS-001` | `medium` | Bundle blocks-info parsed completely (uncompressed, or LZ4/LZ4HC blocks-info decompressed in memory) and not flagged encrypted | Format/Unity version, block and node counts, compression/encryption status, declared/data sizes, sanitized node path sample; data blocks not read/decompressed/decrypted |
| `NREA-UNITYFS-002` | `info` | Blocks-info uses LZMA/LZHAM, LZ4/LZ4HC decompression fails, or bundle flagged encrypted / encryption status unknown; partial/uninspected | Format/Unity version, compression mode, encryption status, blocks-info sizes, limited reasons; only bounded LZ4/LZ4HC blocks-info decompression is attempted (no LZMA/LZHAM decompression, no decryption, no data-block reads) |
| `NREA-UNITYFS-003` | `high` | Bundle could not be audited (corrupt/truncated/unsupported/over limit/bad magic/IO) | Safe reason string (no local paths) |
| `NREA-UNITYFS-004` | `medium` | Blocks-info or data compression ratio exceeds `maxCompressionRatio`, or declared uncompressed data exceeds `maxUncompressedBytes` | Ratios/sizes and limits; metadata heuristic only (no data-block decompression) |
| `NREA-UNITYFS-005` | `medium` | Node path is absolute, has traversal/backslashes/control chars, or exceeds `maxPathLength` | Count and sanitized sample |

`NREA-UNITYFS-001` and `NREA-UNITYFS-004`/`005` are advisories at `medium`, so the default
`--fail-on high` gate does not fail on them; use `--fail-on medium` to gate on them.
`NREA-UNITYFS-002` is informational and never fails the default gate. `NREA-UNITYFS-003` is `high`
and fails the default gate. An empty directory produces `bundles_found: 0` and a note, not a silent
clean claim.

### CLI and report

```text
node integrations/unity/scan-unityfs.mjs <dir|bundle-file> [options]

  --json <file>                  Write the JSON report to this path
  --fail-on <level>              info | low | medium | high | critical | none (default: high)
  --max-bundles <n>              default 16
  --max-search-depth <n>         default 4
  --max-bundle-bytes <n>         default 536870912 (512 MiB)
  --max-blocks-info-bytes <n>    default 16777216 (16 MiB)
  --max-blocks <n>               default 20000
  --max-nodes <n>                default 50000
  --max-string-length <n>        default 4096 bytes (maximum 32768)
  --max-path-length <n>          default 512 chars (maximum 32768)
  --max-compression-ratio <n>    default 100
  --max-uncompressed-bytes <n>   default 4294967296 (4 GiB)
  --max-reported-nodes <n>       default 32 (maximum 1024)
  -h, --help                     Show help
```

Exit codes: `0` pass, `1` findings at or above `--fail-on`, `2` usage or IO error.

The JSON report is a NREA-style subset: `schema_version`, `tool` (`nrea-unity-assetbundle-adapter`
version `0.1.0`), `generated_utc`, `experimental: true`, `root_label` (basename only), `target_kind`
(`assetbundle-directory` or `assetbundle-file`), `limits`, `bundles_found`, `bundles_scanned`,
`bundles_truncated`, `bundles` (sanitized relative path, bytes, SHA-256, header fields, compression
mode/code, flags-derived booleans, encryption status/flag, blocks-info offset/ratio/readability,
`complete`, `limited_reasons`, trailing bytes, data area start, block/node counts, block totals and
compression counts, data compression ratio, bounded sanitized node path samples, unsafe node path
counts/samples, ratio suspicion flags, optional `error`), `findings` (`id`, `rule_id`, `title`,
`severity`, `category`, `path`, `origin`, `evidence`, `remediation`), `summary`, and `notes`. Paths
are relative to the target; no absolute local paths are written. Node paths are normalized to
forward-slash relative labels (drive prefixes and traversal segments stripped, control characters
replaced with `?`).

## 3. Synthetic fixture

`fixtures/unity-demo/assetbundles/build-bundles.mjs` deterministically builds six small synthetic
bundles (no timestamps, randomness, real Unity assets or secrets). Rebuild is byte-for-byte
idempotent and verified by `fixtures/unity-demo/assetbundles/test-fixture.mjs`.

| Fixture file | Bytes | SHA-256 (prefix) | Layout / purpose | Adapter result |
|---|---|---|---|---|
| `pricing-uncompressed.bundle` | 373 | `62ae7178...` | Format 7, Unity 2022.3.15f1, front blocks-info, nodes `assets/pricing.bundle`, `CAB-3f9a1c7d2e8b4a60`, `assets/pricing.resS` | complete; `NREA-UNITYFS-001` medium |
| `catalog-atend-v8.bundle` | 324 | `7f1614ee...` | Format 8, Unity 6000.0.23f1, at-end blocks-info, 4 blocks, 2 nodes | complete; `NREA-UNITYFS-001` medium |
| `lz4-compressed-info.bundle` | 214 | `d03b7192...` | Format 8, LZ4-flagged blocks-info placeholder (not a real LZ4 stream) | partial (`blocks-info-decompression-failed`); `NREA-UNITYFS-002` info |
| `lzma-compressed-info.bundle` | 177 | `b30ba011...` | Format 7, LZMA-flagged blocks-info placeholder (not a real LZMA stream) | partial (`blocks-info-compressed`); `NREA-UNITYFS-002` info |
| `encrypted-flag.bundle` | 177 | `222acad0...` | Format 8, modern encryption flag `0x400` set (placeholder, not real encryption) | partial (`bundle-encrypted`); `NREA-UNITYFS-002` info |
| `lz4-ratio-suspicious.bundle` | 96 | `ae2f505e...` | Format 8, LZ4-flagged header declaring 10 MiB blocks-info from 16 stored bytes | partial (`blocks-info-decompression-failed`); `NREA-UNITYFS-002` info + `NREA-UNITYFS-004` medium |

The fixture self-test also checks that committed bytes match a deterministic rebuild, that node
paths are clean relative synthetic paths, and that no drive/user paths or real asset data are
embedded. Corrupt, truncated, hostile-path, huge-count and limit-bound cases are generated in
temporary test directories and removed after each test.

## 4. Measured results (MEASURED)

Measured on 2026-12-16 UTC with Node v24.14.1 and `target/release/nrea.exe` (NREA 0.4.0) on the
synthetic fixture; these numbers are **MEASURED** only for the synthetic fixture. Real Unity Editor
build validation is reported separately in section 5 (bounded LZ4HC blocks-info decompression and
complete metadata parse on all three real bundles).

- Fixture build: 6 bundles, 1,361 bytes total; all six rebuilds byte-identical (idempotent).
- Fixture self-test: **7 passed, 0 failed**.
- Adapter `node:test` suite: **20 passed, 0 failed** (includes a valid LZ4/LZ4HC blocks-info
  decompression test and malformed/bound tests; the committed synthetic LZ4 placeholder still
  fails closed as partial/uninspected).
- Adapter directory scan (`fixtures/unity-demo/assetbundles`, `--fail-on high`): **6/6 bundles**,
  2 complete + 4 partial/uninspected; **7 findings** — critical 0, high 0, medium 3, low 0, info 4
  (`NREA-UNITYFS-001` ×2, `NREA-UNITYFS-002` ×4, `NREA-UNITYFS-004` ×1); exit code **0**.
- Same directory with `--fail-on medium`: 3 findings at/above medium; exit code **1** (policy gate).
- Single `pricing-uncompressed.bundle` scan: 1 finding (`NREA-UNITYFS-001` medium), complete
  metadata, nodes `assets/pricing.bundle`, `CAB-3f9a1c7d2e8b4a60`, `assets/pricing.resS`; exit
  code **0** at `--fail-on high`.
- Single `lz4-compressed-info.bundle` scan: 1 finding (`NREA-UNITYFS-002` info), partial
  (`blocks-info-decompression-failed`), `blocks_info_readable: false`, `complete: false`; exit
  code **0**.
- Core `nrea scan fixtures/unity-demo/assetbundles`: 8 files scanned (6 bundles + 2 fixture `.mjs`
  scripts), 18,506 bytes, **1 finding** (`NREA-INT-001` low, no integrity manifest) and incomplete
  completeness notes because the core scanner treats the six bundles as opaque native binaries.
  `nrea report` wrote `benchmarks/results/unity-assetbundle-dashboard.html`.
- Temp dirs: none created by the e2e; leftover `nrea-unityfs-test-*` temp dirs after tests: **0**.
- Evidence hygiene: 14 raw/dashboard evidence files checked; no absolute drive, user, temp or repo
  paths found.

Raw evidence lives under `benchmarks/raw/unity-demo-assetbundle/` (`summary.json`, adapter JSON
reports and outputs, fixture/adapter test outputs, core scan JSON/output) and the dashboard at
`benchmarks/results/unity-assetbundle-dashboard.html`.

## 5. Real Unity build validation (MEASURED)

Measured on 2026-12-16 UTC on a real Unity 6000.6.11f1 Editor (batchmode, `-nographics -quit`,
`BuildPipeline.BuildAssetBundles`, `BuildTarget.StandaloneWindows64`) with
`scripts/unity-assetbundle-real-e2e.ps1` and Node v24.14.1. The script copies
`fixtures/unity-demo` to a temporary folder, removes the fixture player-build script and package
dependency from the temp copy only, generates the fixture scene if missing, adds a temp-only
`NreaBundleBuild` editor method, builds three real bundles of `Assets/Scenes/Demo.unity`, runs
`integrations/unity/scan-unityfs.mjs` on the bundle directory and on each single bundle, writes
path-scrubbed evidence to `benchmarks/raw/unity-assetbundle-real/`, and deletes the temporary folder
(unless `NREA_UNITY_KEEP_TEMP=1`). Tracked fixture sources and `fixtures/unity-demo/Builds` were not
modified; no `.meta` files were left in the repository.

Build result: Unity exit code **0**, all three `BuildPipeline.BuildAssetBundles` calls succeeded
(0 compile errors, 0 compile warnings, 15.2 s wall clock; bundle sizes and SHA-256 hashes are
recorded in `benchmarks/raw/unity-assetbundle-real/summary.json`).

| Real bundle | Build options | Bytes | SHA-256 | Parsed blocks-info / node facts | Adapter result |
|---|---|---|---|---|---|
| `nrea-demo-uncompressed.bundle` | `UncompressedAssetBundle` | 643,024 | `9b35a754...` | format 8, header unity_version `5.x.x`, unity_revision `6000.6.11f1`, flags `0x243`, blocks-info `lz4hc` (75 stored / 121 uncompressed) -> 1 block, 2 nodes (`BuildPlayer-Demo.sharedAssets`, `BuildPlayer-Demo`) | complete; `NREA-UNITYFS-001` medium |
| `nrea-demo-default.bundle` | `None` (Unity default) | 67,477 | `488e2caa...` | format 8, `5.x.x` / `6000.6.11f1`, flags `0x243`, blocks-info `lz4hc` (77 / 121) -> 1 block, 2 nodes (same paths) | complete; `NREA-UNITYFS-001` medium |
| `nrea-demo-lz4.bundle` | `ChunkBasedCompression` | 156,524 | `9c6da927...` | format 8, `5.x.x` / `6000.6.11f1`, flags `0x243`, blocks-info `lz4hc` (103 / 161) -> 5 blocks, 2 nodes (same paths) | complete; `NREA-UNITYFS-001` medium |

Adapter results on the real bundle directory (`--fail-on high`): **3/3 bundles scanned, 3 complete,
0 partial/uninspected, 3 findings (critical 0, high 0, medium 3, low 0, info 0 ?
`NREA-UNITYFS-001` x3), exit code 0**. Single-bundle scans of each real bundle each produced 1
medium finding, `blocks_info_readable: true`, `complete: true`, `encryption_status: "unencrypted"`,
`limited_reasons: []`, block counts 1/1/5, `node_count: 2`, node paths
`["BuildPlayer-Demo.sharedAssets", "BuildPlayer-Demo"]`, exit code 0.

Honest findings from the real build:

- Unity 6000.6.11f1 compresses the blocks-info table with **LZ4HC (`flags & 0x3F` = 3)** even when
  `BuildAssetBundleOptions.UncompressedAssetBundle` is used (that option affects the data blocks,
  not the blocks-info table). The adapter's bounded pure-JS LZ4 block decoder decompresses the
  blocks-info in memory (output exactly 121/121/161 bytes) and parses the block/node tables; data
  blocks are still never read, decompressed or extracted.
- Real Unity 6 bundles put the compatibility string `5.x.x` in the first header string
  (`unity_version`) and the editor version `6000.6.11f1` in the second (`unity_revision`). The
  adapter uses `unity_revision` for version-era flag semantics when `unity_version` is not numeric,
  so `flags_raw` `0x243` is interpreted as modern blocks-info padding `0x200` + compression `0x03`
  + directory `0x40` (`unencrypted`; `0x1400` encryption bits clear). Unparseable versions with
  only `0x200` remain `unknown` and partial.
- These results validate real-bundle header parsing, bounded LZ4HC blocks-info decompression,
  real block-table/node-table parsing, finding emission, gate behavior and temp/path hygiene. They
  do **not** validate real encrypted bundles, LZMA/LZHAM blocks-info, Addressables builds or
  serialized asset parsing/extraction.

Raw evidence: `benchmarks/raw/unity-assetbundle-real/summary.json`, `build-summary.json`,
`adapter-real-dir-scan.json`/`-output.txt`, and
`adapter-real-single-{uncompressed,default,lz4}-scan.json`/`-output.txt` (10 files; path-hygiene
check found no absolute drive, user, temp or repo paths).

## 6. Honest limitations

- **Real-build coverage.** Tested on synthetic fixtures and on real Unity 6000.6.11f1
  `BuildPipeline.BuildAssetBundles` output (3 bundles, all parsed completely via bounded LZ4HC
  blocks-info decompression); not on Addressables builds, other Unity versions, real encrypted
  bundles, or LZMA/LZHAM blocks-info. The committed LZ4/LZMA compressed fixtures are flag/layout
  variants with placeholder payloads; real LZ4/LZ4HC blocks-info is exercised by the real-build
  script and by a temporary literal-only LZ4 unit test.
- **Bounded blocks-info LZ4/LZ4HC decompression only; no decryption.** LZ4/LZ4HC blocks-info is
  decompressed in memory within the declared uncompressed size and `maxBlocksInfoBytes`; LZMA/LZHAM
  blocks-info, malformed LZ4 streams, and encrypted/ambiguous-flag bundles remain partial/
  uninspected (`NREA-UNITYFS-002`) and are never claimed clean. Data blocks are never read,
  decompressed, decrypted or extracted.
- **No serialized asset parsing.** SerializedFile objects, textures, scripts, MonoBehaviour data,
  shaders and resource streams are not parsed, decompressed, decrypted, extracted or executed.
- **No rewriting.** The adapter is read-only and never repairs or repacks a bundle.
- **Flag ambiguity.** Official Unity docs do not publish binary flag values; the encryption/padding
  interpretation follows public community descriptions and is version-era dependent. Unparseable
  Unity versions with only the legacy `0x200` bit are reported as `unknown`, not unencrypted.
- **Format coverage.** Format versions 6-8 only; version 9+ fail closed. Directory discovery relies
  on common bundle extensions; a single-file target is parsed regardless of extension.
- **Not DRM.** Unity AssetBundle compression and encryption are not DRM. Client-side keys and
  decoders are extractable and can be bypassed. Do not put authoritative pricing, entitlement,
  license or secret logic in AssetBundles.
- **Recommended hardening (defense in depth).** Ship only client-safe assets, keep authoritative
  logic and secrets on a server you control, use IL2CPP with managed code stripping for code
  protection (with the caveat that IL2CPP is still reversible), and treat every shipped bundle as
  readable by users and analysts.
- **Heuristics.** `NREA-UNITYFS-004` is a declared-size/ratio metadata heuristic, not proof of a
  decompression bomb; `NREA-UNITYFS-001` is advisory, not a vulnerability by itself.

## 7. Reproduction

From the repository root (Node 22+, PowerShell):

```powershell
# rebuild synthetic fixture bundles (deterministic)
node fixtures/unity-demo/assetbundles/build-bundles.mjs

# fixture self-test and adapter tests
node --test fixtures/unity-demo/assetbundles/test-fixture.mjs
node --test integrations/unity/scan-unityfs.test.mjs

# adapter scans (stdout summary + JSON report)
node integrations/unity/scan-unityfs.mjs fixtures/unity-demo/assetbundles --fail-on high --json benchmarks/raw/unity-demo-assetbundle/adapter-dir-scan.json
node integrations/unity/scan-unityfs.mjs fixtures/unity-demo/assetbundles/pricing-uncompressed.bundle --fail-on high

# full synthetic e2e evidence + core scan + dashboard
powershell -ExecutionPolicy Bypass -File scripts/unity-assetbundle-e2e.ps1

# real Unity Editor AssetBundle build validation (needs Unity Editor; temp copy + cleanup)
powershell -ExecutionPolicy Bypass -File scripts/unity-assetbundle-real-e2e.ps1
```

Optional environment variables for the real-build script: `NREA_UNITY_PATH` (full path to
`Unity.exe`; default prefers `6000.6.11f1` under Unity Hub Editor, else newest installed) and
`NREA_UNITY_KEEP_TEMP=1` (keeps the temporary project/bundle/log folder for inspection).

Exit codes: `0` pass, `1` findings at/above `--fail-on`, `2` usage or IO error.
