# NREA protection planner (`nrea plan`)

`nrea plan` turns an existing scan report, a planning policy profile, and an optional platform
hint into a deterministic, structured, auditable protection plan. It is a read-only advisory
layer above NREA capabilities: it reads a JSON scan report, makes no network calls, executes no
commands, and never modifies artifacts. Actions in the plan are recommendations with safe
placeholder commands; nothing is run automatically.

The planner understands the built-in release rules plus cycle-8 and cycle-10 findings and
capabilities: Electron fuse auditing (`NREA-EFUSE-*`), Android DEX metadata (`NREA-DEX-*`),
Unreal IoStore metadata (`NREA-IOSTORE-*`), native exported-symbol advisories
(`NREA-NATIVE-006/007`), the secure-architecture adapter rules (`NREA-ARCHA-*`), asset
encryption/keyring/rotation guidance (`nrea assets`), Tauri v2 configuration/capability/release
advisories (`NREA-TAURI-*`), and Unity IL2CPP metadata/layout advisories (`NREA-IL2CPP-*`).
Adapter findings are planned from the adapter's report; the planner does not merge multiple
reports and never rewrites binaries, fuses, DEX, Tauri bundles, IL2CPP players, or archives.

- Crate: `crates/nrea-plan/` (pure Rust: `serde`, `serde_json`, `sha2`, `hex`, `nrea-core`).
- CLI: `nrea plan <scan-report.json> [--policy <profile>] [--platform <hint>] [--json <out>] [--markdown <out>]`.
- Schema: `schemas/plan.schema.json` (`schema_version` `1.0`), validated by
  `scripts/validate-schemas.py` for `plan.json` and `plan-*.json` under `benchmarks/raw/`.
- Evidence: `benchmarks/raw/plan-demo/`.

## CLI contract

```
nrea plan <scan-report.json> [options]

  --policy <profile>    audit | standard | hardened | custom   (default: standard)
  --platform <hint>     auto | js | electron | tauri | dotnet | unity | unreal | godot |
                        android | ios | python | web | java | native | generic (default: auto)
  --json <out>          Write the plan JSON
  --markdown <out>      Write a deterministic Markdown rendering
```

Exit codes:

- `0` — a valid plan was produced (the planner is advisory and is **not** a policy gate; there is
  no `--fail-on`). High-risk findings are reported in `summary.risk_level`, not as a non-zero exit.
- `2` — usage error, unreadable file, oversized input, malformed scan report, unknown policy
  profile, or unknown platform hint. Errors are printed to stderr with a clear reason.

Stdout is a concise one-line summary (plan id prefix, root label, platform, policy, risk level,
finding count, action counts by priority, automated action count) plus output paths when files
are written. No new `nrea plan` flags were added in cycle 9 or cycle 10; new platform/finding
support is rule mapping and platform detection inside the planner.

## Input contract and bounds

The input is a scan report JSON with `schema_version` `"1.0"`:

- `root_label` (required string, non-empty) and `findings` (required array). Each finding requires
  `rule_id`, `severity` (`critical|high|medium|low|info`), `category`, and `path`.
- Optional: `profile`, `generated_utc`, `assets` (array of objects with `path`), `completeness`
  (`{ "complete": bool }`), and `summary` counts.
- Both standard `nrea scan` reports and platform adapter reports are accepted because adapter
  reports share `schema_version`, `root_label`, and `findings`. Verified adapter inputs include
  `integrations/electron/scan-asar.mjs`, `integrations/electron/scan-fuses.mjs`,
  `integrations/android/scan-apk.mjs` (APK manifest + DEX metadata),
  `integrations/unreal/scan-unreal.mjs` (pak + IoStore `.utoc/.ucas`),
  `integrations/architecture/scan-architecture.mjs`, `integrations/ios/scan-ipa.mjs`,
  `integrations/python/scan-python.mjs`, `integrations/web/scan-web.mjs`,
  `integrations/tauri/scan-tauri.mjs` (Tauri v2 configuration/capabilities/release tree), and
  `integrations/unity/scan-il2cpp.mjs` (Unity IL2CPP `global-metadata.dat` and release layout).
- The planner consumes **one report per plan**. Core `nrea scan` reports contain built-in rules
  (including `NREA-NATIVE-006/007`, `NREA-ASSET-001`, `NREA-INT-001`); adapter-only findings
  (`NREA-EFUSE-*`, `NREA-DEX-*`, `NREA-IOSTORE-*`, `NREA-ARCHA-*`, `NREA-ASAR-*`, `NREA-PAK-*`,
  `NREA-APK-*`, `NREA-IOS-*`, `NREA-WEB-*`, `NREA-PY-*`, `NREA-UNITYFS-*`, `NREA-TAURI-*`,
  `NREA-IL2CPP-*`) must be supplied in an adapter report.
  The planner does not merge an adapter report into a core scan report or convert findings between
  report formats; that remains a documented future integration option. Each report is planned
  separately.

Bounds and fail-closed behavior:

- Maximum input size: 16 MiB (`MAX_PLAN_INPUT_BYTES`); maximum findings: 20,000; maximum asset
  paths: 50,000. Exceeding a bound exits `2` with a size/limit error.
- Malformed JSON, missing required fields, wrong `schema_version`, invalid severity, or
  non-object/non-array fields exit `2` with the field/index in the error message.
- Counts are computed from the `findings` array. If the input `summary` counts disagree, the plan
  notes the mismatch in `limitations`. If `completeness.complete` is `false`, the plan notes that
  skipped/uninspectable entries may hide exposures.
- Sanitization: paths are normalized to relative forward-slash paths with no absolute prefixes,
  drive letters, `..`, control characters, or secret-like tokens; absolute input paths are
  reduced to their basename. `root_label` is reduced to a safe basename. Secret-like tokens are
  redacted. Input `title`, `evidence`, and `remediation` are never copied into the plan, so
  secrets in evidence are not echoed.

## Output contract (`schemas/plan.schema.json`)

Top-level fields (`additionalProperties: false`):

| Field | Meaning |
| --- | --- |
| `schema_version` | `"1.0"` |
| `plan_id` | 64-hex SHA-256 of canonical plan inputs: schema version, sanitized root label, report profile, policy profile, selected/detected platform and source, completeness flag, sorted findings (`rule_id`, `severity`, `category`, `path`), sorted asset paths. Timestamps and tool versions are excluded. |
| `planner` | `{ "name": "nrea-plan", "version": "<workspace version>" }` |
| `source` | Sanitized `root_label`, report schema/profile, and sanitized input `generated_utc` (or `null`). The plan has no wall-clock timestamp of its own. |
| `policy` | Planning profile and its semantics description. |
| `platform` | `selected`, `detected`, `source` (`auto` or `explicit`), and bounded sorted detection `signals`. |
| `summary` | `risk_level` (`critical..info` or `none`), finding counts by severity and rule, action counts by priority (`P0..P3`) and category, `automated_actions`. |
| `actions` | Deterministically ordered actions (see below). |
| `capabilities` | What NREA can and cannot do (statuses `supported`, `experimental`, `planned`, `unsupported`). Includes asset encryption at rest/keyring/rotation and per-platform cycle-8/cycle-10 capabilities. |
| `limitations` | Honest limits, platform notes, asset at-rest/rotation note, custom-profile note, incomplete-scan note, summary-mismatch note. |
| `next_commands` | Deduplicated lifecycle-ordered CLI suggestions with placeholders only (no secrets). |

Each action has: `id` (`ACT-<12 hex>` derived from a SHA-256 of the action's canonical content),
`priority` (`P0..P3`), `category` (`remove`, `archive`, `strip-debug`, `harden`, `build-config`,
`server-isolation`, `verify`, `benchmark`, `manual-review`), `title`, `targets` (sanitized relative
paths, rule ids, or explicit placeholders such as `<staged-dir>`), `rule_ids`, `rationale`,
`command` (safe suggestion or `null`), `snippet` (external build/config guidance or `null`),
`reversible`, and `automated_by_nrea`.

Determinism:

- Findings are canonicalized by `(rule_id, path, category, severity)` for `plan_id`; actions are
  sorted by `(priority, category order, title, targets, rule_ids, command, rationale)` and
  deduplicated by full content; identical inputs (even with findings in a different order)
  produce byte-identical JSON and Markdown. No current time, random value, environment data, or
  filesystem access is used.

## Policy profiles

Priorities map from finding severity: critical/high `P0`, medium `P1`, low `P2`, info `P3`.
New hardening guidance mappings (`NREA-EFUSE-*`, `NREA-DEX-*`, `NREA-IOSTORE-*`,
`NREA-NATIVE-006/007`, `NREA-TAURI-*` non-secret rules, `NREA-IL2CPP-*`) use the same hardening
bump as platform guidance: `hardened` moves them one level higher (capped at `P0`), `audit` shifts
them down one level (capped at `P3`). Architecture mappings (`NREA-ARCHA-*`) follow the existing
architecture priority rule (audit down one level, no hardened bump). Exposed secret findings
(`secret-exposure`, `embedded-secret-material`, `NREA-SEC-*`, `NREA-ARCHA-003`,
`NREA-EXT-GITLEAKS`, `NREA-TAURI-047/048/049/050`) are always `P0`.

| Profile | Semantics |
| --- | --- |
| `audit` | Report-only: automated protect `remove`/`archive`/`strip-debug` actions become `manual-review` with no command; non-secret priorities shift down one level (capped at `P3`); missing-manifest action becomes manual-review (audit policy writes no manifest); harden/verify/benchmark guidance remains dry-run/read-only suggestions. New cycle-8/cycle-10 actions are already `automated_by_nrea: false` and remain advisory/manual-review/build-config guidance. |
| `standard` | Staged removal/archival via `nrea protect --dry-run`, JS/.NET hardening guidance, platform build guidance, server isolation, manifest verify, functional benchmark. |
| `hardened` | Like standard, but protect/harden commands include `--sign-key <signing-key.json>` (required by the hardened policy for both dry-run and apply), verification uses `nrea verify <staged-dir> --require-signature --public-key <public-key>`, and platform/cycle-8 hardening guidance is prioritized one level higher. |
| `custom` | Uses standard planning semantics and adds a limitation noting that `nrea plan` does not load a custom policy file; apply custom policy decisions outside the planner. |

### Starter policy presets (`nrea init`)

`nrea init --preset game|app|agent|strict` writes a starter `nrea.policy.json`
for the `scan`/`protect`/`verify`/`attest`/`harden` pipeline. Presets are not
planner profiles: `nrea plan --policy` still accepts only
`audit|standard|hardened|custom`. Each preset keeps a schema-valid base
`profile`: `game`, `app`, and `agent` use `standard` (with documented overrides:
`game` adds `**/*.pck`/`**/*.utoc`/`**/*.ucas` to `assets.internal_globs` and
ignores `**/MonoBleedingEdge/**`; `agent` sets `verification.fail_on` to
`medium`), while `strict` uses `hardened` (`sign_manifest` and
`require_signature` enabled, `fail_on: medium`, `**/*.pdb`, `**/*.map`,
`**/src/**` prohibited in protected output). With no `--preset`, `nrea init`
keeps its existing `--profile standard` default. See `docs/cli-reference.md`
for the full preset table and caveats.

## Platform detection and matrix

Auto-detection combines rule-id signals (strongest), file markers, and extensions, with a fixed
precedence: rule signals first, then stronger file markers, then platform rank. Detection uses
only report rule ids, finding paths, asset paths, and `root_label`; it never reads artifact file
contents.

Examples:

- `NREA-PCK-*` -> godot; `NREA-JAR-*` or `.jar/.war/.class/.jar!` -> java; `NREA-APK-*`,
  `NREA-DEX-*`, `.apk/.aab/.dex/.apk!/.aab!`, or `AndroidManifest.xml` -> android;
  `NREA-IOS-*`, `.ipa/.ipa!/mobileprovision`, `Payload/`, `Info.plist` -> ios;
  `NREA-ASAR-*`, `NREA-EFUSE-*`, `.asar/.asar!`, an `electron` path/root marker, or a fuse path
  marker -> electron; `package.json` alone -> js, while `package.json` plus an electron/asar/fuse
  marker -> electron.
- `NREA-PAK-*`, `NREA-IOSTORE-*`, `.pak/.pak!/.utoc/.ucas`, `Content/Paks/`, or an `iostore`
  path marker -> unreal.
- `NREA-PY-*` or `.py/.pyc/.whl/pyproject.toml` -> python; `NREA-WEB-*` or `.html/.css` (without
  `package.json`) -> web; `NREA-NATIVE-*` or `.exe/.elf/.so/.dylib/.macho/.sys/.out/.bundle/.o`
  (and versioned `.so.N`) -> native.
- Tauri markers (`NREA-TAURI-*`, `tauri.conf.json`/`tauri.conf.json5`/`tauri.toml`, platform
  configs such as `tauri.windows.conf.json`, `src-tauri/` paths, or a `tauri` root label) -> tauri.
  Tauri rule signals win over frontend `.js/.html` and `package.json` markers; detection is a path
  heuristic only and never reads config contents.
- Unity markers (`NREA-UNITYFS-*`, `NREA-IL2CPP-*`, `UnityPlayer`, `_Data/Managed/`,
  `Assembly-CSharp`, `GlobalGameManagers`, `il2cpp_data/`, `global-metadata.dat`, `UnityFS`
  path/filename marker, `.unity`) -> unity. `UnityFS` path detection is a path heuristic only; the
  planner does not parse UnityFS bundle contents or IL2CPP metadata.
- `.csproj/.sln/.deps.json/.runtimeconfig.json/.dll` -> dotnet. A native PE `.dll` is detected as
  native when a `NREA-NATIVE-*` rule is present (rule signals win); otherwise `.dll` is treated as
  dotnet.

`--platform <hint>` overrides `selected` while `detected` and `source: "explicit"` remain recorded.
An explicit hint on an unrecognized report is respected, but platform guidance is only added when
there is at least one exposure finding (not only `NREA-INT-001`; positive `NREA-ARCHA-006`
server-authority evidence does not trigger platform hardening actions).

| Platform | Detection signals (examples) | Planner recommendations | Automated by NREA? | Honest status |
| --- | --- | --- | --- | --- |
| `js` | `package.json`, `.js/.ts` | protect remove/archive for source, maps, dev configs, docs; `nrea harden ... --adapter js-terser` and `js-obfuscator`; server-isolation for pricing/entitlement/secret logic | protect/harden commands yes (external Terser/javascript-obfuscator needed for harden) | Auditing supported; hardening raises effort only |
| `electron` | `.asar`, `NREA-ASAR-*`, `NREA-EFUSE-*`, `electron` path/root, fuse path marker, `package.json` + electron marker | same JS guidance; `node integrations/electron/scan-asar.mjs <app.asar> --json <asar-scan.json>`; `node integrations/electron/scan-fuses.mjs <release-dir> --json <fuse-scan.json>`; `NREA-EFUSE-001..008` -> package-time `@electron/fuses` build-config + OS code signing/notarization; `NREA-EFUSE-009..014` structural repackage/re-inspect guidance | protect/harden yes; ASAR/fuse scans external Node adapters; fuse guidance no (external Electron packaging/signing) | Experimental adapter; fuses are package-time flags, not encryption/signing; OS code signing is required to resist flipping; no ASAR/binary rewriting, code-signature verification, or V8 bytecode inspection |
| `tauri` | `NREA-TAURI-*`, `tauri.conf.json`/`.json5`/`tauri.toml`, platform configs (`tauri.*.conf.json`/`.toml`), `src-tauri/`, `tauri` root label | advisory scan `node integrations/tauri/scan-tauri.mjs <release-dir> --json <tauri-scan.json>`; `NREA-TAURI-001..018` configuration and `030..037` capability advisories -> non-automated `build-config`/`manual-review`; `040..046` release-tree exposures -> non-automated `remove`/`strip-debug`; `047..050` secret findings -> `P0` `manual-review` rotation + `server-isolation`; `060` fixture marker -> `manual-review`; advisory Tauri hardening build-config snippet (no JS harden actions) | no (all Tauri findings advisory) | Experimental static config/capability/frontend heuristics on synthetic fixtures; no Tauri build/runtime validation, no updater-signature verification, no bundle/installer rewriting |
| `dotnet` | `.csproj/.deps.json/.runtimeconfig.json/.dll`, `NREA-ARCH-001` | protect remove/archive; `nrea harden ... --adapter dotnet-obfuscar`; `dotnet publish` trimmed/Native AOT snippets without symbols | protect/harden yes (Obfuscar required); build-config guidance no | Supported; Obfuscar incompatible with single-file; trimming/AOT are not obfuscation |
| `unity` | `NREA-UNITYFS-*`, `NREA-IL2CPP-*`, `UnityPlayer`, `_Data/Managed/`, `Assembly-CSharp`, `il2cpp_data/`, `global-metadata.dat`, `UnityFS` path marker, `.unity` | protect remove/archive; build-config snippet for IL2CPP, `ManagedStrippingLevel.High`, `stripEngineCode = true`; do not ship `*_BackUpThisFolder_ButDontShipItWithYourGame`; IL2CPP re-scan `node integrations/unity/scan-il2cpp.mjs <release-dir> --json <il2cpp-scan.json>`; `NREA-IL2CPP-001..008` advisory mappings | protect yes; IL2CPP/build-config guidance no | Unity auditing/hook supported; IL2CPP metadata adapter experimental (metadata-only, read-only; real Unity 6000.6.11f1 metadata version 108 partially observed: header/41 sections, strings, literal sample, image names; type/method/field/attribute tables not decoded; corrupt/truncated v108 and v112 fail closed; synthetic fixtures parse fully for 27/29/31); IL2CPP module must be installed; `UnityFS` detection is path-only (bundle contents are audited by the separate optional adapter) |
| `unreal` | `.pak/.pak!/.utoc/.ucas`, `Content/Paks/`, `NREA-PAK-*`, `NREA-IOSTORE-*`, `iostore` marker | adapter scan `node integrations/unreal/scan-unreal.mjs <release-dir> --json <unreal-scan.json>`; rebuild without sources/debug/staging; `NREA-IOSTORE-001` -> review pak/IoStore encryption + signing and server-authoritative asset delivery; `NREA-IOSTORE-002` -> verify key handling; `NREA-IOSTORE-003` -> rebuild/validate container | no (advisory) | Experimental; metadata-only pak/IoStore auditing; no decryption, content extraction, or rewriting; encrypted contents not inspected |
| `godot` | `.pck`, `NREA-PCK-*` | rebuild PCK without scripts/dev configs/docs/secrets; release export guidance | no (advisory) | Built-in PCK auditing; no PCK rewriting/decryption |
| `android` | `.apk/.aab/.dex/.apk!/.aab!`, `AndroidManifest.xml`, `NREA-APK-*`, `NREA-DEX-*` | adapter scan; build-config snippets for `android:debuggable="false"`, `android:usesCleartextTraffic="false"`, `minifyEnabled true`, `shrinkResources true`, R8/ProGuard `-g:none`, `strip --strip-unneeded <lib.so>`; `NREA-DEX-001/002` -> strip DEX debug/source metadata; `NREA-DEX-003` -> remove build paths; `NREA-DEX-004` -> re-inspect; server-isolation action for DEX rules; rotate secrets | no for APK/DEX findings (verify/benchmark only) | Experimental synthetic fixture; read-only APK/DEX metadata auditing; no bytecode disassembly/decompilation, signing verification, or APK/DEX rewriting |
| `ios` | `.ipa/.ipa!`, `Info.plist`, `Payload/`, `NREA-IOS-*` | adapter scan; build-config snippet for `get-task-allow = false`, Strip Debug Symbols During Copy / Strip Linked Product; rotate secrets | no for IPA archive findings | Experimental synthetic fixture; no Mach-O disassembly/signing verification/IPA rewriting |
| `python` | `.py/.pyc/.pyo/.whl`, `pyproject.toml`, `NREA-PY-*` | protect remove for loose sources/configs/docs/tests; adapter scan `node integrations/python/scan-python.mjs <release-dir> --json <python-scan.json>`; minimal release guidance | protect yes for loose files; adapter/build guidance no | Experimental adapter; bytecode is not secrecy |
| `web` | `.html/.css` (no `package.json`), `NREA-WEB-*` | protect remove for file-level findings; adapter scan `node integrations/web/scan-web.mjs <release-dir> --json <web-scan.json>`; production build guidance (no source maps/dev markers/comments) | protect yes for file-level findings; adapter/build guidance no | Experimental heuristic adapter |
| `java` | `.jar/.war/.class/.jar!`, `NREA-JAR-*` | `javac -g:none` snippet and R8/ProGuard guidance; rebuild JAR without sources/configs/docs/debug entries | no for JAR findings (NREA does not rewrite JARs) | Auditing supported; `-g:none` removes debug attributes only |
| `native` | `.exe/.elf/.so/.dylib/.macho/.bundle/.o`, `NREA-NATIVE-*` | strip-debug/rebuild guidance with verified GCC flags (`-O2 -s -fvisibility=hidden -fstack-protector-strong -D_FORTIFY_SOURCE=2 -flto -Wl,-z,relro,-z,now -Wl,--as-needed`); `NREA-NATIVE-006/007` -> advisory build-config to reduce exported symbol surface (`.def`/`__declspec(dllexport)` or ELF hidden visibility); remove loose `.pdb` via protect | loose debug files yes; embedded metadata/export guidance no | PE/ELF/Mach-O metadata auditing; exported symbols are Low advisories; no Mach-O exports trie, disassembly, or binary rewriting |
| `generic` | no platform markers | rule/category actions plus verify/benchmark | protect yes | Generic release auditing supported |

Architecture adapter reports are source-level reports; path-based detection may select `js` when
the report paths are `.js` client files, adding JS hardening guidance alongside server-isolation
actions. Use `--platform generic` explicitly if you want only rule/category actions for a
source-only architecture report; `detected` remains recorded.

## Rule/category mapping (high level)

- `NREA-SRC-001`, `NREA-CFG-001`, `NREA-DOC-001`, `NREA-META-001` -> `remove` (protect removes
  from a staged copy; archive-backed findings such as `NREA-JAR/APK/IOS/ASAR/PAK/PCK` become
  rebuild guidance with `automated_by_nrea: false`).
- `NREA-MAP-001`, `NREA-ASSET-001`, `NREA-DBG-001` -> `archive` / `strip-debug` with
  `nrea protect --dry-run`.
- `NREA-NATIVE-*`, `NREA-JAR-002/005`, native library metadata -> `strip-debug` rebuild guidance
  (no binary/JAR rewriting).
- `NREA-ARCH-001`, `NREA-WEB-ARCH-001` -> `server-isolation`.
- `NREA-INT-001` -> `verify` (generate/sign manifest via protect; hardened includes `--sign-key`).
- Secret patterns (`secret-exposure`, `NREA-SEC-*`, `NREA-EXT-GITLEAKS`) -> `manual-review`
  rotation action at `P0` plus a `server-isolation` action to move secrets server-side.
- Android/iOS manifest, transport, backup, exported-component, provisioning, data-sharing
  advisories -> `build-config` snippets; Python/web/Unreal/Godot advisories -> mapping shown
  above; unknown categories fall back to `manual-review`.
- Baseline lifecycle actions are always included: verify the staged manifest and benchmark
  functional compatibility. Empty findings produce only these two actions (`risk_level: none`).

### Cycle-8 rule mappings

| Rule(s) | Category | Action and rationale | Automated by NREA? |
| --- | --- | --- | --- |
| `NREA-EFUSE-001..008` | `build-config` | Apply hardened Electron fuse states at package time with `@electron/fuses` (snippet lists `FuseV1Options` recommended states), then OS code sign/notarize. Fuses are package-time flags, not encryption or signing; fuses flipped after signing invalidate the signature and an unsigned binary can be flipped back. | No; NREA does not rewrite Electron binaries, flip fuses, or verify signatures |
| `NREA-EFUSE-009..012`, `014` | `build-config` | Repackage/upgrade with a supported Electron/@electron/fuses version, an intact fuse wire, and all v1 fuse slots before OS code signing; re-run the fuse adapter. | No |
| `NREA-EFUSE-013` | `manual-review` | Inspect the uninspected Electron binary (missing sentinel, size above `--max-binary-bytes`, stat/read error); do not treat it as clean. Re-run `scan-fuses.mjs` with an explicit `--max-binary-bytes <bytes>` if appropriate. | No; adapter command only |
| `NREA-DEX-001`, `NREA-DEX-002` | `strip-debug` | Rebuild release with R8/ProGuard `minifyEnabled true` and `-g:none`, omit `SourceFile`/`LineNumberTable`/`LocalVariable*` from `-keepattributes` unless required for crash retracing, keep `mapping.txt` private, verify the release DEX with the adapter. | No; NREA does not rewrite APKs/DEX |
| `NREA-DEX-003` | `build-config` | Remove absolute source/build path constants from source/CI, normalize build paths, strip debug metadata with `-g:none`, verify the release DEX, and keep authoritative logic/secrets server-side. | No |
| `NREA-DEX-004` | `manual-review` | Re-inspect or rebuild an intact standard little-endian DEX (035-040) with valid checksum/signature within `--max-dex-*` bounds; unparseable/bounded DEX is never claimed clean. Command: `scan-apk.mjs`. | No; adapter command only |
| Android + any `NREA-DEX-*` | `server-isolation` | Platform action: DEX metadata is inspectable and bytecode remains disassemblable/decompilable; keep licensing, pricing, entitlement, and secrets server-side. | No |
| `NREA-IOSTORE-001` | `build-config` | Review pak/IoStore container encryption and signing for the release, ship only client-safe content, serve authoritative assets/logic from a server you control, and do not treat a client-shipped key as secrecy. | No; NREA does not encrypt/decrypt/rewrite IoStore |
| `NREA-IOSTORE-002` | `manual-review` | Container is encrypted or encryption status is unknown/inconsistent; NREA does not decrypt or inspect contents. Verify the key is not embedded in client binaries/config and re-export with consistent settings when unknown. | No |
| `NREA-IOSTORE-003` | `manual-review` | Container could not be audited (unsupported/corrupt/truncated/size/limits/IO); do not treat it as clean. Rebuild/re-export an intact container or inspect the build pipeline and re-run `scan-unreal.mjs`. | No; adapter command only |
| `NREA-NATIVE-006`, `NREA-NATIVE-007` | `build-config` | Advisory: reduce exported native symbol surface (PE: `.def`/`__declspec(dllexport)`; ELF: `-fvisibility=hidden` with `visibility("default")` only on public API), strip unneeded metadata, keep authoritative logic server-side. Exported names are Low advisories, not secrets. | No; NREA never rewrites binaries |
| `NREA-ARCHA-001`, `002`, `004` | `server-isolation` | Heuristic architecture findings (pricing/business logic, licensing/entitlement authority, feature gates/roles) -> move authority to a server you control; heuristic, not semantic proof. | No |
| `NREA-ARCHA-003` | `manual-review` (+ `server-isolation`) | Embedded secret-like material (values redacted) -> `P0` rotate/revoke and remove from client; global secret action also emits server-isolation guidance. | No |
| `NREA-ARCHA-005`, `006` | `manual-review` | `005`: do not rely on minification/obfuscation for authority or secrets. `006`: positive server-authority evidence is static evidence only; verify endpoint auth/authz. Positive `006` alone does not trigger platform hardening actions. | No |
| `NREA-ASSET-001` | `archive` / `build-config` | Keep `archive` action (`nrea protect --dry-run` for loose assets; rebuild guidance for archive-backed assets) and add a `build-config` asset keyring/rotation action: `nrea assets keygen/encrypt/decrypt/rotate` (AES-256-GCM chunked streaming, `--keyring` up to 64 keys, copy-then-swap rotation without plaintext temp file) plus `nrea assets manifest/verify`. At-rest protection only: decrypted runtime assets remain extractable and rotation does not revoke the old key. | `archive` protect yes for loose assets; asset encryption/rotation guidance no (operator-run `nrea assets` commands) |

### Cycle-10 rule mappings

| Rule(s) | Category | Action and rationale | Automated by NREA? |
| --- | --- | --- | --- |
| `NREA-TAURI-001..006` | `build-config` | Tauri v2 configuration hardening: set `app.withGlobalTauri` to false, configure a restrictive `app.security.csp` (no `unsafe-eval`/`unsafe-inline`/wildcards), and keep `dangerousDisableAssetCspModification` false so Tauri CSP injection applies. | No; static config guidance, NREA does not build Tauri apps or rewrite bundles |
| `NREA-TAURI-007` | `build-config` | Disable the asset protocol if unused or narrow `assetProtocol.scope` to app-specific directories with deny rules; keep `requireLiteralLeadingDot` at its default. | No |
| `NREA-TAURI-008..010` | `build-config` | Configure the updater public key content (keep the private key out of the repo/build), remove `dangerousInsecureTransportProtocol`, and use HTTPS endpoints only. NREA does not verify updater signatures. | No |
| `NREA-TAURI-011..015`, `018` | `build-config` | Remove the devtools Cargo feature, set window `devtools` false, keep `devUrl` dev-only, enable `freezePrototype`, set a unique reverse-domain identifier, and bundle local assets instead of a remote `frontendDist`. | No |
| `NREA-TAURI-016`, `017` | `manual-review` | Config could not be inspected (stat/read/size/malformed JSON/non-object root) or is JSON5/TOML not parsed by the adapter: fail-closed, not clean; fix/convert to JSON or inspect manually and re-run `scan-tauri.mjs`. | No; adapter command only |
| `NREA-TAURI-030..035` | `build-config` | Capability hardening: remove shell execute/spawn permissions, narrow filesystem scopes, avoid remote capability URLs, replace `core:default` and plugin `:default` sets with minimal allow-* permissions, and bind capabilities to named windows/webviews. | No; NREA does not rewrite capability files |
| `NREA-TAURI-036`, `037` | `manual-review` | Capability is JSON5/TOML (uninspected), unreadable/malformed, or missing a `permissions` array: fail-closed, not clean; fix/convert and re-run `scan-tauri.mjs`. | No; adapter command only |
| `NREA-TAURI-040..045` | `remove` | Release-tree exposures: exclude source maps, shipped frontend sources, dev configs/.env, internal docs, Rust `.rs` sources, and `Cargo.toml`/`Cargo.lock` from `frontendDist`/bundle resources; rebuild the release tree. | No; NREA does not rewrite bundles/installers |
| `NREA-TAURI-046` | `strip-debug` | Strip debug symbols and exclude `.pdb/.debug/.dbg/.sym/.dSYM` artifacts from the Tauri release. | No |
| `NREA-TAURI-047..050` | `manual-review` (+ `server-isolation`) | Secret material/key-like filenames shipped in the release tree -> `P0` rotate/revoke and remove from the release; global secret action also emits `server-isolation` guidance. Values are never echoed. | No |
| `NREA-TAURI-060` | `manual-review` | Synthetic fixture placeholder marker (value redacted, not a credential); exclude synthetic fixture files from production releases. | No |
| `NREA-IL2CPP-001`, `003` | `server-isolation` | Plain IL2CPP metadata and readable string literals are client-visible by design; keep authoritative game logic, pricing/business rules, and secrets server-side. Metadata encryption/obfuscation client keys are extractable and not DRM. | No; metadata-only read-only adapter |
| `NREA-IL2CPP-002` | `manual-review` | Informational metadata counts and sanitized name/literal samples; only header, string, string-literal, and image tables are parsed (no decompilation/full parsing). | No |
| `NREA-IL2CPP-004`, `007`, `008` | `manual-review` | Fail-closed coverage: metadata could not be audited (unsupported version/corrupt/truncated/oversized/bad magic/modified/encrypted/IO), no `global-metadata.dat` found within bounds, or layout inspection incomplete (bounds). Never treated as clean; re-audit intact metadata (versions 27/29/31 or partial v108) within bounds or narrow the target. | No; adapter command only |
| `NREA-IL2CPP-005` | `strip-debug` | Remove IL2CPP debug symbols (`.pdb/.debug/.dSYM`) and generated sources (`*_BackUpThisFolder_ButDontShipItWithYourGame`, `il2cppOutput` C/C++); rebuild release with stripped symbols. | No; NREA does not rewrite binaries |
| `NREA-IL2CPP-006` | `remove` | Managed DLLs present alongside IL2CPP artifacts; verify a consistent IL2CPP player and remove leftover `Managed/*.dll` assemblies from the shipped release. | No |

All Tauri and IL2CPP mappings are advisory (`automated_by_nrea: false`). Non-secret Tauri and
IL2CPP mappings carry the adapter command
`node integrations/tauri/scan-tauri.mjs <release-dir> --json <tauri-scan.json>` or
`node integrations/unity/scan-il2cpp.mjs <release-dir> --json <il2cpp-scan.json>`; Tauri secret
findings use the shared `P0` secret-rotation action and `server-isolation` action, and the
non-automated Tauri platform re-scan action carries the Tauri adapter command. A Unity plan with
`NREA-IL2CPP-*` findings also gets a non-automated `manual-review` IL2CPP re-scan action.

All suggested NREA commands use flags verified in this repository: `nrea protect --dry-run
--profile --sign-key`, `nrea harden --adapter --target --dry-run --profile --sign-key`,
`nrea verify --require-signature --public-key`, `nrea benchmark --command --json`,
`nrea compare --json`, `nrea assets keygen --out`, `nrea assets encrypt <input> --output --key-file
[--aad] [--json]`, `nrea assets decrypt <input> --output (--key-file|--keyring) [--aad] [--json]`,
`nrea assets rotate <input> --output --old-key-file --new-key-file [--aad] [--json]`,
`nrea assets manifest <dir> [--sign-key] [--json]`, and `nrea assets verify <dir> --public-key
--require-signature [--json]`. External adapter commands use the documented CLI forms in
`docs/android-auditing.md`, `docs/ios-auditing.md`, `docs/python-auditing.md`,
`docs/web-auditing.md`, `docs/electron-auditing.md`, `docs/unreal-auditing.md`, and
`docs/architecture-assessment.md`, including `node integrations/electron/scan-fuses.mjs
<release-dir> --json <fuse-scan.json> [--max-binary-bytes <bytes>]` and
`node integrations/unreal/scan-unreal.mjs <release-dir> --json <unreal-scan.json>`. Cycle-10
adapter commands use the documented forms in `docs/tauri-auditing.md` and
`docs/unity-il2cpp-auditing.md`: `node integrations/tauri/scan-tauri.mjs <release-dir>
--json <tauri-scan.json>` and `node integrations/unity/scan-il2cpp.mjs <release-dir>
--json <il2cpp-scan.json>`.

## Measured fixture evidence

Generated 2026-12-16 UTC with release binary `nrea 0.5.0` (`cargo build --release -p nrea-cli`)
using the commands below. All numbers are read directly from
`benchmarks/raw/plan-demo/**/plan*.json`. `nrea scan` exited `1` where the standard policy gate
was tripped by high findings (expected); adapter scans exited `1` where findings were at/above
their `--fail-on high` gate (expected) and `0` for native-exports/asset; every `nrea plan` exited
`0`. Android, Electron fuses, Unreal pak/IoStore, and architecture used the Node adapters
(`integrations/android/scan-apk.mjs`, `integrations/electron/scan-fuses.mjs`,
`integrations/unreal/scan-unreal.mjs`, `integrations/architecture/scan-architecture.mjs`;
experimental synthetic fixtures).

| Evidence plan | Platform (auto) | Policy | Risk | Findings | Actions | P0/P1/P2/P3 | Automated | Categories |
| --- | --- | --- | --- | ---: | ---: | --- | ---: | --- |
| `javascript-demo/plan.json` | js | standard | high | 5 | 10 | 3/5/2/0 | 9 | remove 3, archive 1, harden 2, server-isolation 1, verify 2, benchmark 1 |
| `javascript-demo/plan-audit.json` | js | audit | high | 5 | 10 | 0/3/5/2 | 4 | manual-review 5, harden 2, server-isolation 1, verify 1, benchmark 1 |
| `javascript-demo/plan-hardened.json` | js | hardened | high | 5 | 10 | 6/4/0/0 | 9 | remove 3, archive 1, harden 2, server-isolation 1, verify 2, benchmark 1 |
| `native-audit-demo/plan.json` | native | standard | high | 6 | 9 | 2/5/2/0 | 3 | strip-debug 5, build-config 1, verify 2, benchmark 1 |
| `generic-release/plan.json` | generic | standard | high | 7 | 10 | 3/4/3/0 | 9 | remove 3, archive 2, strip-debug 1, build-config 1, verify 2, benchmark 1 |
| `python-demo/plan.json` | python | standard | high | 9 | 14 | 7/4/3/0 | 10 | remove 7, build-config 1, server-isolation 1, verify 2, benchmark 1, manual-review 2 |
| `android-demo/plan.json` | android | standard | high | 18 | 24 | 7/11/2/4 | 2 | remove 4, archive 1, strip-debug 4, build-config 6, server-isolation 2, verify 1, benchmark 1, manual-review 5 |
| `electron-demo/plan.json` | electron | standard | high | 8 | 12 | 3/4/5/0 | 2 | build-config 8, verify 1, benchmark 1, manual-review 2 |
| `unreal-demo/plan.json` | unreal | standard | high | 20 | 23 | 9/8/1/5 | 2 | remove 12, strip-debug 2, build-config 1, verify 1, benchmark 1, manual-review 6 |
| `native-exports-demo/plan.json` | native | standard | low | 3 | 6 | 0/0/6/0 | 3 | build-config 3, verify 2, benchmark 1 |
| `architecture-demo/plan.json` | js | standard | high | 4 | 10 | 4/5/1/0 | 4 | harden 2, server-isolation 5, verify 1, benchmark 1, manual-review 1 |
| `asset-demo/plan.json` | generic | standard | medium | 2 | 5 | 0/1/4/0 | 4 | archive 1, build-config 1, verify 2, benchmark 1 |

Each plan also has a deterministic Markdown rendering (`plan.md`, plus `plan-audit.md` and
`plan-hardened.md` for JavaScript). `plan_id` values (first 12 hex): javascript standard
`124f9ed5cc69`, audit `e415b7ca7401`, hardened `a422a17f365d`; native `86d60c34a63b`; generic
`307278393498`; python `64bf335b5532`; android `40692dd64d0c`; electron `0dc0e6efc891`; unreal
`74f083583be4`; native-exports `0a192f7d83e9`; architecture `58809d564181`; asset
`a36c24d1de61`.

Notable measured behavior:

- `python-demo/plan.json` shows the `P0` secret rotation action, a `server-isolation` action for
  secret handling, and automated protect actions for loose source/config/doc files.
- `native-audit-demo/plan.json` marks embedded PE/ELF debug metadata guidance as
  `automated_by_nrea: false` with rebuild flags, while the missing-manifest action drives the
  protect dry-run/apply commands.
- `android-demo/plan.json` now includes the adapter's `NREA-DEX-001..003` findings: DEX debug/source
  strip guidance (`strip-debug`), DEX build-path removal (`build-config`), and the DEX
  `server-isolation` action; APK/DEX findings remain non-automated (only verify/benchmark are
  automated).
- `electron-demo/plan.json` contains eight non-automated `build-config` fuse actions
  (`NREA-EFUSE-001..008`, P0/P1/P2 by severity), plus non-automated `manual-review` actions for
  re-scanning ASAR and fuse states (`scan-asar.mjs`, `scan-fuses.mjs`); no Terser/obfuscator
  actions are added for a fuse-only report.
- `unreal-demo/plan.json` contains the `NREA-IOSTORE-001` encryption/signing/server-authoritative
  asset review action and the Unreal adapter re-scan action; pak findings remain rebuild guidance.
- `native-exports-demo/plan.json` contains two `NREA-NATIVE-006/007` exported-symbol advisory
  `build-config` actions (non-automated, P2) plus the generic native rebuild action.
- `architecture-demo/plan.json` contains `server-isolation` actions for `NREA-ARCHA-001/002/004`,
  a `P0` rotation `manual-review` action for `NREA-ARCHA-003` plus the global secret
  `server-isolation` action, and the JS platform guidance selected from the `.js` finding paths.
- `asset-demo/plan.json` contains the `archive` protect action plus the non-automated asset
  keyring/rotation `build-config` action with `nrea assets` commands.
- `plan-audit.json` contains no automated protect remove/archive actions, and
  `plan-hardened.json` includes `--sign-key <signing-key.json>` on protect/harden commands and
  `--require-signature --public-key <public-key>` on verify.

Evidence commands (run from the repository root; Windows PowerShell shown):

```powershell
cargo build --release -p nrea-cli

target\release\nrea.exe scan fixtures\javascript-demo --json benchmarks\raw\plan-demo\javascript-demo\scan-baseline.json
target\release\nrea.exe scan fixtures\native-audit-demo\release\baseline --json benchmarks\raw\plan-demo\native-audit-demo\scan-baseline.json
target\release\nrea.exe scan fixtures\generic-release --json benchmarks\raw\plan-demo\generic-release\scan-baseline.json
target\release\nrea.exe scan fixtures\python-demo\release --json benchmarks\raw\plan-demo\python-demo\scan-baseline.json
target\release\nrea.exe scan fixtures\native-exports-demo\release\baseline --json benchmarks\raw\plan-demo\native-exports-demo\scan-baseline.json
target\release\nrea.exe scan fixtures\asset-demo --json benchmarks\raw\plan-demo\asset-demo\scan-baseline.json
node integrations\android\scan-apk.mjs fixtures\android-demo\release --json benchmarks\raw\plan-demo\android-demo\apk-scan.json --fail-on high
node integrations\electron\scan-fuses.mjs fixtures\electron-demo --json benchmarks\raw\plan-demo\electron-demo\fuse-scan.json --fail-on high
node integrations\unreal\scan-unreal.mjs fixtures\unreal-demo\release\Game --json benchmarks\raw\plan-demo\unreal-demo\unreal-scan.json --fail-on high
node integrations\architecture\scan-architecture.mjs fixtures\architecture-demo\insecure --json benchmarks\raw\plan-demo\architecture-demo\architecture-scan.json --fail-on high

target\release\nrea.exe plan benchmarks\raw\plan-demo\javascript-demo\scan-baseline.json --policy standard --platform auto --json benchmarks\raw\plan-demo\javascript-demo\plan.json --markdown benchmarks\raw\plan-demo\javascript-demo\plan.md
target\release\nrea.exe plan benchmarks\raw\plan-demo\javascript-demo\scan-baseline.json --policy audit --platform auto --json benchmarks\raw\plan-demo\javascript-demo\plan-audit.json --markdown benchmarks\raw\plan-demo\javascript-demo\plan-audit.md
target\release\nrea.exe plan benchmarks\raw\plan-demo\javascript-demo\scan-baseline.json --policy hardened --platform auto --json benchmarks\raw\plan-demo\javascript-demo\plan-hardened.json --markdown benchmarks\raw\plan-demo\javascript-demo\plan-hardened.md
target\release\nrea.exe plan benchmarks\raw\plan-demo\native-audit-demo\scan-baseline.json --policy standard --platform auto --json benchmarks\raw\plan-demo\native-audit-demo\plan.json --markdown benchmarks\raw\plan-demo\native-audit-demo\plan.md
target\release\nrea.exe plan benchmarks\raw\plan-demo\generic-release\scan-baseline.json --policy standard --platform auto --json benchmarks\raw\plan-demo\generic-release\plan.json --markdown benchmarks\raw\plan-demo\generic-release\plan.md
target\release\nrea.exe plan benchmarks\raw\plan-demo\python-demo\scan-baseline.json --policy standard --platform auto --json benchmarks\raw\plan-demo\python-demo\plan.json --markdown benchmarks\raw\plan-demo\python-demo\plan.md
target\release\nrea.exe plan benchmarks\raw\plan-demo\android-demo\apk-scan.json --policy standard --platform auto --json benchmarks\raw\plan-demo\android-demo\plan.json --markdown benchmarks\raw\plan-demo\android-demo\plan.md
target\release\nrea.exe plan benchmarks\raw\plan-demo\electron-demo\fuse-scan.json --policy standard --platform auto --json benchmarks\raw\plan-demo\electron-demo\plan.json --markdown benchmarks\raw\plan-demo\electron-demo\plan.md
target\release\nrea.exe plan benchmarks\raw\plan-demo\unreal-demo\unreal-scan.json --policy standard --platform auto --json benchmarks\raw\plan-demo\unreal-demo\plan.json --markdown benchmarks\raw\plan-demo\unreal-demo\plan.md
target\release\nrea.exe plan benchmarks\raw\plan-demo\native-exports-demo\scan-baseline.json --policy standard --platform auto --json benchmarks\raw\plan-demo\native-exports-demo\plan.json --markdown benchmarks\raw\plan-demo\native-exports-demo\plan.md
target\release\nrea.exe plan benchmarks\raw\plan-demo\architecture-demo\architecture-scan.json --policy standard --platform auto --json benchmarks\raw\plan-demo\architecture-demo\plan.json --markdown benchmarks\raw\plan-demo\architecture-demo\plan.md
target\release\nrea.exe plan benchmarks\raw\plan-demo\asset-demo\scan-baseline.json --policy standard --platform auto --json benchmarks\raw\plan-demo\asset-demo\plan.json --markdown benchmarks\raw\plan-demo\asset-demo\plan.md
```

Validation:

```text
python scripts/validate-schemas.py <all JSON files under benchmarks/raw/plan-demo/>
schema validation: checked=18 failed=0
```

The 18 checked plan-demo files are 12 plan JSON files (`plan.json` and `plan-*.json`) plus 6
`scan-baseline.json` reports. Adapter reports (`apk-scan.json`, `fuse-scan.json`,
`unreal-scan.json`, `architecture-scan.json`) are not `report.schema.json` documents, so the
script does not assign them a schema; the generated plan JSON from each is validated against
`plan.schema.json`. A JSON-aware path scrub check over all 34 plan-demo files found zero drive,
user, temp, or repository path matches (the Electron adapter report mentions the `file://` URL
scheme in its evidence, which is not a local path). The plan-demo-only run reported
`schema validation: checked=18 failed=0`. The global `python scripts/validate-schemas.py` over
all `benchmarks/raw/` currently reports failures only outside `plan-demo`: 7 concurrent
`benchmarks/raw/regression-benchmarks/` `scan-*.json` reports are missing the required `profile`
field; no plan-demo file failed.

Tests:

```text
cargo test -p nrea-plan                              # 22 unit tests
cargo test -p nrea-cli --test plan                   # 9 CLI integration tests
cargo clippy -p nrea-plan -p nrea-cli --all-targets -- -D warnings
```

The integration tests scan the real `javascript-demo`, `native-audit-demo/release/baseline`,
`generic-release`, and `native-exports-demo/release/baseline` fixtures read-only into a temp
directory, assert byte-identical plan output across runs, assert the `javascript-demo` fixture
tree is unchanged after scan+plan, and cover adapter-style reports (including synthetic
`NREA-EFUSE-*`, `NREA-DEX-*`, `NREA-IOSTORE-*`, `NREA-ARCHA-*`, `NREA-ASSET-001`,
`NREA-UNITYFS-*`, `NREA-TAURI-*`, and `NREA-IL2CPP-*` reports), policy/platform flags, empty
findings, malformed/oversized input (exit 2), and no echoed evidence or absolute paths. The unit
tests additionally cover new platform detection signals (including Tauri config/`src-tauri/`
paths and IL2CPP `global-metadata.dat`/rule signals), rule mappings for every Tauri
`001..018/030..037/040..050/060` and IL2CPP `001..008` rule, audit/hardened priorities,
deterministic IDs across finding order, and path sanitization for cycle-8/cycle-10 findings.

## Honest limitations

- **Advisory only.** `nrea plan` does not protect anything, does not execute the commands it
  suggests, and does not modify the input report or artifact. Actions marked `automated_by_nrea`
  mean an NREA command exists to perform that action when you run it; external hardening adapters
  and packaging/signing tools also require their toolchain on PATH or `--tool-dir`.
- **No binary or archive rewriting.** NREA does not rewrite native binaries, Electron fuse flags,
  DEX bytecode, packaged archives (JAR/WAR/APK/IPA/ASAR/PAK/PCK/IoStore), Tauri bundles/installers,
  or Unity IL2CPP players/metadata. Embedded debug metadata, exported symbol surfaces, fuse
  states, DEX metadata, IoStore encryption, Tauri configuration/capabilities, IL2CPP metadata, and
  build configuration issues require rebuilding/repackaging with platform tooling; the planner
  marks these `automated_by_nrea: false`. NREA does not verify code signatures or updater
  signatures.
- **Not absolute protection.** Minification, obfuscation, stripping, fuse hardening, asset
  encryption at rest, and server isolation reduce exposure and raise reconstruction effort; a
  determined analyst can still observe client behavior. Secrets and authoritative
  licensing/entitlement/pricing logic must live server-side. Asset encryption at rest does not
  protect decrypted runtime assets, and key rotation is copy-then-swap rather than revocation of
  old keys.
- **Electron fuse caveats.** Fuses are package-time feature toggles embedded in the Electron
  binary, not encryption, signing, or DRM. OS-level code signing/notarization is what protects
  them from being flipped back; fuses must be applied before signing. NREA does not rewrite
  Electron binaries, flip fuses, verify signatures, or inspect Electron/V8 bytecode.
- **Android DEX caveats.** DEX auditing is metadata-only (debug_info pointers, source_file_idx,
  string-table absolute path patterns, bounded coverage). NREA does not disassemble/decompile
  bytecode, verify signing, or rewrite APKs/DEX. Clearing DEX metadata requires an R8/ProGuard
  release rebuild; stripped bytecode remains inspectable.
- **Unreal IoStore caveats.** IoStore auditing parses bounded `.utoc` metadata only; encrypted or
  unknown-status containers are informational and contents are never decrypted or inspected.
  `NREA-IOSTORE-003` is fail-closed for corrupt/unsupported/oversized containers and never
  claimed clean. A key shipped to clients is not secrecy; keep authoritative assets and logic
  server-side.
- **Tauri v2 caveats.** `NREA-TAURI-*` findings are static configuration/capability/frontend
  heuristics tested on synthetic fixtures only; there is no Tauri CLI/runtime build validation,
  no updater-signature verification, and no bundle/installer rewriting. JSON5/TOML configs and
  capabilities are reported as uninspected (fail-closed), not clean. A key or capability shipped
  to clients is not secrecy; keep authoritative logic and secrets server-side.
- **Unity IL2CPP caveats.** `NREA-IL2CPP-*` auditing is metadata-only and read-only for
  `global-metadata.dat` versions 27/29/31 (magic `0xFAB11BAF`) and the release layout; no
  disassembly, decompilation, decryption, or rewriting is performed. IL2CPP metadata and string
  literals are readable by design; metadata encryption/obfuscation client keys and routines are
  extractable and not DRM. Unsupported/corrupt/oversized metadata and bounded layout scans fail
  closed (`NREA-IL2CPP-004`/`007`/`008`) and are never claimed clean.
- **Native exported-symbol advisories.** `NREA-NATIVE-006`/`007` are Low advisories: exported
  names are often the intentional public API and are not secrets. Mach-O exports trie parsing is
  unsupported; NREA never rewrites native binaries.
- **Architecture heuristics.** `NREA-ARCHA-*` findings are static heuristic pattern matches, not
  semantic proof; `NREA-ARCHA-006` positive server-component evidence does not prove server-side
  enforcement. Verify endpoint authentication/authorization separately.
- **Platform status.** Electron (ASAR/fuses), Tauri v2, Unity IL2CPP metadata, Unreal
  (pak/IoStore), Android (APK/DEX), iOS, Python, Web, and architecture adapters are experimental
  and tested on synthetic first-party fixtures; native auditing covers PE/ELF/Mach-O metadata
  including PE/ELF exports advisories (no Mach-O exports trie). Platform guidance is heuristic and
  does not prove an artifact clean.
- **Single-report input.** The planner consumes one scan or adapter report per plan; it does not
  merge adapter findings into a core scan report or convert between report formats. Plan each
  report separately (or pre-merge outside NREA in a future integration).
- **Policy profile limits.** `--policy custom` does not load a custom policy file; it uses
  standard planning semantics and records the profile. `audit` converts automated protect
  remove/archive/strip actions to manual-review; harden/verify/benchmark remain dry-run/read-only
  suggestions.
- **No HTML dashboard.** `nrea report` does not consume plan JSON, so no plan dashboard was
  generated and the report crate was not modified. Markdown and JSON are the supported outputs.
- **Deterministic by design.** The plan omits its own generation timestamp; `source.report_generated_utc`
  comes from the input scan report and is excluded from `plan_id`. Changing only timestamps or
  tool version does not change `plan_id`.
