# NREA protection planner (`nrea plan`)

`nrea plan` turns an existing scan report, a planning policy profile, and an optional platform
hint into a deterministic, structured, auditable protection plan. It is a read-only advisory
layer above NREA capabilities: it reads a JSON scan report, makes no network calls, executes no
commands, and never modifies artifacts. Actions in the plan are recommendations with safe
placeholder commands; nothing is run automatically.

- Crate: `crates/nrea-plan/` (pure Rust: `serde`, `serde_json`, `sha2`, `hex`, `nrea-core`).
- CLI: `nrea plan <scan-report.json> [--policy <profile>] [--platform <hint>] [--json <out>] [--markdown <out>]`.
- Schema: `schemas/plan.schema.json` (`schema_version` `1.0`), validated by
  `scripts/validate-schemas.py` for `plan.json` and `plan-*.json` under `benchmarks/raw/`.
- Evidence: `benchmarks/raw/plan-demo/`.

## CLI contract

```
nrea plan <scan-report.json> [options]

  --policy <profile>    audit | standard | hardened | custom   (default: standard)
  --platform <hint>     auto | js | electron | dotnet | unity | unreal | godot |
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
are written.

## Input contract and bounds

The input is a scan report JSON with `schema_version` `"1.0"`:

- `root_label` (required string, non-empty) and `findings` (required array). Each finding requires
  `rule_id`, `severity` (`critical|high|medium|low|info`), `category`, and `path`.
- Optional: `profile`, `generated_utc`, `assets` (array of objects with `path`), `completeness`
  (`{ "complete": bool }`), and `summary` counts.
- Both standard `nrea scan` reports and platform adapter reports (for example
  `integrations/android/scan-apk.mjs`, `scan-python.mjs`, `scan-web.mjs`, `scan-ipa.mjs`,
  `scan-asar.mjs`, `scan-unreal.mjs`) are accepted because adapter reports share
  `schema_version`, `root_label`, and `findings`.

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
| `capabilities` | What NREA can and cannot do (statuses `supported`, `experimental`, `planned`, `unsupported`). |
| `limitations` | Honest limits, platform notes, custom-profile note, incomplete-scan note, summary-mismatch note. |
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
Exposed secret findings (`secret-exposure`, `NREA-SEC-*`, `NREA-EXT-GITLEAKS`) are always `P0`.

| Profile | Semantics |
| --- | --- |
| `audit` | Report-only: automated protect `remove`/`archive`/`strip-debug` actions become `manual-review` with no command; non-secret priorities shift down one level (capped at `P3`); missing-manifest action becomes manual-review (audit policy writes no manifest); harden/verify/benchmark guidance remains dry-run/read-only suggestions. |
| `standard` | Staged removal/archival via `nrea protect --dry-run`, JS/.NET hardening guidance, platform build guidance, server isolation, manifest verify, functional benchmark. |
| `hardened` | Like standard, but protect/harden commands include `--sign-key <signing-key.json>` (required by the hardened policy for both dry-run and apply), verification uses `nrea verify <staged-dir> --require-signature --public-key <public-key>`, and platform hardening guidance is prioritized one level higher. |
| `custom` | Uses standard planning semantics and adds a limitation noting that `nrea plan` does not load a custom policy file; apply custom policy decisions outside the planner. |

## Platform detection and matrix

Auto-detection combines rule-id signals (strongest), file markers, and extensions, with a fixed
precedence: rule signals first, then stronger file markers, then platform rank. Examples:
`NREA-PCK-*` -> godot, `NREA-JAR-*` -> java, `NREA-APK-*` -> android, `NREA-IOS-*` -> ios,
`NREA-ASAR-*` or `.asar` -> electron, `NREA-PAK-*` or `.pak` -> unreal, `NREA-PY-*` or
`.py/.pyc/.whl/pyproject.toml` -> python, `NREA-WEB-*` or `.html/.css` (without
`package.json`) -> web, `NREA-NATIVE-*` or `.exe/.elf/.so/.dylib/.macho` -> native,
`package.json`/`.js/.ts` -> js, Unity markers (`UnityPlayer`, `_Data/Managed/`,
`Assembly-CSharp`, `.unity`) -> unity, `.csproj/.deps.json/.runtimeconfig.json/.dll` -> dotnet.
`--platform <hint>` overrides `selected` while `detected` and `source: "explicit"` remain recorded.
An explicit hint on an unrecognized report is respected, but platform guidance is only added when
there is at least one exposure finding (not only `NREA-INT-001`).

| Platform | Detection signals (examples) | Planner recommendations | Automated by NREA? | Honest status |
| --- | --- | --- | --- | --- |
| `js` | `package.json`, `.js/.ts` | protect remove/archive for source, maps, dev configs, docs; `nrea harden ... --adapter js-terser` and `js-obfuscator`; server-isolation for pricing/entitlement/secret logic | protect/harden commands yes (external Terser/javascript-obfuscator needed for harden) | Auditing supported; hardening raises effort only |
| `electron` | `.asar`, `NREA-ASAR-*`, `package.json` | same as js plus `node integrations/electron/scan-asar.mjs <app.asar> --json <asar-scan.json>` rebuild guidance | protect/harden yes; ASAR scan external Node adapter | Experimental adapter; no ASAR rewriting or V8 bytecode inspection |
| `dotnet` | `.csproj/.deps.json/.runtimeconfig.json/.dll`, `NREA-ARCH-001` | protect remove/archive; `nrea harden ... --adapter dotnet-obfuscar`; `dotnet publish` trimmed/Native AOT snippets without symbols | protect/harden yes (Obfuscar required); build-config guidance no | Supported; Obfuscar incompatible with single-file; trimming/AOT are not obfuscation |
| `unity` | `UnityPlayer`, `_Data/Managed/`, `Assembly-CSharp`, `.unity` | protect remove/archive; build-config snippet for IL2CPP, `ManagedStrippingLevel.High`, `stripEngineCode = true`; do not ship `*_BackUpThisFolder_ButDontShipItWithYourGame` | protect yes; build-config no | Auditing/hook supported; IL2CPP module must be installed |
| `unreal` | `.pak/.utoc/.ucas`, `NREA-PAK-*` | adapter scan `node integrations/unreal/scan-unreal.mjs <release-dir> --json <unreal-scan.json>`; rebuild without sources/debug/staging | no (advisory) | Experimental; no pak decryption/IoStore/rewriting |
| `godot` | `.pck`, `NREA-PCK-*` | rebuild PCK without scripts/dev configs/docs/secrets; release export guidance | no (advisory) | Built-in PCK auditing; no PCK rewriting/decryption |
| `android` | `.apk/.aab`, `AndroidManifest.xml`, `NREA-APK-*` | adapter scan; build-config snippet for `android:debuggable="false"`, `android:usesCleartextTraffic="false"`, `minifyEnabled true`, `shrinkResources true`, `-g:none`, `strip --strip-unneeded <lib.so>`; rotate secrets | no for APK archive findings (verify/benchmark only) | Experimental synthetic fixture; no DEX analysis/signing verification/APK rewriting |
| `ios` | `.ipa`, `Info.plist`, `Payload/`, `NREA-IOS-*` | adapter scan; build-config snippet for `get-task-allow = false`, Strip Debug Symbols During Copy / Strip Linked Product; rotate secrets | no for IPA archive findings | Experimental synthetic fixture; no Mach-O disassembly/signing verification/IPA rewriting |
| `python` | `.py/.pyc/.pyo/.whl`, `pyproject.toml`, `NREA-PY-*` | protect remove for loose sources/configs/docs/tests; adapter scan `node integrations/python/scan-python.mjs <release-dir> --json <python-scan.json>`; minimal release guidance | protect yes for loose files; adapter/build guidance no | Experimental adapter; bytecode is not secrecy |
| `web` | `.html/.css` (no `package.json`), `NREA-WEB-*` | protect remove for file-level findings; adapter scan `node integrations/web/scan-web.mjs <release-dir> --json <web-scan.json>`; production build guidance (no source maps/dev markers/comments) | protect yes for file-level findings; adapter/build guidance no | Experimental heuristic adapter |
| `java` | `.jar/.war/.class`, `NREA-JAR-*` | `javac -g:none` snippet and R8/ProGuard guidance; rebuild JAR without sources/configs/docs/debug entries | no for JAR findings (NREA does not rewrite JARs) | Auditing supported; `-g:none` removes debug attributes only |
| `native` | `.exe/.elf/.so/.dylib/.macho`, `NREA-NATIVE-*` | strip-debug/rebuild guidance with verified GCC flags (`-O2 -s -fvisibility=hidden -fstack-protector-strong -D_FORTIFY_SOURCE=2 -flto -Wl,-z,relro,-z,now -Wl,--as-needed`); remove loose `.pdb` via protect | loose debug files yes; embedded metadata guidance no | PE/ELF metadata auditing only; no Mach-O parsing/disassembly/binary rewriting |
| `generic` | no platform markers | rule/category actions plus verify/benchmark | protect yes | Generic release auditing supported |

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

All suggested NREA commands use flags verified in this repository: `nrea protect --dry-run
--profile --sign-key`, `nrea harden --adapter --target --dry-run --profile --sign-key`,
`nrea verify --require-signature --public-key`, `nrea benchmark --command --json`, and
`nrea compare --json`. External adapter commands use the documented CLI forms in
`docs/android-auditing.md`, `docs/ios-auditing.md`, `docs/python-auditing.md`,
`docs/web-auditing.md`, `docs/electron-auditing.md`, and `docs/unreal-auditing.md`.

## Measured fixture evidence

Generated 2026-12-16 UTC with release binary `nrea 0.3.0` (`cargo build --release -p nrea-cli`)
using the commands below. All numbers are read directly from
`benchmarks/raw/plan-demo/**/plan*.json`. `nrea scan` exited `1` where the standard policy gate
was tripped by high findings (expected); every `nrea plan` exited `0`. Android used the Node
adapter (`integrations/android/scan-apk.mjs`, experimental synthetic fixture).

| Evidence plan | Platform (auto) | Policy | Risk | Findings | Actions | P0/P1/P2/P3 | Automated | Categories |
| --- | --- | --- | --- | ---: | ---: | --- | ---: | --- |
| `javascript-demo/plan.json` | js | standard | high | 5 | 10 | 3/5/2/0 | 9 | remove 3, archive 1, harden 2, server-isolation 1, verify 2, benchmark 1 |
| `javascript-demo/plan-audit.json` | js | audit | high | 5 | 10 | 0/3/5/2 | 4 | manual-review 5, harden 2, server-isolation 1, verify 1, benchmark 1 |
| `javascript-demo/plan-hardened.json` | js | hardened | high | 5 | 10 | 6/4/0/0 | 9 | remove 3, archive 1, harden 2, server-isolation 1, verify 2, benchmark 1 |
| `native-audit-demo/plan.json` | native | standard | high | 6 | 9 | 2/5/2/0 | 3 | strip-debug 5, build-config 1, verify 2, benchmark 1 |
| `generic-release/plan.json` | generic | standard | high | 7 | 9 | 3/4/2/0 | 9 | remove 3, archive 2, strip-debug 1, verify 2, benchmark 1 |
| `python-demo/plan.json` | python | standard | high | 9 | 14 | 7/4/3/0 | 10 | remove 7, build-config 1, server-isolation 1, verify 2, benchmark 1, manual-review 2 |
| `android-demo/plan.json` | android | standard | high | 15 | 20 | 6/8/2/4 | 2 | remove 4, archive 1, strip-debug 2, build-config 5, server-isolation 1, manual-review 5, verify 1, benchmark 1 |

Each plan also has a deterministic Markdown rendering (`plan.md`, plus `plan-audit.md` and
`plan-hardened.md` for JavaScript). `plan_id` values (first 12 hex): javascript standard
`124f9ed5cc69`, audit `e415b7ca7401`, hardened `a422a17f365d`; native `86d60c34a63b`; generic
`307278393498`; python `64bf335b5532`; android `dc8c53fba2e8`. `python-demo/plan.json` shows the
`P0` secret rotation action, a `server-isolation` action for secret handling, and automated
protect actions for loose source/config/doc files. `native-audit-demo/plan.json` marks embedded
PE/ELF debug metadata guidance as `automated_by_nrea: false` with rebuild flags, while the
missing-manifest action drives the protect dry-run/apply commands. `android-demo/plan.json`
marks APK archive findings as non-automated rebuild guidance (only verify/benchmark are
automated). `plan-audit.json` contains no automated protect remove/archive actions, and
`plan-hardened.json` includes `--sign-key <signing-key.json>` on protect/harden commands and
`--require-signature --public-key <public-key>` on verify.

Evidence commands (run from the repository root; Windows PowerShell shown):

```powershell
cargo build --release -p nrea-cli

target\release\nrea.exe scan fixtures\javascript-demo --json benchmarks\raw\plan-demo\javascript-demo\scan-baseline.json
target\release\nrea.exe scan fixtures\native-audit-demo\release\baseline --json benchmarks\raw\plan-demo\native-audit-demo\scan-baseline.json
target\release\nrea.exe scan fixtures\generic-release --json benchmarks\raw\plan-demo\generic-release\scan-baseline.json
target\release\nrea.exe scan fixtures\python-demo\release --json benchmarks\raw\plan-demo\python-demo\scan-baseline.json
node integrations\android\scan-apk.mjs fixtures\android-demo\release --json benchmarks\raw\plan-demo\android-demo\apk-scan.json

target\release\nrea.exe plan benchmarks\raw\plan-demo\javascript-demo\scan-baseline.json --policy standard --platform auto --json benchmarks\raw\plan-demo\javascript-demo\plan.json --markdown benchmarks\raw\plan-demo\javascript-demo\plan.md
target\release\nrea.exe plan benchmarks\raw\plan-demo\javascript-demo\scan-baseline.json --policy audit --platform auto --json benchmarks\raw\plan-demo\javascript-demo\plan-audit.json --markdown benchmarks\raw\plan-demo\javascript-demo\plan-audit.md
target\release\nrea.exe plan benchmarks\raw\plan-demo\javascript-demo\scan-baseline.json --policy hardened --platform auto --json benchmarks\raw\plan-demo\javascript-demo\plan-hardened.json --markdown benchmarks\raw\plan-demo\javascript-demo\plan-hardened.md
target\release\nrea.exe plan benchmarks\raw\plan-demo\native-audit-demo\scan-baseline.json --policy standard --platform auto --json benchmarks\raw\plan-demo\native-audit-demo\plan.json --markdown benchmarks\raw\plan-demo\native-audit-demo\plan.md
target\release\nrea.exe plan benchmarks\raw\plan-demo\generic-release\scan-baseline.json --policy standard --platform auto --json benchmarks\raw\plan-demo\generic-release\plan.json --markdown benchmarks\raw\plan-demo\generic-release\plan.md
target\release\nrea.exe plan benchmarks\raw\plan-demo\python-demo\scan-baseline.json --policy standard --platform auto --json benchmarks\raw\plan-demo\python-demo\plan.json --markdown benchmarks\raw\plan-demo\python-demo\plan.md
target\release\nrea.exe plan benchmarks\raw\plan-demo\android-demo\apk-scan.json --policy standard --platform auto --json benchmarks\raw\plan-demo\android-demo\plan.json --markdown benchmarks\raw\plan-demo\android-demo\plan.md
```

Validation:

```text
python scripts/validate-schemas.py
schema validation: checked=97 failed=0

python scripts/validate-schemas.py <all JSON files under benchmarks/raw/plan-demo/>
schema validation: checked=11 failed=0
```

The 11 checked plan-demo files are 7 plan JSON files (`plan.json` and `plan-*.json`) plus 4
`scan-baseline.json` reports. `android-demo/apk-scan.json` is an adapter report and is not a
`report.schema.json` document, so the script does not assign it a schema; the generated
`plan.json` from it is validated against `plan.schema.json`. Path scrubbing was checked over all
plan-demo files for repository, drive, user, and temp paths (zero matches).

Tests:

```text
cargo test -p nrea-plan                              # 14 unit tests
cargo test -p nrea-cli --test plan                   # 5 CLI integration tests
cargo clippy -p nrea-plan -p nrea-cli --all-targets -- -D warnings
```

The integration tests scan the real `javascript-demo`, `native-audit-demo/release/baseline`,
and `generic-release` fixtures read-only into a temp directory, assert byte-identical plan output
across runs, assert the `javascript-demo` fixture tree is unchanged after scan+plan, and cover
adapter-style reports, policy/platform flags, empty findings, malformed/oversized input (exit 2),
and no echoed evidence or absolute paths.

## Honest limitations

- **Advisory only.** `nrea plan` does not protect anything, does not execute the commands it
  suggests, and does not modify the input report or artifact. Actions marked `automated_by_nrea`
  mean an NREA command exists to perform that action when you run it; external hardening adapters
  also require their tool on PATH or `--tool-dir`.
- **No binary or archive rewriting.** NREA does not rewrite native binaries or packaged archives
  (JAR/WAR/APK/IPA/ASAR/PAK/PCK). Embedded debug metadata, archive entries, and build configuration
  issues require rebuilding with platform tooling; the planner marks these
  `automated_by_nrea: false`.
- **Not absolute protection.** Minification, obfuscation, stripping, and server isolation reduce
  exposure and raise reconstruction effort; a determined analyst can still observe client
  behavior. Secrets and authoritative licensing/entitlement/pricing logic must live server-side.
- **Platform status.** Electron, Unreal, Android, iOS, Python, and Web adapters are experimental
  and tested on synthetic first-party fixtures; native auditing covers PE/ELF debug metadata only
  (no Mach-O parsing). Platform guidance is heuristic and does not prove an artifact clean.
- **Policy profile limits.** `--policy custom` does not load a custom policy file; it uses
  standard planning semantics and records the profile. `audit` converts automated protect
  remove/archive/strip actions to manual-review; harden/verify/benchmark remain dry-run/read-only
  suggestions.
- **No HTML dashboard.** `nrea report` does not consume plan JSON, so no plan dashboard was
  generated and the report crate was not modified. Markdown and JSON are the supported outputs.
- **Deterministic by design.** The plan omits its own generation timestamp; `source.report_generated_utc`
  comes from the input scan report and is excluded from `plan_id`. Changing only timestamps or
  tool version does not change `plan_id`.
