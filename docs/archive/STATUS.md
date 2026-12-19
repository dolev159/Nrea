# NREA status — 2026-12-18 (UTC)

## v1.0.0 released & verified (first stable release)
- **v1.0.0 published & verified live**: tag commit `0854758` (PR #143, all development branches
  integrated), CI run `50296989992` green; release workflow `50296989901` succeeded; Windows/Linux/macOS binaries +
  SHA-256 verified with `scripts/verify-release.ps1 -Version v1.0.0` (Windows smoke: version, doctor,
  scan PASS); https://github.com/dolev159/Nrea/releases/tag/v1.0.0 .
- Local Windows gates on the release tree: `cargo test --workspace` 378 passed / 0 failed, clippy
  `-D warnings`, fmt, secret scan, schema validation and docs links clean. Windows-only false
  "changed during verification" reports and verbatim-path link checks fixed (`9b40f13`).
- Merged remote branches deleted; branches still being worked on by agents remain open.
- Not routed through OpenCode/Nexus: the integration, Windows fixes and README changes of this
  release were made with Claude Code and are disclosed here, not logged as Nexus sessions.
- Still NOT MEASURED: execution of the published macOS x86_64 binary on an Intel Mac; native
  Windows/Intel signed-install receipts.

Later development snapshot: [engineering status and platform limits](docs/project/ENGINEERING-STATUS.md). The release history below is not a pass for a new candidate.

## v0.9.0 released & verified (AgentRun integration batch)
- **v0.9.0 published & verified live**: tag commit `ffe178a`, CI run `50053869816` and secret-scan
  `50053869847` green; release workflow `50057537514` succeeded; Windows/Linux/macOS binaries +
  SHA-256 verified with `scripts/verify-release.ps1` (Windows smoke `nrea 0.9.0`); hashes in
  `docs/release-verification.md`; https://github.com/dolev159/Nrea/releases/tag/v0.9.0 .
- Integrated AgentRun PRs #2-#35 (separate OpenAI Codex / GPT-6.3 Astra work disclosed in
  `docs/AI-DISCLOSURE.md`), resolved conflicts, applied macOS CI concurrency/offline-eval/signed-install
  CI steps, deleted merged remote branches (only `main` remains).
- Local verification: `verify-all.ps1` 51 steps (50 pass, 1 opt-in e2e skip); schema validation
  `checked=174 failed=0`; docs links `files=136 local_links=579 anchors=69 broken=0`; secret scan
  clean; security review rounds 53-54 (R54 findings remediated); evidence refreshed 16:37 UTC (162
  sessions, 49,862,752 input / 10,804,298 output tokens).

## v0.8.0 released & verified (cycles 11-12)
- **v0.8.0 published & verified live**: tag commit `31ec4b2` (cycles 11-12 merge `918e40e`), CI
  49888217361 and secret-scan 49888217179 green; release workflow 49888689753 succeeded;
  Windows/Linux/macOS binaries + SHA-256 verified with `scripts/verify-release.ps1` (Windows
  smoke `nrea 0.8.0`); hashes in `docs/release-verification.md`;
  https://github.com/dolev159/Nrea/releases/tag/v0.8.0 .
- Cycles 11-12: Web Shield SRI/CSP/crossorigin/large-bundle advisories, Android DEX Kotlin
  metadata marker, planner Tauri/IL2CPP integration, regression suite 13 scenarios/36 variants/
  325 runs, security review round 10 fixes (R10-1..R10-6), CLI shell completions, Docker/
  pre-commit/SARIF packaging, docs index/FAQ/leaderboard/SUBMISSION, offline/tool-assisted
  evaluation mode, large-build benchmark (64 MiB: scan 2,714.582 ms / protect 4,859.616 ms /
  verify 83.987 ms); `verify-all` 41 steps (40 pass, 1 skip); schema checked=112 failed=0.
- Post-release cycle 13 development branch: regression 15 scenarios/41 variants/375 runs
  (Web Shield + Secure Architecture), CLI init presets, Java artifact hygiene, security review
  round 11 fixes.
- Post-release cycle 14 development branch: security review round 12 fixes (R12-1..R12-4 +
  R11-4 residual; .NET self-test 21 passed/1 skipped, offline eval 9 tests), real Unity IL2CPP
  adapter validation evidence (metadata version 108 initially fail-closed; later cycle 56 added partial v108 observation; layout findings), synthetic offline-eval demo evidence (1/3 tasks, 7/12 cases).
- Post-release cycle 15 development branch: bounded deterministic parallel per-file scanning
  (max 8 workers; 64 MiB benchmark scan median 1,778.275 ms, protect 3,520.289 ms; noisy
  single-machine), real Unity 6000.6.11f1 AssetBundle validation (3 bundles format 8 LZ4HC ->
  header facts only, 0 complete/3 partial, 3 info findings), security review round 13 fixes.
- Post-release cycle 16 development branch: optional project CLI config (`nrea.config.json` /
  `--config`; 4 unit + 4 integration tests, schema, fail-closed validation), security review
  round 14 fixes (R14-1..R14-6; .NET self-test 22 passed/1 skipped, offline eval 11 tests,
  parallel scan fallible spawn fallback, AssetBundle e2e assertions/dynamic notes).
- Post-release cycle 17 development branch: bounded LZ4/LZ4HC blocks-info decompression in the
  UnityFS adapter (20 adapter + 7 fixture tests; malformed/unsupported/encrypted remain partial),
  real Unity 6000.6.11f1 AssetBundle bundles parsed completely (3/3 complete, 1/1/5 blocks,
  2 nodes each, 3 `NREA-UNITYFS-001` medium, exit 0; data blocks never read/decompressed).
- Post-release cycle 18 development branch: automated local docs link/anchor checker
  `scripts/check-docs-links.py` integrated into both verify-all harnesses (413 local links /
  22 anchors / 0 broken); docs index links rounds 11-16; docs/testing updated; security review
  round 16 R16-1 doc/evidence drift fixed.
- Post-release cycle 19 development branch: `--no-config` opt-out for auto-discovered
  `nrea.config.json` (conflicts with explicit `--config`; 4 unit + 6 integration config tests;
  CI trust-boundary docs updated); security review round 17 fixes (link checker root confinement/
  UNC rejection/linear stripping; commit-count drift removed from SUBMISSION/leaderboard).
- Post-release cycle 20 development branch: `unity-assetbundle` regression benchmark scenario
  (3 variants; suite now 16 scenarios/44 variants/405 measured runs, refreshed evidence/dashboard);
  security review round 18 fixes (NUL-byte link targets, split/nested `--config`/`--no-config`
  conflict, bounded Markdown link slug).
- Post-release cycle 21 development branch: docs link checker refactored for testing +
  `scripts/test_check_docs_links.py` 4 unit tests integrated into both verify-all harnesses
  (43 steps: 42 pass, 1 opt-in e2e skip); security review round 19 fixes (linear link/HTML/slug
  scanners, trust-doc clarification, doc/count drift).
- Post-release cycle 22 development branch: `nrea scan --baseline <REPORT.json>` incremental
  baselines (stable-id suppression, summary recompute, completeness note, fail-closed schema/file
  checks; 3 unit + 2 integration tests), wired through GitHub Action, pre-commit scripts,
  completions and docs; security review round 20 fixes (case-insensitive/multi-attribute HTML
  anchors, linear unclosed-bracket slug strip, testing-doc optional-test prose).
- Post-release cycle 23 development branch: CI workflow runs docs link checker + unit tests and
  incremental `--baseline` smoke test; security review round 21 fixes (baseline capability detail
  reflects remaining/suppressed counts; Unicode-safe HTML anchor scanning, 6 checker tests).
- Post-release cycle 24 development branch: `nrea ai scan --baseline` support (summary and
  recommendations recomputed, logic markers task-derived, HTML scan filtered) with integration
  test; security review round 22 fixes (all finding-count capability details annotated after
  baseline; docs-link checker fail-closed stat errors with 7 tests; testing-doc CI mapping).
- Post-release cycle 25 development branch: `docs/roadmap.md` refreshed to current verified
  state; security review round 23 fixes (AI HTML title em dash, marker-aware recommendation after
  baseline suppression, docs-link checker Path.stat fail-closed with 7 tests).
- Post-release cycle 26 development branch: precise post-baseline counts in
  `native-binary-metadata`/`external-gitleaks` capability details; CI AI baseline smoke test
  (findings 0, markers 8/8, marker-aware recommendation); security review round 24 fixes
  (roadmap/changelog/build-log count, cycle-range and wiring accuracy; docs index round 24).
- Post-release cycle 27 development branch: docs-link checker rejects non-regular listed files
  (test added); FAQ baseline-adoption guidance; security review round 25 fixes (robust embedded
  capability count replacement when ignore_globs pre-filters native/gitleaks; unit test).
- Post-release cycle 28 development branch: policy files reject unknown fields fail-closed
  (top-level + nested sections; schema tightened with `additionalProperties: false`; core unit +
  CLI integration test); security review round 26 found no new Low/Medium/High/Critical findings
  and confirmed R25-1 fixed; docs index round 26.
- Post-release cycle 29 development branch: integration test for `ignore_globs` + `--baseline`
  native capability counts and unit test for gitleaks contained-count branch; security review
  round 27 fixes (schema/loader parity for policy top-level required fields, limit ceilings,
  prefix/suffix constraints; loader tests; CLI reference; docs index round 27).
- Post-release cycle 30 development branch: strict UTF-8 rejection for policy files, CLI JSON
  loaders and AI task files; security review round 28 fixes (R28-1 suffix/control/line-separator
  schema parity + fractional-number docs; R28-2 omitted policy sections use declared profile
  defaults with core + CLI tests; docs index round 28).
- Post-release cycle 31 development branch: automated policy schema/loader drift unit test;
  security review round 29 fixes (explicit null policy sections rejected; partial sections merge
  missing fields from declared profile defaults with core + CLI tests; docs index round 29).
- Post-release cycle 32 development branch: config/policy loaders reject symlink/reparse points;
  security review round 30 fixes (duplicate JSON keys rejected at any depth via
  `parse_unique_json` for policy/config/CLI/AI tasks; schema drift test strengthened for object
  types, field types, enums, const and exact suffix pattern; docs index round 30).
- Post-release cycle 33 development branch: manifest/signature/provenance/key JSON loaders reject
  duplicate keys and invalid UTF-8; security review round 31 fixes (ancestor symlink/reparse
  checks + opened-handle metadata re-check for config/policy, `nrea plan` duplicate-key parsing,
  config pre-open regular-file checks; docs index round 31).
- Post-release cycle 34 development branch: strict UTF-8/duplicate-key handling extended to asset
  manifest/signature/key/envelope/stream headers, gitleaks reports and source-map JSON detection;
  security review round 32 fixes (ancestor symlink/reparse checks for all integrity key/metadata
  readers; committed strict JSON regression tests; docs index round 32).
- Post-release cycle 35 development branch: Godot PCK source-map JSON detection uses
  `parse_unique_json`; security review round 33 fixes (R33-1 duplicate-key/unparseable JSON `.map`
  files flagged fail-closed; R33-2 asset ancestor symlink/reparse rejection; R33-3 docs/test
  precision + invalid-UTF-8/asset tests; docs index round 33).
- Post-release cycle 36 development branch: manifest verification rejects duplicate file paths;
  CLI reference documents provenance options; security review round 34 fixes (R34-1/R34-2 Medium
  Godot PCK + BOM source-map fail-closed classification; R34-3 asset stream input ancestor link
  checks; R34-4 docs/test precision + gitleaks/asset tests; docs index round 34).
- Post-release cycle 37 development branch: `nrea attest` validates manifest schema_version/
  algorithm/duplicate paths before signing; security review round 35 fixes (R35-1 attest
  validation + test; R35-2 asset manifest/signature/stream-header strict-JSON tests and BOM map
  severity/evidence assertions; docs index round 35).
- Post-release cycle 38 development branch: shared manifest semantic validator used by verify and
  attest with file_count/total_bytes checks; security review round 36 fixes (R36-1 envelope
  invalid-UTF-8/duplicate asset path/extended parent-junction/no-provenance tests and docs
  precision; docs index round 36).
- Post-release cycle 39 development branch: normalized manifest path duplicate detection in shared
  validator (verify + attest) with alias-duplicate test; checked u64 totals (overflow rejected);
  SDK verifiers aligned to reject mismatched counts/totals with refreshed SDK evidence and
  `verifier-sdk-tests.ps1` precedence fix; JS verifier test in default verify-all; security review
  round 37 fixes (R37-1..R37-3; docs index round 37).
- Post-release cycle 40 development branch: canonical/unsafe manifest path validation shared by
  verify and attest with single-alias tests; test-precision closures (BOM malformed severity/
  evidence, gitleaks duplicate detail, PCK map severity/evidence); security review round 38 fixes
  (R38-1 docs precision, R38-2 canonical paths; docs index round 38).
- Post-release cycle 41 development branch: CI `macos-smoke` job added; run `49986917131` passed
  on macOS 26.7.3 arm64 (release build, doctor, scan, keygen/protect/signed verify); macOS evidence
  doc and support-matrix/roadmap/release-candidate status updated.
- Post-release cycle 42 development branch: macOS CI runs full `cargo test --workspace` (canonical
  `TMPDIR`) and x86_64 cross-build architecture assertion; run `49988798017` passed; release
  workflow cross-builds/asserts x86_64; SDK verifiers reject C1 control characters; security review
  round 39 fixes (R39-1..R39-3; docs index round 39).
- Post-release cycle 43 development branch: Syft CycloneDX JSON strict validation + bounded
  component summary in capability detail with unit test; security review round 40 fixes (R40-1
  Java/Python C1 test discrimination, R40-2 residual macOS/supply-chain docs; docs index round 40).
- Post-release cycle 44 development branch: canonical asset path validation and normalized
  duplicate detection in asset manifest verification with tests; security review round 41 fixes
  (R41-1 Syft dotted numeric specVersion + malformed tests, R41-2 Syft summary wording; docs index
  round 41).
- Post-release cycle 45 development branch: optional `external_sbom` scan-report summary field +
  schema/HTML rendering with tests; security review round 42 fixes (R42-1 release-candidate Syft
  wording/cycle history, R42-2 canonical schema path patterns + validate-schemas self-check; docs
  index round 42).
- Post-release cycle 46 development branch: schema reserved-name-space path hardening + expanded
  self-check; external_sbom docs alignment; security review round 43 fixes (R43-1..R43-2; docs
  index round 43).
- Post-release cycle 47 development branch: Syft output-to-summary helper unit test; security
  review round 44 fixes (R44-1 release-candidate cycle history; docs index round 44).
- Post-release cycle 48 development branch: security review round 45 found no new findings;
  docs index round 45.
- Post-release cycle 49 development branch: protect dry-run CLI wording corrected to zero
  output/archive writes with optional external temp-file caveat + test/docs; security review round
  46 fixes (R46-1 release-candidate cycle history; docs index round 46).
- Post-release cycle 50 development branch: harden report JSON schema + validation of 14 committed
  reports (`checked=126 failed=0`); security review round 47 fixes (R47-1 HTML/CLI/doc dry-run
  wording; docs index round 47).
- Post-release cycle 51 development branch: validate-schemas harden-schema path self-check;
  security review round 48 fixes (R48-1 self-check, R48-2 historical raw annotation, R48-3
  HTML/JSON wording regression assertions; docs index round 48).
- Post-release cycle 52 development branch: protect report JSON schema + validation of 39 committed
  reports (`checked=165 failed=0`); security review round 49 fixes (R49-1 independent path-field
  self-checks, R49-2 README/test assertions; docs index round 49).
- Post-release cycle 53 development branch: provenance envelope schema validation wired (6 reports;
  `checked=171 failed=0`); security review round 50 fixes (R50-1 protection-audit field list,
  R50-2 protect destination/private_archive_dir patterns + self-check; docs index round 50).
- Post-release cycle 54 development branch: provenance verification result schema + validation of
  3 committed reports (`checked=174 failed=0`); security review round 51 fixes (R51-1 matcher
  self-check, R51-2 provenance schema hardening/negative checks, R51-3 protection-audit wording;
  docs index round 51).
- Post-release cycle 55 development branch: protect/harden schemas reject unknown extra fields +
  negative self-checks; security review round 52 fixes (R52-1 matcher classifier, R52-2
  protection-audit wording, R52-3 provenance-verify self-checks; docs index round 52).
- **v0.7.0** verified live at `3c465f9` (release workflow 49883501720; Windows smoke
  `nrea 0.7.0`).
- Cycle 10: Tauri v2 and Unity IL2CPP metadata auditing, .NET verifier canonicalization,
  higher-budget Java sweep ($0.23624984, 18/18 tasks and 84/84 cases), CI supply-chain hardening
  (SHA-pinned actions), security review round 9 remediation (R9-1..R9-7).
- **v0.6.0** verified live at `3448081` (release workflow 49877182599; Windows smoke
  `nrea 0.6.0`).
- Cycle 9: Unity AssetBundle (UnityFS) auditing, Java source vs `javap` functional reconstruction
  benchmark ($0.17060089, 2/3 tasks both), app-side Java/Python verifiers + JS canonicalization
  fix (19/16/15 tests), planner cycle-8 rule/platform integration (17+7 tests), regression suite
  11 scenarios/31 variants/275 runs, security review round 8 remediation (R8-1..R8-8).

## Development checkpoint — manifest input

The CLI rejects malformed file digests before attestation. [Regression](docs/benchmark-results.md#manifest-validation-regression). This checks syntax, not the corresponding file bytes.

## v0.5.0 released + cycle 9 (branch feat/protection-cycle9)
- **v0.5.0 published & verified live**: tag commit `da58ca3` (cycle 8 merge `8e6d882`), CI run
  49873379916 green, release workflow 49873825180 green (preflight, Windows/Linux/macOS builds,
  publish); assets + SHA-256 verified by `scripts/verify-release.ps1` (Windows smoke `nrea 0.5.0`);
  hashes in `docs/release-verification.md`; https://github.com/dolev159/Nrea/releases/tag/v0.5.0 .
- Cycle 9 (branch `feat/protection-cycle9`): Unity AssetBundle (UnityFS) auditing (17+7 tests,
  7 findings on synthetic fixture); Java source vs `javap` functional reconstruction benchmark
  (3 runs each, 2/3 tasks both, total $0.17060089); plus in-progress planner integration, app-side
  Java/Python verifiers, regression suite expansion, and security review round 8.

## Development — Go verifier

Experimental Linux SDK; signed, unchanged staging output only. [Scope and tests](integrations/go-verifier/README.md). AgentRun / OpenAI Codex, not Nexus.

## v0.5.0 release line (cycle 8 merged to main `8e6d882`)
- Cycle 8: Electron fuses, Android DEX debug/source metadata, Unreal IoStore `.utoc`/`.ucas`,
  Asset Vault key IDs/keyring/rotation + streaming evidence, native PE export + ELF `.dynsym`
  advisories, AI Shield statistical reporting (Clopper-Pearson CIs, denominators, required trials),
  Firecrawl deep research + official Buildathon rules/submission guide integrated.

## Development — Android base manifests

AAPT2 output checked in APK and synthetic AAB layouts. [Replay and limits](docs/android-auditing.md); no device or Gradle validation. AgentRun / OpenAI Codex, not Nexus.

## v0.4.0 released + cycle 8 (branch feat/protection-cycle8)
- **v0.4.0 published & verified live**: tag commit `856ecdd` (cycles 6–7), release workflow
  49871298506 green (preflight, Windows/Linux/macOS builds, publish); assets + SHA-256 verified by
  `scripts/verify-release.ps1` (Windows smoke `nrea 0.4.0`); hashes in
  `docs/release-verification.md`; https://github.com/dolev159/Nrea/releases/tag/v0.4.0 .
- Cycle 8 (branch `feat/protection-cycle8`, verify-all 31 steps: 30 pass, 1 opt-in e2e skip):
  Electron fuse-state auditing (12 tests, synthetic default-insecure 8 findings vs hardened 0);
  Android DEX debug/source/path metadata auditing (15 tests, APK fixture 5,830 B/14 entries/2 DEX/
  18 findings); Unreal IoStore `.utoc`/`.ucas` metadata auditing (19 adapter + 7 fixture tests,
  20 findings); Asset Vault key IDs/keyring/chunk-to-chunk rotation (19 unit + 14 CLI tests,
  streaming evidence); native PE export + ELF `.dynsym` export advisories (27 unit + 12 integration
  tests, fixture self-test 13/13); AI Shield statistical reporting (exact Clopper-Pearson CIs,
  denominators, required-trials table; 13 summarizer + 27 harness tests); Firecrawl deep research
  and official Buildathon rules/submission guide integrated into docs.

## Development checkpoint — macOS bundles

[Mach-O controls](docs/native-auditing.md#macos-app-bundles) cover extensionless app layouts and cross-compiled objects. The native macOS test requires Clang. No notarization, App Store or Intel runtime claim.

## v0.4.0 release line (cycle 7 merged to main `854923f`)
- **v0.4.0 published**: cycle 7 merged to `main` (`854923f`), CI/secret-scan/dogfood green,
  Windows/Linux/macOS binaries + SHA-256 at
  https://github.com/dolev159/Nrea/releases/tag/v0.4.0 .
- Cycle 7: Mach-O metadata auditing (21 unit + 9 integration tests, thin/fat fixtures), `nrea plan`
  policy planner (new crate + CLI + schema, 14 unit + 5 CLI tests), Secure Architecture analyzer
  (13 adapter + 9 fixture checks), regression benchmark suite (6 scenarios/18 variants/170 runs),
  multi-model AI Shield research (explicit models 403; 12 auto runs $0.48150577), Firecrawl deep
  research (`docs/research/firecrawl-deep-research.md`), security review round 7 + R7-1..R7-8 fixes;
  `verify-all` 29 steps (28 pass, 1 opt-in e2e skip).
- **v0.3.0 published**: cycle 5 merged to `main` (`00ad85c`), CI/secret-scan/dogfood green,
  Windows/Linux/macOS binaries + SHA-256 at
  https://github.com/dolev159/Nrea/releases/tag/v0.3.0 .
- **v0.2.0 published**: `feat/executable-protection` and README branding PR #1 merged to `main`
  (`0ea158e`), CI/secret-scan/dogfood green, release workflow green, Windows/Linux/macOS binaries
  + SHA-256 at https://github.com/dolev159/Nrea/releases/tag/v0.2.0 .
- Cycle 5 checkpoint (`157d1cc` on `feat/protection-cycle5`):
  - Unreal release auditing (Experimental): directory + bounded `.pak` layouts 8A/8B/9/10/11,
    15 adapter tests + 5 fixture tests, 19 findings on synthetic fixture, fail-closed
    corrupt/encrypted/frozen/unknown; raw `benchmarks/raw/unreal-demo/`, `docs/unreal-auditing.md`.
  - Server-isolation demo strengthened: 28/28 tests (license `jti`/revocation, clock-skew/expiry,
    server-computed feature entitlements + per-license quota, stricter HTTP bounds); refreshed raw
    evidence; `docs/server-isolation.md`.
  - Honest competitor comparison: `docs/competitor-comparison.md` (42 external sources, access
    date 2026-12-16 UTC, vendor claims explicitly labeled unverified).
- Security review round 6 (`docs/security-review-round6.md`): no High/Critical code defect; R6-1
  Medium stale paid-LLM docs fixed, R6-2..R6-9 fixes applied on this branch (JAR read-error budget,
  asset key exclusive-create + schema tests, comma-flag sanitizer, e2e hygiene, release workflow
  CI gate + least privilege, release-state docs).

## Development checkpoint — Rust shared libraries

[Linux replay](docs/native-auditing.md#rust-shared-library-replay) separates stripping from export selection. Test downstream consumers before removing any existing symbols. No cross-platform ABI or reconstruction result.

## Cycle 4 (branch feat/executable-protection, merged into main)
- Java hardened build verified: `javac -g:none` JAR 8,192→7,207 B (−12.0%), `NREA-JAR-002` cleared
  (3/3 classes→0), self-test 17/17 and benchmark 10/10 both; raw `benchmarks/raw/java-hardening/`.
- WASM benchmark: AssemblyScript 0.28.21 + wabt 1.0.39 (Apache-2.0); 393-byte app.wasm + loader,
  19/19 functional both; Nexus Auto WAT functional reconstruction 3/3, 3/3, 2/3 vs JS baseline 3/3
  all runs — honest: WAT remains reconstructible; WASM not an obfuscation boundary.
- Asset encryption at rest: AES-256-GCM (aes-gcm 0.11.1), `nrea assets keygen/encrypt/decrypt`,
  authenticated envelope + AAD, 0600 key, tamper/wrong-key fail closed; 11 unit + 10 CLI tests.
- JAR scanner hardened: corrupt/empty/truncated/>64MiB fail closed (`complete=false`), compression
  ratio 100:1 cap, encrypted/duplicate entries flagged, clippy fixed; 4 new jar_security tests.
- Extra tests: Electron/ASAR 12/12 + 5/5, server isolation 28/28, dotnet prep 8/8; ASAR size check
  before hashing, CRLF-normalized deterministic rebuild, stricter token claims.
- README branding PR #1 merged to main and published in v0.2.0.

## Development checkpoint — AI Shield reporting

[Functional outcomes](docs/statistical-methods.md#functional-outcomes) distinguish incomplete evidence from incorrect answers. Replayed existing raw inputs without a provider. No new model coverage, cost estimate or independent protection result.

## Latest cycle 3 (branch feat/executable-protection, unmerged/unpushed)
- Java/JAR auditing: built-in bounded JAR/WAR inspection (zip 9.5.1), Java fixture, 9 findings baseline
  incl. JAR source/debug attributes, 17/17 self-test; raw `benchmarks/raw/java-demo/`.
- Electron/ASAR adapter (Experimental): synthetic real ASAR, 9 adapter tests + 4 fixture tests,
  9 adapter findings + 10 core findings on extracted tree; raw `benchmarks/raw/electron-demo/`.
- Signed asset distribution metadata: new `nrea-assets` crate + `nrea assets manifest/verify`,
  Ed25519 signature, schema, fixture and 11 tests; raw `benchmarks/raw/asset-demo/`.
- Unity IL2CPP verified on Unity 6000.6.11f1 (6000.7.0f1 lacks module): Release IL2CPP build,
  self-test 5/5 both, shipping size −29.54%, benchmark 5/5 both, memory 104→79 MB; raw
  `benchmarks/raw/unity-demo-il2cpp/`.
- Larger JS fixture (7,834 B app.js, 23 checks, 16 task cases) LLM reconstruction: baseline 4/4 and
  Terser 4/4 all 3 runs; obfuscated 1/4 all runs (mostly reasoning-budget exhaustion); strong2 0/4
  all runs (budget exhaustion/timeouts) — honest fixed-budget analysis-cost finding.
- Security review round 4 fixes: strip_root_prefix traversal, JS __proto__ profile, Electron privacy/
  bounds, server isolation hardening, asset CLI order/stale sig, dotnet prep scrubbing, IL2CPP
  evidence scrubbing, benchmark sanitizer; fmt/clippy/tests/schemas/Node/Python tests green.
- Next: README branding upgrade PR on dedicated branch; continue R&D.

## Development checkpoint — WebAssembly

[AssemblyScript replay](docs/wasm-protection.md#built-in-metadata-check) distinguishes diagnostic custom sections from the release build. Metadata only: no body validation, rewriting or inference about logic recovery.

## Latest cycle (branch feat/executable-protection, unmerged/unpushed)
- .NET deployment hardening verified: single-file FDD 4 files/178KB; trimmed self-contained 12.8MB;
  Native AOT 1.04MB, 35ms median, 5.4MB peak RAM (baseline 190KB, 65ms, 16.4MB); all self-test 24/24.
- .NET decompiler-assisted functional reconstruction measured (ILSpy + Nexus Auto, 3 runs):
  protected 2/2, obfuscated 2/2 every run — honest finding that Obfuscar renaming/string hiding did
  not prevent functional reconstruction once decompiled.
- Stronger JS obfuscation profiles strong1..4 all pass 11/11 functional and verify OK; strong2
  functional reconstruction 2/3, 3/3, 2/3 (failures = 16k reasoning-budget exhaustion); no protection
  claim.
- Server-side isolation reference demo: 28/28 tests after cycle-5 expansion (Ed25519 signed tokens
  with jti/revocation, clock skew, feature entitlements/quota, rate limit, body limit, thin client
  no sensitive constants); docs/server-isolation.md.
- Security review round 3 High finding (case-insensitive/`..` mapping-dir bypass) fixed + post-create
  canonical checks; Medium fixes: protect private permissions/cleanup, bounded pipe drainer on normal
  exit (2s grace), version sanitization, bounded tasks read, write_atomic cleanup/private mode.
- Tests: 97+ tests (harden_security 8 new, descendant pipe test, version sanitize test) pass Windows;
  clippy/fmt clean; next: commit/push checkpoint on branch, continue R&D.

## Development checkpoint — Python wheels

[Wheel controls](docs/python-auditing.md#wheel-record-verification) cover a real first-party pure-Python build, exact RECORD checks and an optional out-of-band digest. Native wheels and Windows builds remain unmeasured.

## Branch checkpoint: feat/executable-protection (unmerged, not pushed per owner instruction)
- Added `nrea harden` executable-code hardening: JS Terser/javascript-obfuscator, .NET Obfuscar
  (with private mapping archive); verified functional compatibility (JS 10/10+11/11, .NET self-test
  10/10, verify OK).
- Added Unity hardened build (Managed Stripping High + Strip Engine Code, Mono2x because IL2CPP module
  absent): player size 95.9MB → 71.9MB (−25.0%), managed DLLs 118→54, self-test 5/5 both.
- Added native gcc hardened fixture/evidence: size −52.0%, symbols 37→0, debug sections 8→0, outputs
  identical, runtime salt string remains.
- Added AI Shield `function_io` functional reconstruction benchmark (22 tests, 9 measured Nexus Auto
  runs): baseline/Terser 3/3 all runs; obfuscated 3/3 in 2 runs, 2/3 in 1 run (budget exhaustion).
  **Honest finding:** minification/obfuscation did not stop functional reconstruction of small
  synthetic JS logic by a strong reasoning model; documented as limitation, not protection claim.
- Fixed independent security review round 2 High findings (verify truncated walk fail-closed;
  relative-path boundary bypass) plus Medium/Low hardening; clippy/fmt/tests green (93 tests).
- Latest raw evidence: harden benchmarks, Unity hardened, native, LLM function_io; docs:
  protection-audit, protection-research, unity-hardening, native-hardening, ai-shield-reconstruction,
  security-review-round2.
- Next: stronger executable-protection research (server-side isolation, IL2CPP when available, .NET
  Native AOT, WASM/native logic), larger/more realistic reconstruction tasks, then owner-authorized
  merge/release v0.2.0.

**Current stage:** v0.1.0 release-ready (all mandatory gates G01–G27 pass with evidence; scope notes
documented). Remaining non-gate deliverables: git tag/release binaries, human-narrated demo video,
HackerSquad submission.

## Development checkpoint — SDK interoperability

[Paired Node and Python checks](docs/benchmark-results.md#portable-sdk-regression) cover the count correction on main. Use `bash scripts/sdk-interop.sh` for JDK and Rust-built fixture coverage; the separate .NET callback still needs its own suite.

## Working now (verified)
- Rust workspace builds on Windows and Linux (WSL2 Ubuntu 24.04); fmt + clippy clean; 49 tests pass
  on both platforms (22 unit + 27 integration, including 10 extra security tests and 4 provenance tests).
- End-to-end pipeline verified on four first-party fixtures: real .NET 10 publish, JavaScript demo,
  generic release, and a real **Unity 6000.7.0f1** Windows Standalone player build (batchmode).
- Provenance attestation (`nrea attest` + `nrea verify --provenance`) verified with raw evidence.
- Optional external adapters: gitleaks 8.30.1 live-tested (redacted, bounded, relative paths only);
  syft/osv-scanner/trivy/cosign reported UNKNOWN when missing.
- Policy `ignore_globs` + scanner fix: Mono XML `settings.map` runtime files no longer false-flagged
  as source maps; Unity policy suppresses known vendored gitleaks false positives.
- App-side verifiers: JS Ed25519 verifier (11/11 node tests), .NET manifest verifier + demo.
- JSON Schema validation of raw outputs: `checked=11 failed=0`.
- Real LLM benchmark through Fireworks Nexus Auto: baseline 22/22 recovered; protected 19/22
  classifications, 0/17 removed sensitive items recovered, 5/5 residual runtime items recovered;
  cost $0.0555; raw answers/costs committed.
- Clean-environment standalone runs: Windows empty PATH and WSL Ubuntu empty PATH (`linux-e2e.sh`).
- Security defect found by tests fixed: malformed trusted public key now fails closed (exit 1).

## Development checkpoint — Web Shield

[esbuild replay](docs/web-auditing.md#inline-map-replay) covers inline maps with and without original text and public versus private sidecars. Browser and multi-chunk builds remain untested.

## Measured headline
- generic-release: findings 7→0, oracle 8/8→1/8, LLM 8/8→7/8 (1 false PRESENT).
- javascript-demo: findings 5→0, oracle 7/7→2/7, LLM 7/7→6/7 (1 false PRESENT), `node app.js` 5/5 both (86→85 ms).
- dotnet-demo: findings 7→0, oracle 7/7→2/7, LLM 7/7→6/7 (1 reasoning-budget exhaustion), self-test 5/5 both (75→87 ms, noise).
- unity-demo (real Unity player): findings 1→0, 165 files verified, tamper detected, self-test 5/5 both (~2700→2709 ms).

## Development checkpoint — offline coverage

[Exact-byte controls](docs/tool-assisted-evaluation.md#exact-byte-regression) pass. Historical verdicts and the separate Rust and paid harness oracles do not automatically inherit this scope. Next: align evidence scopes before pooling trials.

## Honest gaps / not measured
- Human software-understanding sessions: NOT MEASURED (task pack + protocol ready).
- Peak memory: MEASURED via `nrea benchmark` sysinfo 5 ms sampling when a command is provided;
  NOT MEASURED honestly when no command/sampler is available.
- macOS: binary published, runtime validation not verified (Linux + Windows verified).
- Unity GUI window not clicked interactively; other Unity versions untested.
- External tools other than gitleaks not installed here (UNKNOWN/SKIPPED).
- CI and release workflows green on GitHub Actions: `ci`/`secret-scan`/`dogfood` pass on `main`
  `0ea158e`; `release` built and uploaded Windows/Linux/macOS assets for tags `v0.1.0` and `v0.2.0`.

## Development checkpoint — Bash release gate

[Offline regression](docs/release-verification.md#offline-regression) passes with Python and a synthetic Linux CLI; no new release, publisher signature or native platform validation. Next: test the development script against an owner-approved release with an independently trusted pin.

## Next critical path
1. Record human-narrated demo video and complete `docs/SUBMISSION-CHECKLIST.md`.
2. Submit via the event dashboard (deadline Mon Dec 21, 2026, 04:59 UTC) with both private Nexus screenshots per builder.

## Development - Go compiler metadata

[Build gate and replay](integrations/go-build/README.md) checked on Linux. Other target runtimes and performance unmeasured. AgentRun / OpenAI Codex, not Nexus.
