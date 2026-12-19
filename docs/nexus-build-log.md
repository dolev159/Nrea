# Nexus build log — NREA (Fireworks Ultra-fast Buildathon)

Rules checked on 2026-12-16; cutoff updated from the [official rules](https://ultra-fast-buildathon.fireworks.ai/rules) on 2026-12-17:
- Build window Dec 14–20, 2026; submissions due **Mon Dec 21, 2026, 04:59 UTC** via the event dashboard.
- New project started during the build week; meaningful Nexus usage required; public repo.
- Demo video must include a human speaker (native language allowed); AI-generated voiceover is prohibited.
- Track: Indie. Coding agent: OpenCode; model option: Nexus Auto (`nexus-fireworks/auto`).
- No credentials or API keys are recorded in this log.

## Timeline (UTC)

### 2026-12-15 — Project start
- Repo started during the build window; secret-scan hooks + CI added; OpenCode session evidence tooling.

### 2026-12-16 — Foundation → working product → integrations → AI Shield
All product code implemented through OpenCode + Fireworks Nexus Auto. Evidence is generated from
OpenCode's own session store by `python tools/evidence.py` (`docs/evidence/SESSIONS.md`,
`docs/evidence/COMMITS.md`) and summarized in `docs/NEXUS-LOG.md`.

1. **Architecture & safety core**
   - Rust workspace (`nrea-core`, `nrea-scan`, `nrea-integrity`, `nrea-protect`, `nrea-report`,
     `nrea-benchmark`, `nrea-cli`).
   - Bounded deterministic traversal, symlink/junction refusal, staging-boundary checks, policy
     profiles (audit/standard/hardened/custom) and versioned JSON Schemas.
2. **Exposure scanner + asset inventory**
   - Source files, debug symbols, source maps (`sourcesContent`), dev configs, internal docs,
     metadata, built-in secret patterns, sensitive asset classification, architecture advisory.
3. **Protection pipeline + integrity**
   - Dry-run (zero writes), staged copy, private symbol/map/asset archive, action log, deterministic
     SHA-256 manifest, Ed25519 signing, trusted-key verification, missing/modified/unexpected tamper
     detection.
4. **Reports**
   - Canonical JSON, SARIF 2.1.0, self-contained HTML dashboard with escaping, completeness and
     honest capability statuses.
5. **Integrations & fixtures**
   - Real .NET 10 synthetic demo with accidental exposures and `--self-test`; MSBuild targets.
   - JavaScript demo with source map exposure; JS wrapper; GitHub composite action.
   - Unity UPM Editor package + build hook (compiled against API stubs; marked **Experimental** —
     not verified inside a real Unity Editor).
6. **NREA AI Shield**
   - `nrea ai scan|benchmark|compare|report`; deterministic baseline-vs-protected information-exposure
     oracle on first-party task suites; optional opt-in LLM harness (not executed — no spend without
     owner approval); human task pack (not executed).
7. **Benchmarks & evidence**
   - `scripts/run-benchmarks.ps1` ran all three fixtures end-to-end; raw JSON in `benchmarks/raw/`,
     dashboards in `benchmarks/results/`, summary in `docs/benchmark-results.md`.
   - Key measured outcomes: dotnet-demo findings 7→0, oracle 7/7→2/7, self-test 5/5 both
     (median 76→76 ms); javascript-demo findings 5→0, oracle 7/7→2/7, `node app.js` 5/5 both
     (89→79 ms); generic-release findings 7→0, oracle 8/8→1/8.
   - `python scripts/validate-schemas.py` → `checked=9 failed=0`.
8. **Tests**
   - 11 integration tests + 9 unit tests passing; fmt + clippy clean; standalone binary test with
     empty PATH passes outside the repo.

## Why Ultra-fast/Nexus mattered
The work split into independent workstreams (core/scanner/protect/integrity/report/benchmark/CLI,
fixtures/integrations, research docs, benchmark runner). Nexus Auto routed each step, letting the
session move from empty repo to a tested end-to-end release candidate with real raw evidence in one
build day. Success is measured by verified behavior and honest evidence, not token consumption.

### 2026-12-16 — Second wave (parallel agent workflows)
- Real Unity integration verified: Unity 6000.7.0f1 batchmode built a Windows Standalone player from
  `fixtures/unity-demo`; NreaBuildHook wrote metadata + post-build scan; NREA protected 165 files,
  verified integrity, detected tampering, player self-test 5/5 before/after. Scanner fixed to stop
  false-flagging Mono XML `settings.map`; policy `ignore_globs` added for vendored runtime false
  positives (gitleaks on Mono `machine.config`).
- Provenance attestation (`nrea attest`, `verify --provenance`) implemented and tested.
- Optional gitleaks adapter implemented (live-tested 8.30.1), plus syft/osv/trivy/cosign detection.
- App-side verifiers: JS Ed25519 verifier (11/11 node tests) and .NET manifest verifier demo.
- Dashboard polished (SVG severity chart, nav, filters) and preview screenshot generated.
- Security test suite expanded (10 extra tests) found a fail-open malformed-key bug; fixed + regression test.
- Real LLM benchmark executed through Fireworks Nexus Auto (4096 max tokens): baseline 22/22 recovered;
  protected 19/22 classifications, 0/17 removed sensitive items recovered, 5/5 residual runtime items
  recovered; failures reported honestly; total reported cost $0.0555; raw answers/costs committed.
- Linux verification: WSL2 Ubuntu 24.04 full test suite (49 tests) + standalone clean-PATH pipeline
  (`scripts/linux-e2e.sh`). Windows clean-PATH standalone also passes.
- Docs/gates updated; all mandatory gates G01–G27 pass with evidence and scope notes.

### 2026-12-16 — Executable-protection cycle (branch feat/executable-protection, unmerged/unpublished)
- Added `nrea harden` (JS Terser/javascript-obfuscator, .NET Obfuscar) with real functional tests and
  raw evidence; JS baseline/Terser/obfuscated self-test 11/11 and 10/10 runs; .NET self-test 10/10.
- Unity 6000.7.0f1 hardened build (Managed Stripping High, Mono2x; IL2CPP module absent): −25% size,
  118→54 managed DLLs, self-test 5/5 both; native gcc hardening −52% size, 0 symbols/debug sections.
- Added AI Shield `function_io` reconstruction benchmark; Nexus Auto reconstructed small synthetic JS
  functions even when obfuscated (3/3 baseline/Terser; 2–3/3 obfuscated) — reported honestly as a
  limitation; server-side isolation remains the real boundary.
- Independent security review round 2 found 2 High issues (verify truncated walk, relative-path
  boundary bypass); both fixed with regression tests plus Medium/Low hardening.
- All work committed on development branch only; not merged/pushed per latest owner instruction.

### 2026-12-16 — Protection R&D cycle 2 (branch feat/executable-protection)
- .NET deployment hardening variants verified (single-file, trimmed, Native AOT; all self-test 24/24).
- .NET decompiler-assisted reconstruction benchmark (ILSpy + Nexus Auto, 3 runs): protected 2/2,
  obfuscated 2/2 — honest evidence that symbol renaming/string hiding alone does not stop
  decompiler-assisted functional reconstruction.
- Stronger JS obfuscation profiles strong1..4 verified functional; strong2 reconstruction 2/3, 3/3,
  2/3 (budget exhaustion on F3); no protection overclaim.
- Server-side isolation reference demo with Ed25519 tokens/rate limits (11/11 tests).
- Security review round 3: High mapping-dir case/`..` bypass fixed; Medium/Low hardening fixed;
  8 new harden security tests + descendant pipe test; clippy/fmt/tests green.
- All on development branch; no merge/push/release without owner authorization.

### 2026-12-16 — Protection R&D cycle 3 (branch feat/executable-protection)
- Added Java/JAR auditing, Electron/ASAR adapter (Experimental), signed asset distribution metadata.
- Verified Unity IL2CPP on 6000.6.11f1 (real Release build; 6000.7 lacks module): self-test 5/5 both,
  shipping size −29.54%, benchmark 5/5 both.
- Larger JS fixture LLM reconstruction (3 runs): baseline/Terser 4/4 all runs; obfuscated 1/4 all
  runs; strong2 0/4 all runs — mostly reasoning-budget exhaustion at 16k tokens; honest analysis-cost
  finding, not a guarantee.
- Security review round 4 fixes + regenerated clean Electron/IL2CPP evidence; tests/schemas green.
- Next: README branding upgrade on dedicated branch and PR (no merge/release without owner approval).

### 2026-12-16 — Protection R&D cycle 4 + README branding PR
- Java `-g:none` hardened build verified; WASM (AssemblyScript/wabt) functional reconstruction
  benchmark measured (baseline 3/3 all runs; WAT 3/3,3/3,2/3 — honest limitation).
- AES-256-GCM asset encryption at rest; JAR scanner fail-closed hardening; Electron/server/prep tests.
- README hero branding installed from supplied ZIP; PR #1 opened against main (all checks green).
- Owner granted free merge/release authorization; next: merge feat + PR #1 to main and publish v0.2.0.

### 2026-12-16 — v0.2.0 released + Protection R&D cycle 5 (branch feat/protection-cycle5)
- `feat/executable-protection` and README branding PR #1 merged into `main` at `0ea158e`; CI green;
  release workflow green; v0.2.0 published with Windows/Linux/macOS binaries + SHA-256:
  https://github.com/dolev159/Nrea/releases/tag/v0.2.0 .
- Cycle 5 checkpoint `157d1cc` + `2492789`: Unreal release auditing (Experimental, directory +
  bounded pak layouts 8A/8B/9/10/11, 15 adapter + 5 fixture tests, fail-closed); Godot PCK auditing
  (built-in bounded parser format v1/v2, 5 integration + 42 nrea-scan unit tests, fixture self-test
  15/15, fail-closed corrupt/oversized/duplicate); server-isolation demo expanded to 28/28 tests
  (jti/revocation, clock skew, feature entitlements, per-license quota); honest competitor
  comparison (42 external sources, vendor claims labeled unverified); security review round 6 with
  R6-1..R6-8 fixes (stale paid-LLM docs corrected, JAR read-error budget, asset key create_new,
  comma-flag sanitizer, e2e hygiene, release workflow green-CI preflight + least privilege).
- LLM budget research (`docs/llm-budget-research.md`, 7 runs, $0.82763174): default obfuscation
  10/12 at 32768 tokens (budget-limited at 16k); strong2 0/12 strict but 6/7 completed wrong
  answers were numerically/structurally correct with lowercase currency / `same` vs `none`;
  F3/F4 unresolved, 65536 not tested.
- v0.3.0 release assets verified live (`scripts/verify-release.ps1`/`.sh`: 6 assets, SHA-256 MATCH,
  Windows/Linux smoke `nrea 0.3.0`).

### 2026-12-16 — Protection R&D cycle 7 (branch feat/protection-cycle7) + Firecrawl deep research
- Cycle 6 merged to `main` (`18a1b5b`, CI green): native PE/ELF metadata auditing, Android APK,
  iOS IPA, Python, Web Shield adapters, chunked streaming AES-256-GCM asset encryption, AI Shield
  failure classes/summarizer, QA `verify-all` and `verify-release` tooling, 63-source literature
  review.
- Cycle 7: Mach-O metadata auditing (thin/fat, 21 unit + 9 integration tests, synthetic fixtures);
  `nrea plan` policy protection planner (new crate + CLI + schema + 19 tests); Secure Architecture
  analyzer adapter (13+9 tests); regression benchmark suite (6 scenarios/18 variants/170 runs);
  multi-model AI Shield research (explicit models HTTP 403; 12 `auto` runs, $0.48150577); security
  review round 7 + fixes (verify-release pre-checksum execution gate, native overflow, linear
  Android/iOS/Web scanners, defensive AI response parsing, docs/QA/BOM fixes).
- Firecrawl connected and used for deep research (`docs/research/firecrawl-deep-research.md`):
  verified 2026 LLM RE papers (up to 91.7% reconstruction with decompiler MCP; 78.8% with
  virtualization), competitor notes (Obfuz/BitMono/DexGuard/iXGuard/BLA), platform gaps
  (Electron fuses, Android DEX debug info, Unreal IoStore) and prioritized next actions.

### 2026-12-16 — v0.4.0 released + Protection R&D cycle 8 (branch feat/protection-cycle8)
- v0.4.0 tag `856ecdd` published; release workflow 49871298506 green; assets + SHA-256 verified
  live (`scripts/verify-release.ps1`: Windows smoke `nrea 0.4.0`; hashes in
  `docs/release-verification.md`).
- Cycle 8: Electron fuse-state auditing, Android DEX debug/source metadata auditing, Unreal
  IoStore `.utoc`/`.ucas` metadata auditing, Asset Vault key IDs/keyring/chunk-to-chunk rotation
  with streaming evidence, native PE export + ELF `.dynsym` advisories, AI Shield statistical
  reporting (exact Clopper-Pearson CIs, denominators, required trials), and Firecrawl deep
  research / official Buildathon rules + submission guide integrated.
- `verify-all.ps1`: 31 steps, 30 passed, 0 failed, 1 opt-in e2e skip; `cargo test --workspace`
  all green; schema validation checked=102 failed=0; secret scan clean.

### 2026-12-16 — v0.5.0 released + Protection R&D cycle 9 (branch feat/protection-cycle9)
- v0.5.0 tag `da58ca3` published; release workflow 49873825180 green; assets + SHA-256 verified
  live (`scripts/verify-release.ps1`: Windows smoke `nrea 0.5.0`; hashes in
  `docs/release-verification.md`).
- Cycle 9: Unity AssetBundle (UnityFS) auditing (17+7 tests, 7 findings on synthetic fixture);
  Java source vs `javap` functional reconstruction benchmark (3 runs each, source 2/3 tasks and
  javap 2/3 tasks, F3 budget-exhausted on both, total cost $0.17060089); official Buildathon rules
  and submission guide integrated into checklist and demo script.

### 2026-12-16 - Protection R&D cycle 10 (branch feat/protection-cycle10)
- Tauri v2 release auditing (16 adapter + 6 fixture tests; insecure fixture 35 findings vs hardened 0),
  Unity IL2CPP metadata auditing (20 adapter + 5 fixture tests; clean 3 info vs exposed 5 findings),
  higher-budget Java sweep (18/18 tasks, 84/84 cases, $0.23624984), .NET verifier canonicalization
  (demo 6 + self-test 15 tests), and SHA-pinned GitHub Actions supply-chain hardening.
- Security review round 9 remediation: planner `NREA-UNITYFS-001..005` mappings, JS verifier
  bounds/symlink fail-closed behavior, Java artifact disclosure correction, summarizer finite
  aggregate costs with strict JSON, native self-tests in both verify-all harnesses, UnityFS
  discovery candidate cap.
- `verify-all.ps1`: 40 steps, 39 passed, 0 failed, 1 opt-in e2e skip; schema checked=111 failed=0;
  secret scan clean; commit `30d4296` on `feat/protection-cycle10`.

### 2026-12-16 - v0.6.0 verification + v0.7.0 released
- v0.6.0 assets verified live (release workflow 49877182599; Windows smoke `nrea 0.6.0`; hashes in
  `docs/release-verification.md`); release-state docs refreshed for R9-1.
- v0.7.0 tag `3c465f9` (cycle 10) published: release workflow 49883501720 green; live assets +
  SHA-256 verified with `scripts/verify-release.ps1` (Windows smoke `nrea 0.7.0`); CI
  49883124285 and secret-scan 49883124111 green.

### 2026-12-16 - Protection R&D cycle 11 (branch feat/protection-cycle11)
- Web Shield HTML link SRI/crossorigin, weak-CSP, large-bundle size/obfuscation-cost advisories
  (`NREA-WEB-017..020`, 18 adapter tests); Android DEX Kotlin metadata marker advisory
  (`NREA-DEX-005`, 16 DEX tests, 19 fixture findings); planner Tauri v2/Unity IL2CPP mappings and
  `Platform::Tauri` (21 unit + 9 CLI tests); regression suite expanded to 13 scenarios/36 variants/
  325 measured functional runs (35 measured + 1 NOT MEASURED) with non-destructive partial runs.
- Security review round 10 (`docs/security-review-round10.md`): no High/Medium/Critical code defect;
  R10-1..R10-6 fixed (IL2CPP fixture EOL pin + `--max-strings` cap, .NET verifier bounds/symlink
  rejection, planner mappings/secret category, Tauri config-count/aggregate-byte caps, stale counts).
- `verify-all.ps1`: 40 steps, 39 passed, 0 failed, 1 opt-in e2e skip; schema checked=111 failed=0;
  secret scan clean; SDK verifier matrix PASS (JS 18 pass/1 skip, .NET demo 6, .NET self-test
  19 pass/1 skip, Java 19, Python 16, cross-check 3/3); web/android/tauri/unity-il2cpp e2e refreshed;
  commit `27a0d6f` on `feat/protection-cycle11`.

### 2026-12-16 - Protection R&D cycle 12 (branch feat/protection-cycle12)
- CLI shell completions (`nrea completions bash|zsh|fish|powershell`, 5 integration tests,
  `docs/cli-reference.md`); developer/CI packaging (`Dockerfile`, `.dockerignore`,
  `.pre-commit-hooks.yaml`, read-only bash/PowerShell hooks, optional GitHub Action SARIF support,
  `docs/ci-integration.md`; Docker image/SARIF upload NOT TESTED locally); docs index/FAQ/leaderboard
  and `docs/SUBMISSION.md` write-up; AI Shield offline/tool-assisted evaluation mode
  (`scripts/evaluate-offline.py`, 8 tests, `docs/tool-assisted-evaluation.md`); large-build
  performance benchmark (`scripts/large-build-benchmark.ps1`, 64 MiB/873-file synthetic tree:
  scan 2,714.582 ms, protect 4,859.616 ms, verify 83.987 ms; `docs/large-build-benchmark.md`).
- `verify-all.ps1`: 41 steps, 40 passed, 0 failed, 1 opt-in e2e skip; schema checked=112 failed=0;
  secret scan clean; commit `7c574f8` on `feat/protection-cycle12`.

### 2026-12-16 - v0.8.0 released
- v0.8.0 tag `31ec4b2` (cycles 11-12) published: release workflow 49888689753 green; live assets +
  SHA-256 verified with `scripts/verify-release.ps1` (Windows smoke `nrea 0.8.0`); CI 49888217361
  and secret-scan 49888217179 green; hashes in `docs/release-verification.md`.

### 2026-12-16 - Protection R&D cycle 13 (branch feat/protection-cycle13)
- Regression benchmark suite expanded to 15 scenarios / 41 variants / 375 measured functional runs
  with `web-shield` (fixture-release/clean-control/single-bundle) and `secure-architecture`
  (insecure/secure) scenarios; partial `-Scenario` runs remain non-destructive.
- CLI policy presets `nrea init --preset game|app|agent|strict` + `--list-presets` (6 integration
  tests + core unit tests); Java reconstruction artifact hygiene tests (18 tests total, R9-4
  residual disclosure); security review round 11 (`docs/security-review-round11.md`, one Medium
  R11-1 + four Low R11-2..R11-5 fixed: .NET unexpected unreadable fail-closed, offline evaluator
  bounded no-link traversal, pre-commit LF pin, large-build probe assertion, planner Web rules/
  `tauri` help); verify-all 41 steps 40 pass 1 skip; schema 112/0; secret scan clean; SDK verifier
  matrix PASS (JS 18 pass/1 skip, .NET demo 6, .NET self-test 20 pass/1 skip, Java 19, Python 16,
  cross-check 3/3).

### 2026-12-16 - Protection R&D cycle 14 (branch feat/protection-cycle14)
- Real Unity `6000.6.11f1` IL2CPP Release build validation of the metadata adapter: real
  `global-metadata.dat` (2,168,570 B) reports metadata version 108 (unsupported) -> fail-closed
  `NREA-IL2CPP-004` high, no real metadata parsed; layout 244 entries, backup folder/PDB/159
  generated sources -> `NREA-IL2CPP-005` high (2 high findings, exit 1). Evidence
  `benchmarks/raw/unity-il2cpp-real/`, script `scripts/unity-il2cpp-real-e2e.ps1`.
- Synthetic offline/tool-assisted evaluation demo (`benchmarks/raw/offline-eval-demo/`,
  `benchmarks/tasks/offline-eval-demo-answers.json`): 1/3 tasks, 7/12 cases, failure classes
  none/wrong_answer/parse_error, provider offline, $0.0, deterministic, 0 path-hygiene hits.
- Security review round 12 (`docs/security-review-round12.md`): R12-1 Medium + R12-2..R12-4 Low
  + R11-4 residual fixed; .NET self-test 21 pass/1 skip, offline eval 9 tests; verify-all PASS;
  schema 112/0; SDK matrix PASS.

### 2026-12-16 - Protection R&D cycle 15 (branch feat/protection-cycle15)
- Bounded deterministic parallel per-file scanning in `nrea-scan` (max 8 scoped workers,
  index-addressed deterministic folding, panic containment; 3 new tests, nrea-scan 72 tests).
  Large-build benchmark 64 MiB/873 files: fresh pre-change scan median 2,249.202 ms -> 1,778.275 ms
  (-20.9%), protect 4,072.125 -> 3,520.289 ms (-13.6%), verify noise; sampled peak memory
  11,212/12,436/8,716 KiB; noisy single-machine caveats documented.
- Real Unity `6000.6.11f1` AssetBundle validation (initial): 3 bundles format 8, flags `0x243`,
  LZ4HC blocks-info -> adapter reported header facts only partial (upgraded in cycle 17).
- Security review round 13 (`docs/security-review-round13.md`): no High/Medium/Critical; R13-1..R13-5
  fixed (path-redacted .NET issues, offline demo raw/entry_errors, Unity e2e temp package/cleanup/
  UNC-email hygiene, docs drift); offline eval 10 tests; verify-all PASS; schema 112/0; SDK PASS.

### 2026-12-16 - Protection R&D cycle 16 (branch feat/protection-cycle16)
- Optional project CLI config `nrea.config.json` / global `--config <PATH>`: `schema_version`
  `1.0`, `profile` (`audit|standard|hardened`), `policy` (relative to config file dir), `fail_on`;
  CLI precedence; fail-closed validation (regular UTF-8 <= 64 KiB, unknown fields rejected);
  4 unit + 4 integration tests; `schemas/config.schema.json`; docs/cli-reference.
- Security review round 14 (`docs/security-review-round14.md`): no High/Medium/Critical; R14-1..R14-6
  fixed (doc/raw alignment, Unity e2e dynamic status/assertions/async drain/cleanup, parallel scan
  fallible spawn fallback, .NET POSIX path redaction self-test 22 pass/1 skip, offline eval 11 tests,
  docs drift); verify-all PASS; schema 112/0; SDK matrix PASS at 2026-12-16T20:40:46Z.

### 2026-12-16 - Protection R&D cycle 17 (branch feat/protection-cycle17)
- Bounded pure-JS LZ4/LZ4HC blocks-info decompression in `integrations/unity/scan-unityfs.mjs`
  (output capped at declared uncompressed size/`maxBlocksInfoBytes`; malformed -> partial
  `blocks-info-decompression-failed`; LZMA/LZHAM/encrypted remain partial; data blocks never
  read/decompressed/decrypted). Real Unity 6 `unity_version: "5.x.x"` falls back to numeric
  `unity_revision` for archive-flag semantics; `NREA-UNITYFS-001` wording updated.
- Real Unity `6000.6.11f1` AssetBundle bundles now parsed completely: 3/3 complete, block counts
  1/1/5, 2 nodes each (`BuildPlayer-Demo.sharedAssets`, `BuildPlayer-Demo`), 3 `NREA-UNITYFS-001`
  medium findings, exit 0; adapter tests 20 + fixture tests 7; synthetic LZ4 placeholders partial.

### 2026-12-16 - Protection R&D cycle 18 (branch feat/protection-cycle18)
- Automated local docs link/anchor checker `scripts/check-docs-links.py` (stdlib only) scanning
  README/CONTRIBUTING/SECURITY and `docs/**/*.md`; relative file links and GitHub-style
  heading/HTML anchors checked; external URLs and code blocks skipped; broken links exit 1.
  Integrated as a mandatory step in `scripts/verify-all.ps1` and `scripts/verify-all.sh` (harness
  now 42 steps when e2e is skipped); `docs/testing.md` updated; `docs/index.md` links security
  review rounds 11-16; current check 413 local links / 22 anchors / 0 broken.
- Security review round 16 (`docs/security-review-round16.md`): no High/Medium/Critical; R15-1..R15-4
  verified fixed; R16-1 Low doc/evidence drift fixed in cycle 18 (0.8.0 reference, punctuation,
  evidence regenerated on cycle 18).

### 2026-12-16 - Protection R&D cycle 19 (branch feat/protection-cycle19)
- Global `--no-config` opt-out for `./nrea.config.json` auto-discovery (conflicts with explicit
  `--config` as usage error; config integration tests now 6 + 4 unit; docs/cli-reference and
  README trust-boundary guidance updated).
- Security review round 17 (`docs/security-review-round17.md`): no High/Medium; R17-1..R17-3 Low
  fixed (link checker confines targets to repo root/rejects UNC and resolution errors; linear
  inline-code stripping + slug input cap; hardcoded commit counts removed from SUBMISSION/
  leaderboard in favor of evidence snapshot; docs/testing and docs/index updated).

### 2026-12-16 - Protection R&D cycle 20 (branch feat/protection-cycle20)
- `unity-assetbundle` adapter-scan scenario added to `scripts/regression-benchmarks.ps1`
  (`fixture-release`, `single-uncompressed`, `single-lz4-placeholder`); full suite raw
  evidence/dashboard regenerated: 16 scenarios / 44 variants / 405 measured functional runs
  passed (43 measured + 1 NOT MEASURED `python/protected`); new variants 6/6 checks and 10/10
  runs each (findings 7 / 1 medium / 1 info).
- Security review round 18 (`docs/security-review-round18.md`): no High/Medium; R18-1..R18-3 Low
  fixed (NUL-byte targets rejected in docs-link checker, split/nested `--config`/`--no-config`
  conflict enforced with tests, bounded Markdown link text normalization in slugify).

### 2026-12-17 - Protection R&D cycle 55 (branch feat/protection-cycle55)
- Protect/harden report schemas reject unknown extra fields at root/tool/action-or-change/findings
  levels with negative self-checks; all committed reports still validate (`checked=174 failed=0`).
- Security review round 52 (`docs/security-review-round52.md`): no High/Medium; R52-1 shared
  classifier, R52-2 harden manifest wording, R52-3 provenance-verify/provenance negative checks
  fixed; docs index round 52.

### 2026-12-17 - Protection R&D cycle 54 (branch feat/protection-cycle54)
- Added `schemas/provenance-verify.schema.json`; validate-schemas validates 3 committed
  `verify-provenance.json` reports (checked=174 failed=0); docs updated.
- Security review round 51 (`docs/security-review-round51.md`): no High/Medium; R51-1 matcher
  self-check, R51-2 provenance schema/negative checks, R51-3 protection-audit wording fixed; docs
  index round 51.

### 2026-12-17 - Protection R&D cycle 53 (branch feat/protection-cycle53)
- Wired `schemas/provenance.schema.json` into validate-schemas for committed provenance envelope
  reports (6 additional; checked=171 failed=0); docs updated.
- Security review round 50 (`docs/security-review-round50.md`): no High/Medium; R50-1
  protection-audit field list split and R50-2 protect path patterns/self-check fixed; docs index
  round 50.

### 2026-12-17 - Protection R&D cycle 52 (branch feat/protection-cycle52)
- Added `schemas/protect.schema.json`; validate-schemas validates 39 committed `protect*.json`
  reports (checked=165 failed=0) with path self-check; docs updated.
- Security review round 49 (`docs/security-review-round49.md`): no High/Medium; R49-1 independent
  harden path-field checks and R49-2 README/test assertions fixed; docs index round 49.

### 2026-12-17 - Protection R&D cycle 51 (branch feat/protection-cycle51)
- `validate-schemas.py` path self-check extended to `harden.schema.json` (targets/changes paths);
  expected `checked=126 failed=0`.
- Security review round 48 (`docs/security-review-round48.md`): no High/Medium; R48-1 self-check,
  R48-2 historical raw dry-run snapshot annotation, R48-3 HTML/JSON wording regression assertions;
  docs index round 48.

### 2026-12-17 - Protection R&D cycle 50 (branch feat/protection-cycle50)
- Added `schemas/harden.schema.json` with canonical path patterns; validate-schemas validates
  committed `harden-*.json`/`nrea-harden.json` reports (checked=126 failed=0); F13/docs updated.
- Security review round 47 (`docs/security-review-round47.md`): no High/Medium; R47-1 dry-run
  wording completed in HTML/harden CLI/tests/docs; docs index round 47.

### 2026-12-17 - Protection R&D cycle 49 (branch feat/protection-cycle49)
- Protect dry-run CLI wording aligned with report: zero output/archive writes + optional external
  adapters may use OS temp files; integration test and docs updated.
- Security review round 46 (`docs/security-review-round46.md`): no High/Medium; R46-1
  release-candidate cycle history includes cycles 48-49; docs index round 46.

### 2026-12-17 - Protection R&D cycle 48 (branch feat/protection-cycle48)
- Security review round 45 (`docs/security-review-round45.md`): no High/Medium/Low new findings;
  R44-1 verified fixed; docs index round 45.

### 2026-12-17 - Protection R&D cycle 47 (branch feat/protection-cycle47)
- Refactored Syft stdout handling into `syft_output_result` with unit test covering valid
  supported+summary mapping and invalid unknown+none mapping.
- Security review round 44 (`docs/security-review-round44.md`): no High/Medium; R44-1
  release-candidate cycle history updated with cycles 46-47; docs index round 44.

### 2026-12-17 - Protection R&D cycle 46 (branch feat/protection-cycle46)
- Schema canonical path patterns reject reserved device names with spaces before extension
  (`con .txt`, `COM1 .txt`); validate-schemas self-check expanded; external_sbom docs aligned;
  external adapter disabled test asserts no sbom.
- Security review round 43 (`docs/security-review-round43.md`): no High/Medium; R43-1..R43-2 Low
  fixed; docs index round 43.

### 2026-12-17 - Protection R&D cycle 45 (branch feat/protection-cycle45)
- Scan reports include optional `external_sbom` summary (`tool`, `spec_version`, `component_count`)
  when Syft validates CycloneDX; omitted when absent/invalid; HTML renders escaped summary; schema
  and tests; SBOM not embedded.
- Security review round 42 (`docs/security-review-round42.md`): no High/Medium; R42-1
  release-candidate Syft wording/cycle history and R42-2 canonical schema path patterns +
  validate-schemas path self-check fixed; docs index round 42.

### 2026-12-17 - Protection R&D cycle 44 (branch feat/protection-cycle44)
- Asset manifest verification rejects non-canonical relative asset paths (interior `.`/empty
  segments, trailing slash, backslash aliases) and normalized duplicate asset paths as
  `manifest_invalid`; unit tests.
- Security review round 41 (`docs/security-review-round41.md`): no High/Medium; R41-1 Syft
  specVersion dotted numeric validation + malformed tests, R41-2 Syft summary wording updated;
  docs index round 41.

### 2026-12-17 - Protection R&D cycle 43 (branch feat/protection-cycle43)
- Syft adapter strictly validates CycloneDX JSON (duplicate keys rejected, bomFormat/specVersion
  checked, components array of objects capped at 20,000) and reports component count/spec in the
  capability detail; invalid output is UNKNOWN; unit tests.
- Security review round 40 (`docs/security-review-round40.md`): no High/Medium; R40-1 Java/Python
  C1 tests made discriminating, R40-2 residual macOS/supply-chain docs updated; docs index round
  40.

### 2026-12-17 - Protection R&D cycle 42 (branch feat/protection-cycle42)
- `macos-smoke` runs full `cargo test --workspace` with canonical `TMPDIR` and cross-compiles the
  x86_64 release binary with `lipo -archs == x86_64` assertion; CI run `49988798017` passed.
- Release workflow cross-builds/asserts macOS x86_64 before and after packaging; SDK verifiers
  reject C1 controls (U+0080-U+009F); docs aligned for macOS status and supply-chain inventory.
- Security review round 39 (`docs/security-review-round39.md`): R39-1 Medium + R39-2..R39-3 Low
  fixed; docs index round 39.

### 2026-12-17 - Protection R&D cycle 41 (branch feat/protection-cycle41)
- Added CI `macos-smoke` job (macos-latest, arm64): release build, doctor, scan, keygen, protect
  and signed verify. GitHub Actions run `49986917131` passed on macOS 26.7.3 arm64 with Rust
  1.100.1; `docs/macos-verification.md` records MEASURED output and limitations (published x86_64
  binary and full macOS cargo test suite not measured).
- Updated support matrix, roadmap, release-candidate macOS status and stale SDK/provenance counts.

### 2026-12-17 - Protection R&D cycle 40 (branch feat/protection-cycle40)
- Shared manifest semantic validation rejects unsafe and non-canonical paths (interior `./`,
  repeated separators, trailing slash, Windows backslash) in verify (`manifest_invalid`) and
  attest (pre-sign error); single-alias integration tests.
- Closed test-precision residuals: BOM+malformed source-map severity/evidence, gitleaks
  duplicate-key error detail, PCK map severity/evidence, `//` alias and unsafe-path attest tests.
- Security review round 38 (`docs/security-review-round38.md`): no High/Medium; R38-1 docs
  classification precision and R38-2 canonical paths fixed; docs index round 38.

### 2026-12-17 - Protection R&D cycle 39 (branch feat/protection-cycle39)
- Shared manifest semantic validator detects normalized-path duplicate entries (`./`/`//`
  aliases) for verify and attest; integration test covers alias duplicate.
- Checked u64 totals for manifest and asset manifests; overflow rejected as manifest_invalid;
  integration and asset tests cover overflow.
- JS/.NET/Java/Python SDK verifiers reject mismatched file_count/total_bytes like nrea verify;
  SDK tests/demo/docs refreshed; verifier-sdk-tests.ps1 precedence fix; JS verifier test added to
  default verify-all (44 steps: 43 pass, 1 opt-in e2e skip).
- Security review round 37 (`docs/security-review-round37.md`): no High/Medium; R37-1..R37-3 Low
  fixed (SDK parity/evidence, checked totals, test/docs precision; docs index round 37).

### 2026-12-17 - Protection R&D cycle 38 (branch feat/protection-cycle38)
- Shared manifest semantic validator used by verify and attest (schema_version, algorithm,
  duplicate paths, file_count/total_bytes consistency); integration test covers tampered
  file_count.
- Security review round 36 (`docs/security-review-round36.md`): no High/Medium; R36-1 Low fixed
  (envelope invalid-UTF-8, duplicate asset path, extended asset parent-junction cases, repeated
  no-provenance assertions and docs precision; docs index round 36).

### 2026-12-17 - Protection R&D cycle 37 (branch feat/protection-cycle37)
- `nrea attest` validates manifest schema_version/algorithm/duplicate file paths before creating
  provenance; integration test covers duplicate paths, unsupported schema_version/algorithm and
  no provenance output on failure.
- Security review round 35 (`docs/security-review-round35.md`): no High/Medium; R35-1..R35-2 Low
  fixed (attest manifest validation; asset manifest/signature/stream-header strict-JSON tests,
  BOM map severity/evidence assertions; docs index round 35).

### 2026-12-17 - Protection R&D cycle 36 (branch feat/protection-cycle36)
- Manifest verification rejects duplicate file paths in `manifest.files` fail-closed
  (`manifest_invalid`) with integration test; CLI reference adds provenance attestation/verify
  options section (including opt-in `--provenance` gating and duplicate-path rejection).
- Security review round 34 (`docs/security-review-round34.md`): R34-1/R34-2 Medium fixed (Godot
  PCK and directory BOM/duplicate/malformed JSON-like maps flagged fail-closed), R34-3 Low fixed
  (asset stream/plain inputs reject ancestor symlink/reparse), R34-4 Low fixed (docs/test
  precision, gitleaks invalid-UTF-8 and asset parent-junction tests; docs index round 34).

### 2026-12-17 - Protection R&D cycle 35 (branch feat/protection-cycle35)
- Godot PCK source-map JSON detection uses `parse_unique_json` with unit regression test.
- Security review round 33 (`docs/security-review-round33.md`): R33-1 Medium fixed (duplicate-key
  or unparseable JSON-like `.map` files flagged fail-closed; integration tests), R33-2 Low fixed
  (asset manifest/signature/key/keyring/envelope readers reject ancestor symlink/reparse points),
  R33-3 Low fixed (docs/test precision, invalid-UTF-8 manifest/signature/provenance/public-key
  tests, nested duplicate manifest and asset key/envelope tests; docs index round 33).

### 2026-12-17 - Protection R&D cycle 34 (branch feat/protection-cycle34)
- Extended strict UTF-8/duplicate-key JSON handling to asset manifest/signature/key/envelope/
  stream-header loaders, gitleaks reports and source-map JSON detection; added helper tests and
  gitleaks duplicate-key regression test.
- Security review round 32 (`docs/security-review-round32.md`): no High/Medium; R32-1..R32-2 Low
  fixed (integrity key/metadata readers reject ancestor symlink/reparse points; strict JSON
  regression tests for manifest/signature/provenance/key; docs index round 32).

### 2026-12-17 - Protection R&D cycle 33 (branch feat/protection-cycle33)
- Hardened manifest, signature, provenance and Ed25519 key JSON loaders with strict UTF-8 and
  duplicate-key rejection via `nrea_core::json::parse_unique_json`.
- Security review round 31 (`docs/security-review-round31.md`): no High/Medium; R31-1..R31-3 Low
  fixed (all existing config/policy path components reject symlink/reparse with opened-handle
  metadata re-check; `nrea plan` scan-report duplicate keys rejected; config pre-open regular-file
  check + metadata error propagation; docs index round 31).

### 2026-12-17 - Protection R&D cycle 32 (branch feat/protection-cycle32)
- Config and policy loaders reject symlink/reparse-point files (auto-discovered/explicit config,
  policy regular file); integration test creates symlinks where supported; CLI reference updated.
- Security review round 30 (`docs/security-review-round30.md`): no High/Medium; R30-1..R30-2 Low
  fixed (duplicate JSON keys rejected at any depth via `nrea-core::json::parse_unique_json` for
  policy/config/CLI/AI task loaders; schema drift test strengthened for types/enums/const/exact
  suffix pattern; docs index round 30).

### 2026-12-17 - Protection R&D cycle 31 (branch feat/protection-cycle31)
- Added automated policy schema/loader drift test in `nrea-core` (field names, required fields,
  `additionalProperties: false`, limit bounds, metadata prefix const, suffix control/ECMA pattern).
- Security review round 29 (`docs/security-review-round29.md`): no High/Medium; R29-1..R29-2 Low
  fixed (explicit null sections rejected; partial sections merge missing fields from declared
  profile defaults; core + CLI tests; docs index round 29).

### 2026-12-17 - Protection R&D cycle 30 (branch feat/protection-cycle30)
- Strict UTF-8 JSON loading: policy files, CLI JSON inputs and AI task files reject invalid UTF-8
  bytes instead of lossy replacement; core unit + CLI integration tests for invalid-UTF-8 policy
  and baseline; CLI reference notes UTF-8 requirement.
- Security review round 28 (`docs/security-review-round28.md`): no High/Medium; R28-1..R28-2 Low
  fixed (suffix pattern C0/C1/DEL controls + `[\s\S]` ECMA parity, fractional-number docs;
  omitted policy sections inherit declared profile defaults with core + CLI tests; docs index
  round 28).

### 2026-12-17 - Protection R&D cycle 29 (branch feat/protection-cycle29)
- Added CLI integration test combining policy `scan.ignore_globs` with `--baseline` on the native
  audit fixture (embedded count corrected, stale pre-ignore count absent) and unit test for the
  gitleaks exit-code-0 contained-count branch.
- Security review round 27 (`docs/security-review-round27.md`): no High/Medium; R27-1 Low fixed
  (schema/loader parity: top-level required fields, limit ceilings, prefix const, suffix pattern;
  loader tests; CLI reference; docs index round 27).

### 2026-12-17 - Protection R&D cycle 28 (branch feat/protection-cycle28)
- Policy files reject unknown fields fail-closed at top level and nested `limits`/`scan`/
  `protect`/`assets`/`architecture`/`verification` sections via serde `deny_unknown_fields`;
  `schemas/policy.schema.json` now lists full nested properties with `additionalProperties: false`;
  core unit test + CLI integration test (exit 2); CLI reference documents validation.
- Security review round 26 (`docs/security-review-round26.md`): no new Low/Medium/High/Critical
  findings; R25-1 and docs-link non-regular hardening verified fixed; docs index round 26.

### 2026-12-16 - Protection R&D cycle 27 (branch feat/protection-cycle27)
- Docs-link checker fails closed on non-regular listed documentation paths (`not a regular file`)
  with a regression test; FAQ adds incremental-baseline adoption guidance and trusted-baseline
  caveats.
- Security review round 25 (`docs/security-review-round25.md`): no High/Medium; R25-1 Low fixed
  (embedded capability counts replaced by parsing the detail count, robust when `scan.ignore_globs`
  pre-filtered native/gitleaks findings; unit test for pre-filtered counts; docs index round 25).

### 2026-12-16 - Protection R&D cycle 26 (branch feat/protection-cycle26)
- Refined baseline capability details: `native-binary-metadata` and `external-gitleaks` embedded
  finding counts are replaced with post-baseline counts plus suppression counts; other
  finding-count capabilities keep the appended global note; unit test covers precise replacements.
- CI incremental baseline smoke test also runs `nrea ai scan --baseline` with tasks on
  `fixtures/generic-release` and asserts 0 findings, 8/8 exposed markers, and marker-aware
  recommendation; docs/testing mapping/test layout updated.
- Security review round 24 (`docs/security-review-round24.md`): no High/Medium; R24-1 Low fixed
  (review-round counts, untagged cycle range, and scan-vs-AI baseline wiring in roadmap/changelog/
  build-log; docs index round 24).

### 2026-12-16 - Protection R&D cycle 25 (branch feat/protection-cycle25)
- Refreshed `docs/roadmap.md` to current verified state: incremental baselines, CI docs/baseline
  checks, adapters and verifiers, regression suite 16/44/405, 23 security review rounds, v0.8.0
  release status, and current research gaps.
- Security review round 23 (`docs/security-review-round23.md`): no High/Medium; R23-1..R23-3 Low
  fixed (AI HTML title em dash without U+FFFD; marker-aware AI recommendation after baseline
  suppression with task-based integration test; docs-link checker Path.stat/stat.S_ISREG
  fail-closed with Path.stat ENOENT/EACCES mocks; docs index round 23).

### 2026-12-16 - Protection R&D cycle 24 (branch feat/protection-cycle24)
- Extended incremental baselines to `nrea ai scan --baseline <REPORT.json>`: filters findings by
  stable id, recomputes AI summary counts and recommendations via shared
  `nrea-benchmark::ai_scan_summary`/`ai_scan_recommendations`, keeps task-derived logic-marker
  counts, filters `--html` dashboard scans with the same baseline, and records the suppressed
  count in limitations; integration test covers suppression, recomputation and new-finding gate.
- Security review round 22 (`docs/security-review-round22.md`): no High/Medium; R22-1..R22-3 Low
  fixed (baseline annotates all capability details mentioning findings; docs-link checker reports
  `cannot stat file`/`cannot stat target` on OSError with 7 tests; docs/testing CI mapping and
  checklist corrected; docs index round 22).

### 2026-12-16 - Protection R&D cycle 23 (branch feat/protection-cycle23)
- CI workflow integration: `.github/workflows/ci.yml` `schemas-and-secrets` now runs
  `scripts/check-docs-links.py` and `scripts/test_check_docs_links.py`; `rust` adds an
  incremental baseline smoke test (`--baseline` suppresses all known findings on
  `fixtures/generic-release`); docs/testing CI mapping updated.
- Security review round 21 (`docs/security-review-round21.md`): no High/Medium; R21-1..R21-2 Low
  fixed (baseline updates `exposure-scan` capability detail to remaining/suppressed counts with
  unit + integration JSON/HTML assertions; Unicode-safe HTML anchor scanning without whole-line
  lowercasing, 6 checker tests; docs index round 21).

### 2026-12-16 - Protection R&D cycle 22 (branch feat/protection-cycle22)
- Added incremental scan baselines: `nrea scan --baseline <REPORT.json>` matches findings by
  stable id (one baseline occurrence per suppressed finding), recomputes summary, records
  suppressed count and basename in completeness notes, gates only on new findings for
  JSON/SARIF/HTML, and fails closed on unsupported schema/missing file; 3 unit + 2 integration
  tests; wired through GitHub Action `baseline` input, pre-commit `--baseline`/
  `NREA_PRECOMMIT_BASELINE`, completions and docs.
- Security review round 20 (`docs/security-review-round20.md`): no High/Medium; R20-1..R20-2 Low
  fixed (case-insensitive `<A>`/multi-attribute anchor scanning, early exit for unclosed Markdown
  brackets, hostile-line scanner tests; optional-test prose in docs/testing; docs index round 20).

### 2026-12-16 - Protection R&D cycle 21 (branch feat/protection-cycle21)
- `scripts/check-docs-links.py` refactored to expose `check_files(files, root)`; added
  `scripts/test_check_docs_links.py` (4 stdlib unittest tests: valid links/anchors/code skipping,
  missing/escape/UNC/NUL targets, Markdown link/image slug normalization + linear hostile-line
  handling, external-anchor no-read) and integrated into verify-all.ps1/verify-all.sh (43 steps:
  42 pass, 1 opt-in e2e skip); docs/testing updated.
- Security review round 19 (`docs/security-review-round19.md`): no High/Medium; R19-1..R19-3 Low
  fixed (linear link/HTML/slug scanners, trust-doc clarification, TASKS/T26/count/17.64 s wording
  drift; docs index round 19).

## Current submission status
- Code, tests, fixtures, raw evidence, dashboards, docs, release binaries/tag: ready.
- Pending: human-narrated demo video, final HackerSquad submission (human benchmark sessions NOT MEASURED).

'.### 2026-12-17 - v0.9.0 released

- v0.9.0 tag `ffe178a` (cycles 13-55 plus AgentRun PRs #2-#35 integration batch) published:
  release workflow 50057537514 green; live assets + SHA-256 verified with
  `scripts/verify-release.ps1` (Windows smoke `nrea 0.9.0`); CI 50053869816 and secret-scan
  50053869847 green; verify-all 49 steps 48 pass 1 skip; schema 174/0; docs links 563/65/0;
  evidence refreshed 13:01 UTC (155 sessions, 44,789,753 in / 10,311,064 out).

### 2026-12-19 - v1.2.0 launch branch

- Expanded `nrea-vm` with i64 ops, scratch memory, and multi-function frames; `protect --vm`
  now strips ELF/PE/Mach-O debug metadata where safe and writes a signed integrity manifest.
  This is not native lifting.
- MEASURED VM resistance on `nrea 1.2.0`: 100/100 unique opcode maps, 0.00% fixed-opcode
  predictability, entropy min 7.9983 / mean 7.9986 / max 7.9989 bits/byte, 0 plaintext leaks,
  100% 1-byte tamper rejection. See `benchmarks/vm-resistance.md`.
- Blind LLM RE packet is at `benchmarks/llm-re-benchmark/attacker_packet/`.
- CI secret scan now checks the working tree, `HEAD`, and `origin/main..HEAD`.
- OpenCode/Fireworks Nexus was not available in this cloud VM.

### 2026-12-20 - Blind LLM RE evaluation scored

- Saved the exact blind submission at
  `benchmarks/llm-re-benchmark/submissions/blind-eval-2026-12-20.json`.
- `scripts/score_llm_re.py` now accepts any functionally valid passing input,
  reports per-tier averages, and labels a real submission MEASURED.
- MEASURED static recovery: tier0 70.00%, tier1 70.00%, tier2 0.00%, overall
  46.67%. Predicate exact-match stayed 0% on paraphrases. Runtime/dynamic
  extraction remains a separate threat model.
- OpenCode/Fireworks Nexus was not available in this cloud VM.
