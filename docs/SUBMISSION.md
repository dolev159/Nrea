# NREA — HackerSquad / Fireworks Ultra-fast Buildathon submission write-up

> Historical draft. The version claims below describe the v1.1.0 submission window. The latest published stable release is [`v2.0.0`](https://github.com/dolev159/Nrea/releases/tag/v2.0.0). Current competition materials are in [`docs/competition/SUBMISSION.md`](competition/SUBMISSION.md). This campaign did not submit an entry.

Submission status: **NOT SUBMITTED** to HackerSquad yet. This document is the complete draft
submission write-up grounded in committed repository evidence; the remaining owner actions (demo
video, private Nexus screenshots, final HackerSquad form submission) are tracked in
[`docs/SUBMISSION-CHECKLIST.md`](SUBMISSION-CHECKLIST.md).

- **Project:** NREA — Protect. Verify. Prove.
- **Repository (public, MIT):** https://github.com/dolev159/Nrea
- **Latest published release:** [v1.1.0](https://github.com/dolev159/Nrea/releases/tag/v1.1.0)
  (2026-12-19), tag commit `8f6ed05b8d002ab74c8db764c3d0602d5e77ad8a`.
  The [CI](https://github.com/dolev159/Nrea/actions/runs/50495242059),
  [secret scan](https://github.com/dolev159/Nrea/actions/runs/50495242109),
  [dogfood](https://github.com/dolev159/Nrea/actions/runs/50495242143) and
  [release workflow](https://github.com/dolev159/Nrea/actions/runs/50495242110) runs on the tag succeeded.
- **Download check (MEASURED, 2026-12-19, Windows):** `scripts/verify-release.ps1 -Version v1.1.0`
  downloaded the three binaries, all SHA-256 checksums matched, and the Windows smoke test passed
  (version, doctor, scan). The attached release metadata/provenance signature was **not checked** in
  that run, and the Linux and macOS binaries were not executed.
- **Previous stable release:** [v1.0.0](https://github.com/dolev159/Nrea/releases/tag/v1.0.0)
  (`085475877578`; CI 50296989992, secret scan 50296990054, release 50296989901). The older Windows
  smoke and hashes in [`release-verification.md`](release-verification.md#historical-verification-v090)
  are for v0.9.0.
- **Track:** Indie
- **Coding agent / model option:** OpenCode 1.19.6 + Fireworks Nexus Auto
  (`nexus-fireworks/auto`), routed by Nexus CLI 0.12.8.
- **Build window:** Dec 14–20, 2026. **Submission deadline:** Mon Dec 21, 2026, 04:59 UTC.
- **Evidence date:** 2026-12-19 (UTC); session evidence generated 2026-12-19 16:22 UTC by
  `python tools/evidence.py`. Demo re-run on 2026-12-19 with `nrea 1.1.0` built from `main`
  (`01fce3f`; the only code change after the v1.1.0 tag is a README image script).

---

## 1. Project overview

### Intended user

Developers, small studios and game teams who ship client-side software or games — especially
teams using .NET, JavaScript/TypeScript, Unity, Java/JAR, native binaries, Electron, Unreal, Godot,
Tauri, Android, iOS, Python or web bundles — and who want an evidence-based answer about what
their release artifact accidentally exposes before it reaches users. It is also for security-minded
maintainers who need reproducible, local-first verification of a release package.

### Problem

Shipping a release is not just shipping the source repository. Build outputs routinely include
debug symbols (PDB, DWARF, symtabs), source maps with embedded sources, development configuration,
internal design notes, loose proprietary assets, debug-enabled manifests, class/DEX debug metadata
or client-side pricing/licensing logic. Modern AI assistants can inspect a release in seconds, so
"is it obfuscated?" is the wrong question. Teams need to know:

1. What is actually exposed in the release package?
2. What can be removed or staged safely without editing the original?
3. Can the runtime code be hardened with established tools while keeping the app working?
4. Can the result be verified, signed, tamper-checked and **measured** — including what an AI model
   can still reconstruct?

Most existing tooling either only scans source, only obfuscates binaries, or makes unverifiable
protection claims. NREA deliberately does not promise an unbreakable wall: client-side code stays
observable, and server-side authority remains the real boundary.

### Approach

NREA is an open-source, local-first Rust CLI and workspace built around a four-step workflow:
**DISCOVER → PROTECT → VERIFY → PROVE**.

- **Discover:** bounded, deterministic traversal of the actual release directory with policy
  profiles (`audit`, `standard`, `hardened`, `custom`), severity findings, remediation guidance and
  sensitive-asset classification.
- **Protect:** a separate staged copy (the original is never edited) with `--dry-run` no output/archive writes
  planning, removal/private archiving of non-runtime exposure, an explicit action log, deterministic
  SHA-256 manifest, optional Ed25519 signing, plus an explicit `nrea harden` command for verified
  executable-code transformation adapters.
- **Verify:** integrity and signature verification, missing/modified/unexpected tamper detection,
  signed in-toto Statement v1 / SLSA-style provenance attestations, app-side manifest verifiers and
  release-asset verification.
- **Prove:** NREA AI Shield — a deterministic information-exposure oracle, an optional real-LLM
  benchmark harness with explicit `--confirm-spend`, functional reconstruction (`function_io`)
  tasks, statistical reporting, and a runnable (but not yet measured) human evaluation harness.

Everything core runs locally with no cloud account. LLM calls are optional and require explicit
approval; NREA includes no anti-debug, anti-VM, prompt injection, analyzer disruption, DRM bypass
or kernel components.

---

## 2. What was built

Development used OpenCode with Fireworks Nexus Auto and separately disclosed non-Nexus assistance (see §3 and [AI disclosure](AI-DISCLOSURE.md)).

### Core CLI and workspace

- Rust workspace (`nrea-core`, `nrea-scan`, `nrea-integrity`, `nrea-protect`, `nrea-report`,
  `nrea-benchmark`, `nrea-cli`, plus `nrea-plan` and `nrea-assets`).
- CLI commands include `doctor`, `scan`, `protect`, `verify`, `compare`, `keygen`, `attest`,
  `harden`, `benchmark`, `plan`, `assets` (`manifest`/`verify`/`keygen`/`encrypt`/`decrypt`/`rotate`),
  `ai` (`scan`/`benchmark`/`compare`/`report`), `sbom` and `report`.
- Reports: canonical JSON, SARIF 2.1.0 and self-contained HTML dashboards (30 rendered HTML files
  under `benchmarks/results/`), with 111 schemas validated (`checked=111 failed=0` at cycle 10/11;
  `python scripts/validate-schemas.py`).
- Safety boundaries: bounded traversal, symlink/junction refusal, staging-boundary checks, process
  timeouts, fail-closed malformed-input handling, HTML escaping and schema validation.
- Integrity and provenance: deterministic SHA-256 manifest, Ed25519 signing/trusted-key
  verification, tamper detection, signed provenance attestation, and app-side manifest verifiers
  for JavaScript (Node), Java (JDK 21), Python (`cryptography`) and .NET (pluggable Ed25519
  callback; .NET 10 has no built-in Ed25519 API, so authenticity requires the callback or
  `nrea verify`).
- Asset protection: signed asset distribution metadata, chunked AES-256-GCM encryption at rest
  (1 MiB chunks, keyring decrypt up to 64 keys, chunk-to-chunk rotation, fail-closed
  tamper/truncate/reorder/splice/wrong-key; protects at rest only, not runtime extraction).
- Policy protection planner (`nrea plan`): deterministic JSON/Markdown advisory plan from scan
  report + policy + detected platform; never executes commands or rewrites artifacts.
- Secure Architecture analyzer (experimental heuristic): flags client-side pricing/licensing/secret
  logic and server-authority evidence in JS/TS, Python, Java/Kotlin, C#, Swift.

### Auditing coverage and integrations

- **Supported / verified:** generic release directories; .NET 10 release auditing, MSBuild targets
  and manifest verifier; JavaScript/TypeScript auditing, Terser/javascript-obfuscator hardening
  adapters and Node verifier; Java/JAR bounded auditing with real `javac 21` fixture and
  `javac -g:none` hardening evidence; Unity Editor package + build hook verified in a real Unity
  6000.7.0f1 batchmode build, Unity 6000.6.11f1 Mono + IL2CPP builds, Unity Mono/IL2CPP hardening
  evidence; native PE/ELF metadata auditing (MSVC/GCC fixture binaries) and synthetic Mach-O
  thin/fat fixtures; Godot PCK auditing (synthetic PCK v2 fixture); signed asset metadata and
  encryption; GitHub composite action; CycloneDX SBOM; optional Gitleaks adapter (live-tested
  8.30.1); optional project CLI config (`nrea.config.json` / `--config`, schema
  `schemas/config.schema.json`).
- **Experimental adapters (mostly synthetic fixtures only, not tested on real toolchain/editor
  output):** Electron/ASAR + fuse-state auditing, Unreal `.pak` + IoStore `.utoc`/`.ucas`, Tauri v2
  config/capabilities/frontend auditing, Android APK + DEX metadata, iOS IPA, Python `.py`/`.pyc`,
  Web Shield bundles, Secure Architecture analyzer, native PE exports/ELF `.dynsym` fixture checks.
  The Unity IL2CPP metadata and Unity AssetBundle adapters were additionally exercised on real
  Unity 6000.6.11f1 build output: real IL2CPP metadata version 108 is partially observed
  (500-byte header/41 sections, 21,515 strings, 3,538 literals/92,201 bytes, 49 images, image names;
  `partial_version=true`, `complete=false`; type/method/field/attribute tables and image type counts
  not decoded; corrupt/truncated v108 and unsupported v112 fail closed), while
  the AssetBundle adapter decompresses the bounded LZ4HC blocks-info in memory and parses all
  three real bundles completely (block counts 1/1/5, 2 nodes each; `NREA-UNITYFS-001` medium x3,
  exit 0; data blocks never decompressed/decrypted). Full-table IL2CPP metadata parsing remains
  synthetic-fixture-based; AssetBundle LZMA/LZHAM, malformed LZ4 and encrypted/unknown bundles
  remain partial/uninspected.
- **Executable-code hardening (`nrea harden`):** JavaScript Terser 5.51.4 / javascript-obfuscator
  5.12.0 and .NET Obfuscar 3.0.2 in a staged copy with private mapping archive; missing tools fail
  explicitly. Documented build-hardening recipes/evidence for Unity stripping, Unity IL2CPP, .NET
  single-file/trimmed/Native AOT, Java `-g:none` and GCC flags.
- **AI Shield:** deterministic exposure oracle; optional LLM exposure harness
  (`scripts/run-ai-benchmark.py`, explicit `--confirm-spend`); functional reconstruction
  (`function_io`) benchmarks; failure classification and exact Clopper-Pearson confidence
  intervals (`scripts/summarize-ai-runs.py`); human task pack, protocol and local runner
  (`scripts/human-benchmark.py`, 11 tests, no sessions recorded).
- **QA/release:** `scripts/verify-all.ps1` / `.sh` (41 steps, 40 passed, 0 failed, 1 opt-in e2e
  skip at cycle 12), `scripts/verify-release.ps1` / `.sh`, SHA-pinned GitHub Actions, green-CI
  release preflight, secret-scan hooks (`tools/secret_scan.py`) and ten published releases
  (v0.1.0 through v1.0.0).

### Measured results (MEASURED — first-party synthetic fixtures)

All numbers below are from [`docs/benchmark-results.md`](benchmark-results.md) (2026-12-16 UTC;
summary header nrea 0.2.0) and the linked raw JSON under `benchmarks/raw/`. Raw evidence:
40 benchmark directories; dashboards: 30 HTML files under `benchmarks/results/`.

**Release exposure and deterministic oracle (MEASURED):**

| Fixture | Files | Bytes | Findings | Oracle tasks exposed | Reduction |
|---|---|---|---|---|---|
| generic-release | 11 → 5 | 2,605 → 1,034 | 7 → 0 | 8/8 → 1/8 | 7 tasks |
| javascript-demo | 7 → 3 | 3,127 → 1,234 | 5 → 0 | 7/7 → 2/7 | 5 tasks |
| dotnet-demo | 8 → 4 | 190,208 → 175,462 | 7 → 0 | 7/7 → 2/7 | 5 tasks |
| unity-demo (Unity 6000.7.0f1) | 165 → 165 | 95,943,354 → 95,943,354 | 1 → 0 | not run | — |
| unity-demo-6000.6 (Unity 6000.6.11f1) | 153 → 153 | 96,289,672 → 96,289,672 | 1 → 0 | not run | — |

**Functional compatibility (MEASURED):** protected .NET demo self-test 5/5 (median 64 → 67 ms),
JavaScript `node app.js` 5/5 (65 → 56 ms), Unity 6000.7.0f1 player self-test 5/5 (2460 → 2458 ms)
and Unity 6000.6.11f1 5/5 (2403 → 2391 ms). Protected outputs verified OK; controlled tampering
detected in all five; provenance verification passed for the three benchmark fixtures.
`generic-release` is not executable, so its functional compatibility is NOT MEASURED.

**Re-run with nrea 1.1.0 (MEASURED, 2026-12-19, Windows, `scripts/demo.ps1`).** The table above is the
dated 2026-12-16 run. Newer scanner rules find more in the same .NET demo, so the current numbers are:

- dotnet-demo: 8 files (190,200 bytes), **9 findings** (high 3, medium 3, low 3) → protected copy
  4 files (175,462 bytes), **2 findings** remaining (both high). Self-test 24 checks PASS before and
  after; 5/5 functional runs (median 61 ms); verify OK with a valid trusted signature; provenance OK;
  a one-file change is detected (`[modified] Nrea.Demo.runtimeconfig.json`, exit 1); AI Shield
  oracle 7/7 → 2/7.
- The 2 remaining findings are `NREA-NATIVE-002`: `Nrea.Demo.dll` and `Nrea.Demo.exe` embed the
  build machine's PDB path. Staging cannot remove a path inside a compiled binary; the fix is a
  build-setting change, so NREA reports it and `protect` exits 1 on purpose.
- generic-release (re-run on nrea 1.1.0): 7 findings → 0, 11 → 5 files, oracle 8/8 → 1/8, verify OK.

**LLM exposure benchmark through Fireworks Nexus Auto (MEASURED, 3 independent runs,
temperature 0, `max_tokens=4096`, reported cost $0.14214 across 3 runs):**

- Baseline artifacts: **22/22** requested items recovered with evidence in every run.
- Protected artifacts: **19/22** correct classifications in every run; **5/5** residual runtime
  items recovered; **0/17** removed sensitive items recovered; 14/17 correct absent classifications.
- Three protected-task failures per run are reported, not hidden: two false `PRESENT`
  hallucinations and one `empty_content_reasoning_budget_exhausted` failure.
- Models observed through Nexus Auto routing: `deepseek-v4p1-flash-1214-ultrafast` (majority) and
  `glm-5p3-flash` / `glm-5p3` on a few tasks. Total reported cost across all 3 runs: **$0.14214**
  (raw answers/usage in `benchmarks/raw/<fixture>/llm-*.json`).

**Executable-code hardening and functional reconstruction (MEASURED, honest):**

| Target | Measured result |
|---|---|
| JavaScript small fixture (`nrea harden`) | Terser: `app.js` 2,093 → 976 B (−53.4%), 11/11 checks, 10/10 runs; obfuscator: 8,189 B (+291%), 11/11 checks, 10/10 runs; both verify OK |
| .NET Obfuscar | Known identifiers 24/24 → 1/24; self-test 10/10 both; `Mapping.txt` archived privately; verify OK |
| .NET deployment variants | Single-file / trimmed / Native AOT all self-test 24 checks; AOT 1,035,698 B, 35 ms, 5,464 KB peak vs baseline 190,204 B, 65 ms, 16,400 KB |
| Unity 6000.7.0f1 hardened Mono2x | Player 95,943,354 → 71,942,402 B (−25.0%), managed DLLs 118 → 54, self-test 5/5 both; stripping is not obfuscation |
| Unity 6000.6.11f1 IL2CPP | Shipping files 67,841,903 B (−29.54% vs Mono baseline), self-test 5/5 both, benchmark 5/5 both, peak memory 104,212 → 78,860 KiB |
| Native C (gcc 13.3) | 30,288 → 14,552 B (−52.0%), symbols 37 → 0, debug sections 8 → 0, tracked identifiers 7/7 → 1/7, identical functional outputs |
| Java `javac -g:none` | JAR 8,192 → 7,207 B (−12.0%), `NREA-JAR-002` debug attribute 3/3 classes → 0, self-test 17/17 both |
| JS functional reconstruction (12 cases, 16k tokens, 3 runs) | baseline 3/3 every run; Terser 3/3 every run; default obfuscator 3/3, 3/3, 2/3; strong2 2/3, 3/3, 2/3 (failures were reasoning-budget exhaustion) |
| Larger JS module (16 cases, 16k tokens, 3 runs) | baseline 4/4 every run; Terser 4/4 every run; default obfuscator 1/4 every run; strong2 0/4 every run (dominated by reasoning-budget exhaustion/timeouts) |
| Larger JS at 32,768 tokens (`docs/llm-budget-research.md`, 7 runs, $0.82763174) | baseline 4/4; default obfuscator 10/12 (2/4, 4/4, 4/4); strong2 0/12 strict (5/12 budget-exhausted; 6/7 completed wrong answers numerically/structurally correct with lowercase currency codes or `same` vs `none`; F3/F4 unresolved, 65,536 not tested) |
| .NET decompiler-assisted (ILSpy 11.3.0.10298, 11 cases, 3 runs) | protected decompiled 2/2 every run; Obfuscar-obfuscated 2/2 every run — renaming/string hiding did not stop reconstruction |
| Java source vs `javap` (14 cases, 3 runs each, 16k tokens) | source 2/3 tasks (10/14 cases), `javap` 2/3 tasks (10/14 cases), total $0.17060089; F3 budget-exhausted on both |
| Higher-budget Java sweep (32,768 tokens, 6 runs) | 18/18 tasks and 84/84 cases passed (source and `javap`), total $0.23624984; F3 6/6 (previous failures were budget-limited) |
| WASM/WAT (17 cases, 3 runs each) | JS baseline 3/3 every run; WASM `app.wat`+loader 3/3, 3/3, 2/3 (one run had arithmetic errors from WAT) |
| Multi-model / route research | `/v1/models` listed 62 IDs but explicit model calls returned HTTP 403 (key restricted to `auto`); 12 `auto` runs cost $0.48150577; **cross-model generalization NOT MEASURED** |
| Server-isolation reference demo | 28/28 tests including Ed25519 license tokens with `jti`/revocation, clock-skew/expiry, server-computed entitlements/quota, rate limiting, static check that thin client has no pricing/entitlement logic |
| Statistical AI Shield reporting | Exact Clopper-Pearson CIs; e.g. `0/12` one-sided 95% upper `0.220922`, `0/299` upper `0.009969`; required independent trials for 10%/5%/1% targets = 29/59/299 |
| Unity IL2CPP adapter real-build validation | Unity 6000.6.11f1 IL2CPP Release build: real 2,168,570-byte `global-metadata.dat` reports metadata version 108 -> partial observation (`partial_version=true`, `complete=false`, `limited_reasons=["partial-version-108"]`, `header_size=500`): 21,515 strings (14 invalid UTF-8 skipped for samples), 3,538 literals/92,201 data bytes, 49 images, 41 sections, 8 image-name samples; single-metadata scan 3 info findings exit 0 at high; build-dir scan 4 findings (1 high `NREA-IL2CPP-005` layout backup folder/PDB/159 generated sources + 3 info) exit 1; type/method/field/attribute tables and image type counts not decoded; metadata-only, no disassembly/decryption/execution |
| Unity AssetBundle adapter real-build validation | Unity 6000.6.11f1 `BuildPipeline.BuildAssetBundles` 3 real bundles (643,024 / 67,477 / 156,524 B, uncompressed/default/lz4hc): format 8, flags `0x243`, blocks-info `lz4hc` decompressed in memory; adapter parsed all 3 completely (block counts 1/1/5, 2 nodes each: `BuildPlayer-Demo.sharedAssets`, `BuildPlayer-Demo`), 3 `NREA-UNITYFS-001` medium findings, exit 0; no data-block decompression/decryption/extraction or serialized asset parsing |
| Offline/tool-assisted evaluation demo (synthetic) | Precomputed synthetic answers (`js-protect-demo`, 3 tasks/12 cases): 1/3 tasks, 7/12 cases; failure classes `none=1`, `wrong_answer=1`, `parse_error=1`; provider `offline`, cost `$0.0`, deterministic; not real LLM/provider calls or proof of protection |

**Honest interpretation:** minification and obfuscation did **not** prevent a strong reasoning
model from functionally reconstructing small synthetic logic; on the larger JS fixture they raised
analysis cost/budget failures at 16k tokens, and at 32k tokens strong2 did not semantically block
F1/F2 numeric reconstruction. Obfuscar hid identifiers/strings but decompiler-assisted
reconstruction still succeeded. These are measured limits, not protection guarantees; server-side
isolation remains the real boundary.

---

## 3. How Fireworks Nexus was used (OpenCode + Nexus Auto)

- **Coding agent:** OpenCode 1.19.6.
- **Model option:** Fireworks Nexus Auto (`nexus-fireworks/auto`), routed by Nexus CLI 0.12.8.
- **Scope of use:** product development, tests, fixtures and documentation through OpenCode with the Fireworks Nexus provider included parallel OpenCode subagent
  workstreams (Unity build integration, platform adapters, provenance, verifiers, dashboard, extra
  tests, security reviews). Nexus Auto also powered the optional paid reconstruction-resistance
  benchmarks on first-party synthetic fixtures only (explicit `--confirm-spend`).
- **Additional non-Nexus assistance:** AgentRun / OpenAI Codex prepared fixture permissions, offline benchmark inputs and measurements, validation and documentation on `agentrun/release-evidence`. Do not count this work as Nexus usage.
- **Non-Nexus setup note:** initial repository setup and project scaffolding (repo, docs,
  `tools/evidence.py`) used Claude Code (Anthropic Claude), not routed through Nexus — disclosed in
  [`docs/AI-DISCLOSURE.md`](AI-DISCLOSURE.md).

### Additional assistance for development branches

AgentRun / OpenAI Codex (GPT-6.3 Astra) provided non-Nexus engineering and validation. See the
[branch-by-branch disclosure](AI-DISCLOSURE.md). At submission, identify which changes were
included. Do not attribute this work to OpenCode or include it in Nexus usage totals.

### Current measured session, token and commit evidence

From [`docs/evidence/SESSIONS.md`](evidence/SESSIONS.md) (generated 2026-12-19 16:22 UTC by
`python tools/evidence.py`, reading OpenCode's own session store read-only):

- **Sessions:** **186**, of which **186** ran only on Fireworks Nexus (`nexus-fireworks/*`).
- **Tokens:** **60,627,869** input tokens and **12,897,172** output tokens.
- **Per-session table:** 186 session rows with start time, session ID, task title, model(s),
  replies, token counts and files changed; machine-readable copy in
  [`docs/evidence/sessions.json`](evidence/sessions.json). Full session records stay private and
  can be shared with judges on request.
- **Commits:** [`docs/evidence/COMMITS.md`](evidence/COMMITS.md) lists the commits carrying a
  `Coding-Agent:` trailer when the snapshot was generated. Read the actual agent value;
  the total number of tagged commits is not a count of Nexus sessions.
- **Task log:** [`docs/NEXUS-LOG.md`](NEXUS-LOG.md) has one per-task row per meaningful task
  mapping the task to a commit hash (see the file for the current row list).
- **Build timeline:** [`docs/nexus-build-log.md`](nexus-build-log.md) records the rules checks,
  build waves, releases and verification status.
- **LLM benchmark spend through Nexus Auto (reported in raw JSON):** $0.14214 for the 3-run
  exposure benchmark; $0.82763174 for the 7-run 32k-token JS budget research; $0.48150577 for the
  12-run multi-model/route research; $0.17060089 for Java 16k reconstruction; $0.23624984 for the
  32k Java sweep; plus small JS/.NET/WASM reconstruction runs recorded in `benchmarks/raw/`
  (details in [`docs/benchmark-results.md`](benchmark-results.md) and
  [`docs/llm-budget-research.md`](llm-budget-research.md)). Reported costs are provider-reported
  usage values, not billing statements.

> Note: some older notes (for example `docs/nexus-dashboard-note.md`) contain an earlier
> 2026-12-16 16:03 UTC snapshot (49 sessions / 8,367,967 input / 2,720,003 output). The current
> numbers are the fresh counts above from `docs/evidence/SESSIONS.md` generated 2026-12-19 16:22 UTC.

---

## 4. Working demo commands and real fixture results

Prerequisites: Rust 1.80+ (tested 1.100.0), Windows 11 or Linux/WSL2 Ubuntu 24.04. Optional tools
(Terser/javascript-obfuscator via `tools/js-hardening`, Obfuscar, gitleaks) are only needed for
their specific commands and fail explicitly if missing.

### Quick end-to-end demo (Windows PowerShell)

```powershell
powershell -ExecutionPolicy Bypass -File scripts/demo.ps1
```

The script builds `nrea`, builds the first-party .NET 10 demo, runs the baseline self-test, scans
the release, shows a no-output-write `--dry-run`, generates a throwaway Ed25519 key and protects into a
staged copy, runs the protected self-test, verifies integrity + provenance, simulates tampering
(verify exits 1), compares baseline vs protected, benchmarks 5 functional runs, runs the AI Shield
deterministic oracle and writes HTML/JSON reports to a temp workspace. Record real terminal output
from this script for the demo video.

Linux/WSL end-to-end alternative: `bash scripts/linux-e2e.sh`.

### Manual fixture demo (generic-release, no external tools)

```bash
cargo build --release -p nrea-cli
# Windows: target\release\nrea.exe ; Linux/macOS: ./target/release/nrea

nrea doctor
nrea scan fixtures/generic-release --json scan.json
nrea protect fixtures/generic-release --output ./protected --dry-run
nrea protect fixtures/generic-release --output ./protected --profile standard
nrea verify ./protected
nrea scan ./protected --json scan-protected.json
nrea compare fixtures/generic-release ./protected --json comparison.json
nrea ai benchmark fixtures/generic-release --protected ./protected \
  --tasks benchmarks/tasks/generic-release.json --json ai-comparison.json
```

Expected real results for this fixture (MEASURED; matches `docs/benchmark-results.md`, re-checked
locally on 2026-12-16 with `nrea 0.7.0`; scan, protect, verify and AI Shield counts re-checked again on
2026-12-19 with `nrea 1.1.0`; dry-run and protected scan not re-run on 1.1.0):

- Baseline scan: 11 files (2,605 bytes), **7 findings** (high 3, medium 3, low 1), exit code 1
  because findings meet the `high` policy gate.
- Dry-run: zero output/archive writes (optional external adapters may use OS temp files); output directory is not created.
- Protect: copies 5 files (1,034 bytes), removes 3, archives 3, writes manifest; findings **7 → 0**.
- Verify: **OK** (expected 5, verified 5, missing 0, modified 0, unexpected 0).
- Protected scan: 7 files, **0 findings**, exit 0.
- AI Shield deterministic oracle: baseline exposed **8/8**, protected exposed **1/8**
  (7-task reduction; residual T8 is expected runtime launcher text `bin/demo-app.txt`).

### Other reproducible commands

```powershell
# Hardening evidence (JavaScript Terser/obfuscator, .NET Obfuscar)
powershell -ExecutionPolicy Bypass -File scripts/run-harden-benchmarks.ps1

# Unity real batchmode build / hardening / IL2CPP
powershell -ExecutionPolicy Bypass -File scripts/unity-e2e.ps1
powershell -ExecutionPolicy Bypass -File scripts/unity-hardened-e2e.ps1
powershell -ExecutionPolicy Bypass -File scripts/unity-il2cpp-e2e.ps1

# All mandatory gates and schemas
powershell -ExecutionPolicy Bypass -File scripts/verify-all.ps1
python scripts/validate-schemas.py
python tools/secret_scan.py --all

# Published release asset verification
powershell -ExecutionPolicy Bypass -File scripts/verify-release.ps1 -Version v1.1.0
```

Optional paid LLM harness (costs money; requires explicit `--confirm-spend` and owner approval —
not needed for the free demo):

```bash
python scripts/run-ai-benchmark.py --provider fireworks --model auto \
  --release fixtures/js-protect-demo/release \
  --tasks benchmarks/tasks/js-protect-demo.json --confirm-spend \
  --max-tokens 16384 --out baseline.json
```

Raw benchmark evidence is in `benchmarks/raw/` (40 directories), rendered dashboards in
`benchmarks/results/` (30 HTML files), and the summary in
[`docs/benchmark-results.md`](benchmark-results.md).

---

## 5. Honest limitations (NOT MEASURED / experimental)

NREA's evidence is deliberately scoped. Do not read the results as a guarantee about arbitrary
software or other models.

- **Synthetic fixtures only:** all first-party fixtures and benchmark tasks are synthetic; no
  customer, employer or third-party software is used. Results apply to these fixtures and the
  `standard` policy, not arbitrary releases.
- **Experimental adapters:** Electron/ASAR + fuses, Unreal `.pak`/IoStore, Tauri v2, Android
  APK/DEX, iOS IPA, Python `.py`/`.pyc`, Web Shield and the Secure Architecture analyzer are tested
  on synthetic fixtures only — not on real Electron runtime, real Unreal editor/runtime, real Tauri
  build, real Gradle/aapt2, real Xcode/codesign or real Godot editor/export. Unity IL2CPP metadata
  and Unity AssetBundle adapters were run on real Unity 6000.6.11f1 build output: the real IL2CPP
  metadata version 108 is partially observed (header/sections, strings, literal sample, image names;
  type/method/field/attribute tables and image type counts not decoded; corrupt/truncated v108 and
  v112 fail closed) and
  the real AssetBundle bundles had their bounded LZ4HC blocks-info decompressed in memory and
  parsed completely (2 nodes each; data blocks never read/decompressed/decrypted; LZMA/LZHAM,
  malformed LZ4 and encrypted/unknown bundles remain partial). No decryption, decompilation,
  disassembly, signing verification or rewriting in those adapters.
- **macOS runtime partially verified:** macOS arm64 source builds pass the full
  `cargo test --workspace` suite and CLI smoke in CI (`docs/macos-verification.md`), and the release
  workflow cross-builds the x86_64 artifact with a `lipo -archs` architecture assertion. The
  [Intel build job](https://github.com/dolev159/Nrea/actions/runs/50296989901/job/155141187924)
  does not establish runtime behavior on an Intel Mac. Do not infer native installation of
  the published release assets from a source build, a checksum or older platform results.
- **Human software-understanding benchmark: NOT MEASURED.** Harness, protocol, 11 tests and task
  pack are ready (`scripts/human-benchmark.py`, `docs/human-benchmark.md`,
  `benchmarks/tasks/human-tasks.md`), but no participant sessions have been recorded and no human
  success rate is claimed.
- **Cross-model generalization: NOT MEASURED.** Explicit model calls returned HTTP 403 because the
  key is restricted to `auto`; all completed runs routed through Nexus Auto to the observed model
  route (mostly `deepseek-v4p1-flash-1214-ultrafast`, some `glm-5p3`). Results are not evidence for
  other models/routes.
- **LLM benchmark scope:** fixed budgets (4,096 tokens exposure; 16,384 / 32,768 tokens
  reconstruction; 65,536 not tested), small synthetic tasks, binary files shown only as bounded
  hex previews in the exposure benchmark, and text-only WAT proxy for WASM. Some failures were
  reasoning-budget exhaustion or timeouts, not proven semantic resistance.
- **Obfuscation/hardening is not absolute:** JS minification/obfuscation and .NET Obfuscar did not
  prevent functional reconstruction of the small synthetic tasks; build hardening reduces
  size/exposure but logic remains inspectable. Server-side isolation remains the real boundary.
- **Other unverified areas:** Unity GUI window compiled but not clicked interactively; other Unity
  versions (including declared minimum 2022.3) not independently verified; IL2CPP verified only on
  6000.6.11f1 because the module was absent on 6000.7.0f1; external tools other than gitleaks
  (syft, osv-scanner, trivy, cosign) are not installed and reported UNKNOWN/SKIPPED; binary
  rewriting/virtualization, packers, anti-debug/anti-VM, prompt injection, DRM bypass and kernel
  components are not implemented; provenance is local signed JSON without transparency-log service
  or Cosign interoperability; security assurance is self-review plus tests across documented
  review rounds, not an external third-party audit; peak memory sampling is every 5 ms and NOT
  MEASURED for non-executable fixtures.
- **Clean-environment scope:** verified via standalone empty-PATH runs on Windows 11 and WSL2
  Ubuntu 24.04, not a freshly provisioned physical machine or cloud VM.

See [`docs/support-matrix.md`](support-matrix.md), [`docs/release-candidate.md`](release-candidate.md)
and [`docs/benchmark-results.md`](benchmark-results.md) for the full, test-linked limitation lists.

---

## 6. Disclosure and submission metadata

| Field | Value |
|---|---|
| Track | **Indie** |
| Coding agent | **OpenCode 1.19.6** |
| Model option | **Nexus Auto** (`nexus-fireworks/auto`, open and closed weights), routed by Nexus CLI 0.12.8 |
| AI assistance disclosure | [`docs/AI-DISCLOSURE.md`](AI-DISCLOSURE.md) (includes Claude Code setup and separate AgentRun / OpenAI Codex contributions) |
| Repository | https://github.com/dolev159/Nrea (public, MIT, default branch `main`) |
| Release | https://github.com/dolev159/Nrea/releases/tag/v1.1.0 (checksums and Windows smoke checked 2026-12-19; see above) |
| Builder/contributor info | Complete in the HackerSquad form with every contributor; repository owner account `dolev159` (owner action, NOT DONE) |
| Submission platform | HackerSquad (NOT SUBMITTED yet) |

---

## 7. Private Nexus proof reminder — NOT COMMITTED

Status: **NOT DONE** — owner action required before submission. The rules require private Nexus
usage proof submitted through the designated private HackerSquad channel, **not committed to the
public repository**:

- Each builder captures **two redacted screenshots** from their registered Nexus account:
  **Analytics → Usage** (chart, total tokens and model names), then **Savings** (estimated savings
  and spend). Include build dates where visible. See the [submission guide](https://ultra-fast-buildathon.fireworks.ai/what-to-submit).
- Keep the **Nexus Account ID visible** (the submission guide asks for it). Hide email address,
  API keys/tokens, billing/payment details and personal paths. Check the image at full resolution.
- The form also asks each builder for the Nexus Account ID, a short usage note on a specific task,
  and LinkedIn, X and Discord profiles (or a mark that the account does not exist).
- Add the short note connecting Nexus activity to this project (draft/checklist in
  [`docs/nexus-dashboard-note.md`](nexus-dashboard-note.md); use the current session counts from
  [`docs/evidence/SESSIONS.md`](evidence/SESSIONS.md): 186 sessions, 60,627,869 input / 12,897,172
  output tokens, generated 2026-12-19 16:22 UTC).
- Attach privately with the HackerSquad submission; never commit the screenshot or account details.
- Supporting public evidence that contains no secrets: `docs/evidence/SESSIONS.md`,
  `docs/evidence/sessions.json`, `docs/evidence/COMMITS.md`, `docs/NEXUS-LOG.md`,
  `docs/nexus-build-log.md`, `docs/AI-DISCLOSURE.md` and raw LLM runs under `benchmarks/raw/`.

---

## 8. Demo video requirements and recording checklist

Status: **NOT DONE** — must be recorded by a human speaker and uploaded with the HackerSquad
submission. Script: [`docs/demo-video-script.md`](demo-video-script.md) (aim for 4 minutes; the
recording stops at 5 minutes and one take is selected for judging;
measured Nexus Auto runs, honest limits and server-side authority).

Official requirements:

- [ ] **Human speaker** explains the project. Native language is allowed.
- [ ] **AI-generated voiceover is strictly prohibited** (makes the submission ineligible). Use a
      real human voice throughout; do not use TTS/AI narration.
- [ ] Video covers **(1) the problem and intended user**.
- [ ] Video covers **(2) walkthrough of what was built and how Fireworks Nexus was used with the
      coding agent/model option** (OpenCode + Nexus Auto; show a concrete, verifiable Nexus contribution and distinguish other AI assistance).
- [ ] Video covers **(3) a working demo with a real input and result** — e.g. `scripts/demo.ps1`
      or the generic-release commands in §4, showing real scan findings, staged protection,
      verify OK, tamper detection and AI Shield oracle (.NET on nrea 1.1.0: findings 9 → 2,
      oracle 7/7 → 2/7; generic-release: 7 → 0, oracle 8/8 → 1/8).
- [ ] Video covers **(4) "My favorite feature about Fireworks Nexus is…"** in the chosen language,
      with a concrete example from this build (for example, Nexus Auto routing parallel OpenCode
      subagent workstreams and powering the reproducible reconstruction benchmarks with raw
      answers/costs).
- [ ] Mention honest limitations: synthetic fixtures, experimental adapters, macOS arm64 CI
      tests/smoke measured but published macOS x86_64 binary not runtime-verified, human benchmark
      NOT MEASURED, cross-model NOT MEASURED, obfuscation did not stop functional reconstruction,
      server-side isolation remains the real boundary.

Recording checklist (from `docs/demo-video-script.md`):

- [ ] Terminal font large enough; no personal paths, keys, emails or tokens on screen.
- [ ] Use temp directories and generated throwaway keys; never show real API keys or `.env` files.
- [ ] Show `git rev-parse HEAD` and the actual binary’s `--version`; identify source builds separately from downloads. Do not
      edit metrics or use simulated screenshots.
- [ ] Human speaker audible throughout; no AI voiceover.
- [ ] Finish uploading and submit via the event dashboard before **Mon Dec 21, 2026, 04:59 UTC**.

Optional booster posts (LinkedIn/X daily challenges Dec 15–19 before 23:00 UTC) are separate from
project awards, earn no judging points and are NOT DONE; launch drafts in
[`docs/launch-drafts.md`](launch-drafts.md) remain unpublished and require owner approval.

---

## 9. Links and evidence index

- **Public repository:** https://github.com/dolev159/Nrea
- **Release v1.1.0 (latest):** https://github.com/dolev159/Nrea/releases/tag/v1.1.0
- **Release v1.0.0 (previous stable):** https://github.com/dolev159/Nrea/releases/tag/v1.0.0
- **Release verification record:** [`docs/release-verification.md`](release-verification.md),
  [`docs/release-candidate.md`](release-candidate.md)
- **Submission checklist:** [`docs/SUBMISSION-CHECKLIST.md`](SUBMISSION-CHECKLIST.md)
- **Nexus session evidence (current, generated 2026-12-19 16:22 UTC):**
  [`docs/evidence/SESSIONS.md`](evidence/SESSIONS.md), [`docs/evidence/sessions.json`](evidence/sessions.json)
- **Coding-agent commits:** [`docs/evidence/COMMITS.md`](evidence/COMMITS.md)
- **Nexus task log and timeline:** [`docs/NEXUS-LOG.md`](NEXUS-LOG.md),
  [`docs/nexus-build-log.md`](nexus-build-log.md), [`docs/nexus-dashboard-note.md`](nexus-dashboard-note.md)
- **AI disclosure:** [`docs/AI-DISCLOSURE.md`](AI-DISCLOSURE.md)
- **Benchmark summary and raw evidence:** [`docs/benchmark-results.md`](benchmark-results.md),
  `benchmarks/raw/` (40 directories), `benchmarks/results/` (30 HTML dashboards),
  [`docs/llm-budget-research.md`](llm-budget-research.md),
  [`docs/higher-budget-sweep.md`](higher-budget-sweep.md),
  [`docs/multi-model-research.md`](multi-model-research.md),
  [`docs/human-benchmark.md`](human-benchmark.md),
  [`docs/statistical-methods.md`](statistical-methods.md)
- **Support matrix and gates:** [`docs/support-matrix.md`](support-matrix.md),
  [`RELEASE-GATES.md`](archive/RELEASE-GATES.md), [`STATUS.md`](archive/STATUS.md), [`TASKS.md`](archive/TASKS.md)
- **Security reviews:** [`docs/security-review.md`](security-review.md) through
  [`docs/security-review-round10.md`](archive/security-review-round10.md)
- **Demo video script:** [`docs/demo-video-script.md`](demo-video-script.md)
- **README:** [`README.md`](../README.md)
