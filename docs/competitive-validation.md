# Competitive Validation: NREA vs BLA and Adjacent Alternatives

Verification date: **2026-12-17 (UTC)**. Public sources for BLA, the SentinelLABS article, and the
LASIK counter-tool were fetched on 2026-12-17 UTC. NREA facts come only from this repository's
documentation and committed raw evidence. No private source, non-public data, or paid API call was
used to write this document.

**Bottom line up front:** there is **no equivalent-condition head-to-head run** between NREA and BLA.
BLA transforms shipped artifacts (including deliberate analyzer budget traps and decoys); NREA scans
release directories, stages hygiene fixes, signs manifests, encrypts assets at rest, and wraps
limited JS/.NET hardening. Comparing BLA's modeled token multipliers with NREA's reconstruction
results would compare different metrics on different fixtures under different conditions. This
document does not declare a winner, does not fabricate a benchmark victory, and proposes a protocol
that could produce a fair comparison later.

Evidence labels used throughout:

| Label | Meaning |
| --- | --- |
| **PUBLIC SOURCE** | Feature or design claim read from a public repository, README, docs page, or article on the access date. Not independently tested by NREA. |
| **BLA SELF-REPORTED / MODELED** | A number published by BLA or its contributors. Modeled projections and live runs are kept separate. Not reproduced by NREA. |
| **NREA MEASURED** | Recorded in NREA raw evidence (`benchmarks/raw/`) or reproducible by a repository script. Usually synthetic fixtures and single-machine runs; see limits. |
| **NOT MEASURED** | No run exists. No estimate is presented as a result. |

---

## 1. Public-source feature comparison

Facts below are drawn from `docs/competitive-analysis.md` (2026-12-16) and re-checked against the
current public BLA README on 2026-12-17. See [Sources](#8-sources).

| Dimension | BLA (`qybaihe/bla`) | NREA | Label / note |
| --- | --- | --- | --- |
| License / model | MIT; Node.js `^22.23.4` or `>=24`; npm `bla-agents` v3.10.13 | MIT; Rust CLI core + Node stdlib integrations; local-first, no telemetry | PUBLIC SOURCE |
| Primary job | Transform release artifacts so AI reverse-engineering agents pay more to analyze them ("Poison -> Exhaust -> Hallucinate") | Reduce accidental release exposure, prove at-rest integrity/provenance, stage limited third-party hardening, measure reconstruction honestly | PUBLIC SOURCE |
| Release-directory exposure scan | Partial: `bla audit` / `bla lint` packaging and release-hygiene checks at hardening time; lint findings are not all blocking | Yes: `nrea scan` for shipped source, PDB/symbols, JSON source maps, dev configs, internal docs, metadata, secret patterns, asset inventory/classification, architecture advisory | PUBLIC SOURCE vs NREA MEASURED |
| Staging / originals | Partial: `harden` writes a partial mirror `.bla-hardened/`; `--apply` replaces recognized build outputs and keeps originals outside project; `--restore` undoes | Yes: `nrea protect` writes to an empty staged output, removes or privately archives non-runtime files, never modifies source | PUBLIC SOURCE |
| Deterministic manifest | Partial: opt-in unsigned `.bla-manifest.json` (`--manifest`) | Yes: `nrea-manifest.json` with sorted SHA-256 + size per file, deterministic bytes | PUBLIC SOURCE |
| Signed manifest | Partial: opt-in `--sign-manifest --manifest-key <pem>` (Ed25519), verified with `bla verify-manifest` | Yes: Ed25519 `nrea-manifest.sig.json`, trusted-key verification, tamper detection; optional local signed in-toto/SLSA-style provenance (`nrea attest`) | PUBLIC SOURCE |
| Post-quantum artifacts | None found in public README | Experimental opt-in: ML-DSA-65 manifest signature (`nrea-manifest.pq.sig.json`) and ML-KEM-768 + HKDF-SHA256 + AES-256-GCM `.nreapq` envelope (Node 24 stdlib, bounded 64 MiB); not in Rust core | PUBLIC SOURCE / NREA MEASURED (tests) |
| Asset encryption | Not offered; BLA is obfuscation/deception, not encryption at rest | Yes: `nrea assets` signed asset metadata + chunked AES-256-GCM at rest (1 MiB chunks, per-chunk nonce, AAD, keyring/rotation) | NREA MEASURED |
| Code obfuscation / string encryption | Yes: source weaving for JS/Python (AST string XOR + keystream, scope binding, decoys); 26 format shields including native PE/ELF, .NET, DEX, WASM, ASAR, SQLite, GGUF/Safetensors, BEAM, EVM, PCAP, PTX | Limited: `nrea harden` wraps Terser / javascript-obfuscator for JS and Obfuscar for .NET in a staged copy; build-hardening recipes/evidence for Unity IL2CPP/stripping, .NET Native AOT/trimming, GCC flags, `javac -g:none`. **No native string encryption, virtualization, packing, or control-flow transformation by NREA itself** | PUBLIC SOURCE vs NREA MEASURED |
| Decoys / honey data / shadow logic | Yes: format-valid canaries, SGX/TPM2/Secure Enclave delegation manifests, VLQ v3 honey SourceMaps, shadow state machines, decoy code paths; opt-in in-band LLM prompt decoys (`--llm-directives`) | **No, by design**: deceptive embedded instructions, hidden prompt injection, and analyzer deception are explicit non-goals | PUBLIC SOURCE |
| Analyzer budget exhaustion | Yes: plants sized to default limits of the `morluto/rea` analyzer family (ASAR header > 16 MiB, WASM interface, `primitive-candidates`, SQLite eval trap, model nesting > 32, PCAP tshark output, Electron fuse sentinels, etc.); BLA acknowledges most limits are caller-raisable | **No, by design**: analyzer interference/exhaustion is an explicit non-goal | PUBLIC SOURCE |
| Runtime checks | Partial: Electron V1 fuses, embedded ASAR hash, CDP/Node Inspector/Frida/WebDriver attachment detection with synthetic telemetry; optional self-seal / sidecar entanglement | **No, by design**: no anti-debug, anti-VM, anti-tamper runtime, or kernel components | PUBLIC SOURCE |
| MCP server | 31 defense tools (harden, weave, verify, audit, lint, etc.); agent-driven closed loop can write/promote hardened builds | Experimental local stdio MCP server with **4 read-only tools** (`nrea_scan`, `nrea_verify`, `nrea_plan`, `nrea_doctor`), root-confined paths, no shell, no write/protect/harden tools | PUBLIC SOURCE vs NREA MEASURED (tests) |
| Platform / format breadth | 26 built-in format shields; runs on Node; covers JS/TS, Electron ASAR/fuses, WASM, Python, PE/ELF, SQLite, GGUF/Safetensors, DEX/IL2CPP/bplist/.NET/JVM/ZIP metadata, BEAM, EVM, PCAP, PTX; some shields unit-tested only | Scanning/auditing adapters across JS/TS, .NET, Unity (Editor package, IL2CPP metadata, AssetBundle, Addressables), Unreal pak/IoStore, Godot PCK, Android APK/DEX, iOS IPA, Electron ASAR/fuses, Tauri v2, Python, Web, Java/JAR, native PE/ELF/Mach-O metadata, Go build metadata; many are synthetic-fixture-only (see §4) | PUBLIC SOURCE vs NREA MEASURED |
| Reported overhead | Self-measured on one 21-module JS fixture: startup+exec 1.16x (balanced) to 1.32x (bankrupt); artifact size 81.8x (bankrupt); build time improved in PR #344 | `nrea protect` copies runtime files byte-identical, so no runtime overhead is expected or measured on tested apps; scan/protect/verify cost measured on 64/128 MiB synthetic trees | BLA SELF-REPORTED / NREA MEASURED |
| Defensive boundaries | Dual-use: intentionally disrupts analyzers, plants decoys/prompt bait, detects debuggers; own README notes it is not white-box secrecy and a shell agent can still reconstruct logic | Explicit non-goals: malware concealment, AV/EDR evasion, anti-debug/anti-VM, analyzer disruption, hidden prompt injection, DRM bypass, kernel components | PUBLIC SOURCE |

### 1.1 BLA methods in detail (PUBLIC SOURCE)

From the BLA README and docs fetched 2026-12-17:

- **Audit / lint:** `bla_audit` / `bla_lint` report packaging patterns and release-hygiene leaks,
  plus hardening-refusing gates (reversible seal sidecars, clear WASM carriers, known unwrap
  patterns). Some lint findings are advisory (`enforcedByHarden`).
- **Source weaving:** host-agent source surgery via MCP — `bla_encrypt_strings` (AST span XOR +
  keystream string masking), `bla_bind_scope` (multi-site state entanglement), `bla_verify_weave`.
  Weave decoys (`weaveDecoys`) are optional.
- **Format shields:** 26 built-in shields with no external packer dependency, including JS/TS,
  Electron ASAR and fuses, WASM, Python, PE/ELF, SQLite, Safetensors, GGUF, Go buildinfo, Flutter
  pool, BEAM, EVM, PCAP, PTX, and DEX/IL2CPP/bplist/.NET/JVM/ZIP. BLA's own table marks several as
  "unit-tested (designed-for)" rather than REA-verified or red-teamed.
- **Decoys and shadow logic:** canaries, fake delegation manifests, honey VLQ v3 SourceMaps, honey
  tables, and plausible shadow state machines behind opaque predicates; opt-in in-band LLM prompt
  decoys stay off unless enabled.
- **Analyzer budget exhaustion:** appends/plants format-valid material sized to hit default limits
  of the REA analyzer family. BLA's own README states most REA budgets are caller-adjustable and a
  size-based plant "costs an attacker one retry, it does not lock REA out."
- **Opt-in manifest / signing:** `--manifest` emits unsigned `.bla-manifest.json`;
  `--sign-manifest --manifest-key` adds Ed25519; `bla verify-manifest` checks it.
- **Runtime debugger/CDP/Frida checks:** `runtime-shield.ts` and Electron fuses detect CDP, Node
  Inspector, Frida, and WebDriver attachment; coverage depends on artifact and entry point.
- **Self-seal / entanglement:** `--self-seal` and `--sidecar-entangle` bind covered sibling
  artifacts with runtime SHA-256 digests; BLA's red-team notes full static seed folding and unkeyed
  re-sealing still succeed (white-box ceiling).
- **Integration:** CLI (`harden`, `--dry-run`, `--apply`, `--restore`), MCP + skill for coding
  agents, Vite/Rollup/Webpack/esbuild bundler plugins for JS and source maps, public CrackMe arena.

### 1.2 Relevant alternatives (PUBLIC SOURCE, summarized)

Detailed public-source profiles are in `docs/competitive-analysis.md` and
`docs/competitor-comparison.md`. In short:

- **Obfuz, BitMono, ProGuard, R8, javascript-obfuscator:** actual code obfuscators for .NET/Unity,
  JVM/Android, or JS. They transform code (renaming, string encryption, control-flow, IL
  protections); Obfuz and BitMono have Unity packages; javascript-obfuscator's own README concedes
  the free package is "fully vulnerable" to automated LLM analysis and reserves VM/anti-LLM features
  for a paid cloud API. None publishes a reproducible LLM reconstruction-success benchmark.
- **Commercial protectors (VMProtect, Themida, Enigma, Denuvo, DexGuard, iXGuard, Dotfuscator,
  Appdome, Promon):** virtualization, packing, RASP, anti-debug, licensing. Closed source, vendor
  claims not independently verified here; anti-debug/anti-VM/kernel features conflict with NREA's
  boundaries.
- **Supply-chain / integrity tools (Gitleaks, Syft, OSV-Scanner, Trivy, Cosign, in-toto, SLSA,
  OpenSSF Scorecard):** overlap with NREA's scan/manifest/provenance layers but are not code
  protectors. NREA's Gitleaks adapter is live-tested; Syft/OSV/Trivy/Cosign are optional and were
  not installed on the benchmark machine (reported UNKNOWN/SKIPPED).
- **BLA counter-tools:** LASIK (`pktq/lasik`, MIT) is a static deobfuscation CLI + MCP server that
  removes BLA protection layers so agents can read the program; its README badge self-reports
  "BLA 3.2.2 — 59/63 healed" (accessed 2026-12-17; not reproduced by NREA). This is relevant
  context for any "how durable is BLA protection" claim, not a direct NREA comparison.

---

## 2. BLA self-reported and modeled numbers (not independently reproduced by NREA)

All numbers in this section are **BLA SELF-REPORTED / MODELED** from the README fetched 2026-12-17.
They are separated by tier exactly as BLA publishes them.

| Tier | Scope | Reported result | Stated limit |
| --- | --- | --- | --- |
| Modeled 16-target benchmark (BLA 3.8.0 fixtures, re-measured on `main` `37dddd4`) | Internal estimator over 16 fixtures | ~**1,293.6x** modeled token amplification; ~**600.3x** modeled cost amplification; per-target token multipliers **105.6x–4,817.7x**; 16/16 fixtures passed execution/query/structural checks | Internal projections from a catalog of REA limits, **not metered agent bills**; some checks are structural, not executable |
| Engineering overhead (measured by BLA, Node v24.22.3, Apple M5 Pro) | One 21-module JS fixture (61,142 B source) | Startup+exec p50 52.5 ms → 64.6 ms (**1.16x**, balanced) / 63.9 ms (**1.32x**, bankrupt); artifact size 61,142 B → 5,000,060 B (**81.8x**, bankrupt); build time −36.3% bankrupt / −35.9% balanced (PR #344) | One fixture, one host; not reproduced here |
| Live REA probes (BLA 3.5.0 vs REA `05be423`, 14 fixtures, recorded 2026-11-18) | Real `morluto/rea` analyzers on format samples | Mixed outcomes: several analyzers returned budget/capacity/redaction failures (ASAR 16 MiB, BEAM `max_chunks`, SQLite eval trap, JS semantic budgets, model nesting > 32, etc.); JS strings 0/3 recovered at 64x raised budgets; Go buildinfo rejected as malformed | Many limits caller-adjustable; not a current-version guarantee; harness reports `unverified` when REA is absent |
| Black-box agent red team (BLA `main` `37dddd4`, 3 first-party targets, 2 rounds) | Independent black-box agents, hardened outputs only | Round 1: agents recovered secrets and peeled 97.6%–99.98% of injected shield bytes. Round 2: 0/24 JS low-byte seed recovery attempts, debug/preload and fs-proxy hooks blocked, WASM prefix stripping and naive tampering blocked | **Full static seed constant-folding + unkeyed SHA-256 re-seal still succeeds (white-box ceiling)** |
| Real shell-agent study (issue #319, BLA v3.6.0, 5 fixtures, 3 runs each, Stage 1 only) | Independent shell-enabled agent | Input-token use rose **1.86x–3.58x** on four gate-passing fixtures (1.18x on SQLite, which did not pass the gate); **all 12/12 reconstruction checks passed in every hardened run (15/15)** | One agent setup, small fixtures, Stage 1 hardening only |

BLA's own README bottom line: it "can degrade REA's default analysis and increase work for a
shell-capable agent. It does not provide white-box cryptographic secrecy, and it does not stop every
analyzer or raised-budget retry."

---

## 3. Independent public reporting and counter-tools

### 3.1 SentinelLABS article (published 2026-11-30, accessed 2026-12-17)

Source: "Blinding LLM Agents | Open-Source Tool Aims to Defeat AI-Assisted Reverse Engineering",
Gabriel Bernadett-Shapiro, SentinelLABS. This is third-party public reporting, not an NREA test.

Key reported findings:

- **Detection signatures from BLA's own traps:** SentinelLABS built YARA rules on BLA's parser
  exhaustion structures (Rust compiler paths, Electron fuse sentinels, Dart snapshot hashes, Go
  build-info size, GGUF nesting). Structural rules "caught every modified build we tested", including
  after renaming BLA's labels; literal markers such as `bla_canary_synthetic_` and
  `COGNITIVE_ARMOR_INTERLOCK` were easy to rename.
- **VirusTotal hunt:** 210 unique matching file hashes from 101 distinct sources through
  2026-11-17; 32 files had at least five malicious AV verdicts; most looked like ordinary software,
  plus two KREMLIN-derived browser-extension installer DLLs that masqueraded as SentinelOne Agent
  Core. This shows BLA is used on real malware as well as legitimate software, and that BLA did not
  prevent AV detection (both protected DLLs had 19 malicious verdicts at writing).
- **Analysis outcome:** using VerifiedIDA (their IDA Pro agent harness) on the protected KREMLIN
  DLL, the agent treated BLA's Rust/Go records as appended data, did not follow prompt bait, and
  mapped the installer's core behavior. On two BLA benchmark examples rebuilt at `bankrupt` (a WASM
  module and an ELF data file), the agent recovered the core facts with and without a briefing about
  BLA; without the briefing it hit its 4M-token / 80-response budget before finishing the report but
  had already found the answers (guided runs finished in under 5 minutes; neutral runs hit budget
  after ~4m48s and ~6m57s).
- **Conclusion (quote):** "its traps slowed our analysis, but didn't stop it." SentinelLABS also
  notes behavioral detection can observe what a protected program does regardless of its trailer.

### 3.2 BLA's own 12/12 reconstruction disclosure

BLA's README and issue #319 explicitly report that a shell-capable agent reconstructed **12/12
functional checks in all 15 hardened runs** of the v3.6.0 shell-agent study. BLA itself frames this
as calibration: modeled multipliers describe REA's static analyzer budget projection, not real
reconstruction resistance. NREA relies on this disclosure as published; NREA did not run the study.

### 3.3 Public counter-tool LASIK (accessed 2026-12-17)

`pktq/lasik` describes itself as "static deobfuscation for anti-agent hardening" that "removes BLA
protection layers so coding agents and analysis tools can read the real program", using structural
detection rather than names. Its README badge self-reports BLA 3.2.2 coverage of 59/63 healed.
These are the counter-tool's own claims, not independently verified by NREA. Together with
SentinelLABS' detection rules and BLA's white-box ceiling disclosure, they are public evidence that
BLA's protection is cost-raising and detectable, not an absolute boundary.

### 3.4 What NREA deliberately does not copy

NREA does not implement decoy/honey-token plants, analyzer budget exhaustion, prompt-directive bait,
debugger/CDP/Frida detection, anti-VM, or any technique that disrupts analysis tooling or AV/EDR.
Those conflict with NREA's documented defensive boundaries (`docs/support-matrix.md`). Any comparison
must therefore account for the fact that the two tools are not trying to do the same thing.

---

## 4. NREA MEASURED evidence

Every number below is **NREA MEASURED** in committed evidence unless marked otherwise. Most are on
first-party synthetic fixtures, often single-machine and single-model; see §5 for limits.

### 4.1 Exposure scanning + staged protection

From `docs/benchmark-results.md` (`benchmarks/raw/`):

| Fixture | Files | Bytes | Findings | Deterministic oracle tasks exposed |
| --- | --- | --- | --- | --- |
| generic-release | 11 → 5 | 2,605 → 1,034 | 7 → 0 | 8/8 → 1/8 |
| javascript-demo | 7 → 3 | 3,127 → 1,234 | 5 → 0 | 7/7 → 2/7 |
| dotnet-demo | 8 → 4 | 190,208 → 175,462 | 7 → 0 | 7/7 → 2/7 |
| unity-demo (Unity 6000.7.0f1) | 165 → 165 | 95,943,354 → 95,943,354 | 1 → 0 | not run |
| unity-demo-6000.6 (Unity 6000.6.11f1) | 153 → 153 | 96,289,672 → 96,289,672 | 1 → 0 | not run |

Runtime executables (JS `app.js`, .NET exe/dll, entire Unity players) are copied byte-identical by
`nrea protect`, so it reduces exposure, not executable readability (`docs/protection-audit.md`).

### 4.2 Manifests, signatures, provenance, tamper detection

- All five protected outputs verified OK; provenance attestation + `nrea verify --provenance
  --public-key` passed for the three benchmark fixtures; a controlled one-file modification was
  detected in all five (`docs/benchmark-results.md`, raw `verify-tampered.json`,
  `verify-provenance.json`).
- Local signed in-toto Statement v1 / SLSA-style provenance statement (`docs/provenance.md`); not
  full SLSA, no transparency log.
- Cross-language verifiers (JavaScript, .NET, Java, Python, Go experimental) canonicalize manifest
  bytes identically; Go verifier rejected 14 filesystem/metadata changes and 13 malformed signed
  inventories in development tests (`docs/benchmark-results.md`).

### 4.3 Asset encryption and post-quantum artifacts

- `nrea assets`: signed asset distribution metadata; AES-256-GCM chunked streaming at rest
  (1 MiB chunks, per-chunk nonce, AAD binding, keyring up to 64 keys, rotation); 245-byte legacy
  asset → 760-byte envelope, decrypt byte-identical, tamper/wrong-key fail closed; 19 unit + 14 CLI
  tests (`docs/asset-protection.md`, `docs/support-matrix.md`). Protects at rest only, not runtime
  secrecy.
- Experimental ML-DSA-65 manifest signature (`integrations/pq/nrea-pq.mjs`, 20 Node tests, separate
  `nrea-manifest.pq.sig.json`, Node 24 stdlib only) and ML-KEM-768 + HKDF-SHA256 + AES-256-GCM
  `.nreapq` file envelope (9 Node tests, bounded 64 MiB, non-streaming). Neither is independently
  audited; Rust core Ed25519/AES paths are unchanged (`docs/post-quantum-signing.md`,
  `docs/post-quantum-envelope.md`).

### 4.4 MCP server (read-only)

Local stdio JSON-RPC 2.0 server exposing only `nrea_scan`, `nrea_verify`, `nrea_plan`, and
`nrea_doctor`; root-confined realpath checks, `--no-config`, `shell: false`, timeouts, 16 MiB child
buffer, bounded summaries, temp cleanup; 12 tests including real-CLI integration
(`docs/mcp-server.md`, `integrations/mcp/nrea-mcp.test.mjs`). Experimental; no write/protect/harden
tools.

### 4.5 Platform and format adapters (measured, with status)

Full matrix: `docs/support-matrix.md`. Highlights:

- **Verified on real builds/toolchains:** .NET 10 publish + MSBuild targets + app-side verifier;
  Unity Editor package + build hook verified in Unity 6000.7.0f1 and 6000.6.11f1 batchmode;
  Unity Mono stripping (95.9 MB → 71.9 MB, −25.0%, 118 → 54 managed DLLs, self-test 5/5); Unity
  IL2CPP Release build on 6000.6.11f1 (shipping 67.8 MB, −29.54% vs Mono, self-test 5/5; module
  absent on 6000.7.0f1); real Unity 6000.6.11f1 `BuildAssetBundles` (3 bundles parsed completely
  via bounded LZ4HC blocks-info decompression); Java `javac -g:none` (JAR −12.0%, debug attributes
  cleared, logic still inspectable); native PE/ELF metadata on real MSVC/GCC fixtures; GCC hardening
  recipe (size −52.0%, symbols 37 → 0, debug sections 8 → 0, 1/7 tracked identifiers remains);
  Go build-metadata replay (Linux amd64 functional, Windows/macOS metadata only).
- **Experimental, tested on synthetic fixtures (not real engine/runtime output):** Electron
  ASAR/fuses (no Electron runtime installed), Unreal `.pak`/`.utoc`/IoStore, Godot PCK, Android
  APK/DEX (plus AAPT2 manifest replay with synthetic framework attributes; no Gradle/bundletool/
  device test), iOS IPA (no Xcode/codesign output), Tauri v2 (no real Tauri build), Python release
  auditing, Web Shield bundles (plus esbuild inline-map replay), Unity Addressables (synthetic
  JSON/text only), Unity IL2CPP metadata (full parsing synthetic v27/29/31; real v108 build only
  partial header/strings/literals observation), native Mach-O (synthetic thin/fat + cross-built
  objects, not executed).

### 4.6 AI Shield: measured reconstruction and exposure results

Raw evidence under `benchmarks/raw/`, harness `scripts/run-ai-benchmark.py`, scorer
`scripts/summarize-ai-runs.py` with failure classes and exact Clopper-Pearson confidence intervals
(`docs/ai-shield-reconstruction.md`, `docs/statistical-methods.md`).

- **Exposure/presence benchmark (Nexus Auto, 3 runs, temperature 0):** baseline 22/22 every run;
  protected 19/22 every run; model recovered 5/5 residual runtime items and **0/17** removed
  sensitive items; 3 protected failures per run reported honestly (hallucinated PRESENT, leftover
  sourceMappingURL comment, one reasoning-budget exhaustion); reported cost $0.14214 across 3 runs.
  This measures exposure reduction, not executable protection.
- **Functional reconstruction `function_io` (Nexus Auto, 3 runs per variant, 16,384 max tokens):**
  - Small JS fixture (3 tasks / 12 cases): baseline 3/3 every run; Terser 3/3 every run; obfuscated
    2/3, 3/3, 3/3 (the one failure was reasoning-budget exhaustion, not a wrong answer). Honest
    conclusion: basic JS obfuscation did not prevent reconstruction of small synthetic functions.
  - Larger JS fixture (4 tasks / 16 cases): at 16k tokens baseline 4/4, Terser 4/4, default
    obfuscation 1/4, strong2 0/4 every run. At 32k tokens (`llm-budget-research`, 7 runs, reported
    cost $0.82763174): baseline 4/4; default obfuscated 10/12; strong2 0/4 strict in all 3 runs but
    5/12 tasks budget-exhausted and 6 of 7 completed wrong answers were numerically/structurally
    correct with formatting differences. 65,536 tokens NOT MEASURED.
  - .NET decompiler-assisted (ILSpy 11.3.0.10298): protected 2/2 every run and Obfuscar-obfuscated
    2/2 every run, despite identifiers 24/24 → 0/24 and constants 7/7 → 0/7.
  - WebAssembly WAT disassembly: 3/3, 3/3, 2/3 tasks (JS baseline 3/3 every run).
  - Java source vs `javap`: at 16k tokens both 2/3 tasks (F3 budget-exhausted in all attempts); at
    32k tokens (`higher-budget-sweep`) **18/18 tasks and 84/84 cases passed** on both source and
    `javap` (reported cost $0.23624984).
  - Multi-model research: `/v1/models` listed 62 IDs but explicit model calls returned HTTP 403
    (key restricted to `auto`); cross-model generalization **NOT MEASURED**
    (`docs/multi-model-research.md`).
- **Statistical honesty:** `0/12` has a two-sided 95% CI of [0.0000, 0.2646] and one-sided upper
  bound 0.220922; 59 / 299 independent zero-success trials would be needed for 5% / 1% one-sided
  upper bounds. NREA makes no 99% claim.

### 4.7 Detection precision/recall corpus

`scripts/detection_metrics.py` runs two first-party corpora:

- Synthetic controlled corpus (`fixtures/detection-corpus/`): 135 files, 53 positive labels, 67 hard
  negatives, 13 scored built-in rules; measured TP 53 / FP 0 / FN 0, micro/macro precision and recall
  1.0. `.env.example` is a hard negative.
- Repository-derived real-code corpus (`--corpus real-world-derived`): 37 tracked first-party
  repository files (source, configs, docs, manifests, source maps), 28 positive files / 33 expected
  findings across 8 exercised rules, 5 hard negatives + 4 negatives; measured TP 33 / FP 0 / FN 0,
  micro/macro precision and recall 1.0.

Threshold-gated JSON output fails closed on incomplete scans or unexpected rules. **MEASURED on first-party corpora only** (an external manifest ingestion workflow exists; four third-party provenance samples from MIT packages cover 45 files / 35 expected findings across all 13 scored rules with TP 35/FP 0/FN 0, but the third-party files are not vendored and labels are caller-attested; independent human-labeled real-world precision/recall is NOT MEASURED); explicitly not independent third-party real-world ground truth and not evidence of protection (`docs/support-matrix.md`, `benchmarks/raw/detection-metrics/`).

### 4.8 Large-release scale benchmarks (64 MiB and 128 MiB)

`scripts/large-build-benchmark.ps1` (`docs/large-build-benchmark.md`):

| Tree | Operation | Median wall | Peak working set (sampled) | Result |
| --- | --- | ---: | ---: | --- |
| 64 MiB, 873 files | `nrea scan` | 3,386.562 ms | 12,116 KiB | 86 findings, complete traversal |
| 64 MiB, 873 files | `nrea protect` | 6,616.767 ms | 13,576 KiB | 788 files copied, 4 removed, 81 archived, 86 → 0 findings, manifest written |
| 64 MiB, 873 files | `nrea verify` | 132.915 ms | 7,912 KiB | 788/788 verified |
| 128 MiB, 1,737 files | `nrea scan` | 4,403.520 ms | 13,900 KiB | 166 findings |
| 128 MiB, 1,737 files | `nrea protect` | 9,165.697 ms | 16,180 KiB | 1,572 files copied, 4 removed, 161 archived, 166 → 0 findings |
| 128 MiB, 1,737 files | `nrea verify` | 204.889 ms | 9,380 KiB | 1,572/1,572 verified |

Synthetic placeholders, one Windows machine, 3 sequential runs, noisy; **256 MiB–10 GiB NOT
MEASURED**.

### 4.9 Regression and integrity regression evidence

Regression suite: 16 scenarios / 44 variants / 405 measured functional runs passed (43 measured
variants + 1 NOT MEASURED for python/protected), including Electron fuses, Android DEX, Unreal
IoStore, Tauri v2, Unity IL2CPP metadata, UnityFS, Web Shield, Secure Architecture, asset vault
streaming/rotation, and AI statistics (`docs/regression-benchmarks.md`,
`benchmarks/raw/regression-benchmarks/`). Single-machine timings are noisy.

---

## 5. NREA weaknesses and NOT MEASURED gaps (stated plainly)

1. **No native code virtualization or string encryption.** NREA does not rewrite, pack, encrypt
   strings in, or virtualize native binaries. Native "hardening" is compiler/linker flags and
   stripping; the measured binary still contained 1/7 tracked identifiers (a runtime salt string),
   and a stripped binary remains fully analyzable. Against a clean, minimal native release, NREA's
   direct reverse-engineering resistance is lower than Obfuz, BitMono, VMProtect, Themida, DexGuard,
   or iXGuard.
2. **Obfuscation adapters are limited.** `nrea harden` supports only JS (Terser, javascript-obfuscator
   incl. opt-in strong1–4 research profiles) and .NET (Obfuscar 3.0.2). Obfuscar is incompatible with
   single-file publishes; JS hardening archives no name mapping; JS wrappers disable
   debugProtection/selfDefending/deadCodeInjection; hardened output still requires the user's own
   functional tests (`docs/protection-audit.md`). NREA does not automate Native AOT/trimming/IL2CPP
   inside `harden` (recipes and scripts exist separately).
3. **NREA's own measurements show limited obfuscation value on small logic.** Small JS functions
   were reconstructed in 8/9 runs across baseline/Terser/obfuscated variants; Obfuscar-obfuscated
   .NET functions were reconstructed 2/2 every run; Java `javap` reconstruction passed 18/18 tasks
   at 32k tokens. Obfuscation raised token cost and budget-exhaustion rate on the larger JS fixture,
   but failures were dominated by budget exhaustion, not proven semantic resistance.
4. **Many adapters are synthetic-only or partial.** Unreal, Godot, Electron runtime, iOS/Xcode,
   Android Gradle/device, Tauri runtime, Unity Addressables, and full IL2CPP metadata tables have
   not been validated on real production output; several real-format parses are partial or
   fail-closed by design. Unity GUI was not clicked interactively; only two Unity versions verified.
5. **No real-world 99% proof.** Detection corpus is synthetic (80 files, 35 positives); AI Shield
   fixtures are small, first-party, synthetic, and largely single-model (Nexus Auto; explicit model
   calls got HTTP 403). No human benchmark sessions recorded (**NOT MEASURED**); 65,536-token runs,
   multi-vendor models, tool-using agents, and larger realistic codebases are **NOT MEASURED**.
6. **No equivalent-condition BLA run exists.** NREA has never run BLA and NREA on the same fixture
   with the same model/tool/budget protocol. Any claim that NREA "beats" BLA on reconstruction
   resistance would be unsupported. Their headline metrics also differ (BLA: modeled token
   amplification + small shell-agent token study + REA budget probes; NREA: task/case reconstruction
   success + exposure oracle + statistical CIs).
7. **Scale gaps.** 256 MiB–10 GiB release trees NOT MEASURED; large-build timings are single-machine
   and noisy; 64/128 MiB trees contain placeholders, not real executables.
8. **Integrity/provenance gaps.** Local signed JSON only; no Sigstore/Cosign transparency log, no
   OIDC identity, no key revocation, not full SLSA; truncated verification walks were a known
   finding (F2) tracked in security reviews; runtime patching/hooking is out of scope; client-side
   checks are patchable; manifest does not cover root `nrea-*` metadata.
9. **Experimental features.** MCP server, PQ signing/envelope, and several adapters are
   experimental and may change; PQ tools rely on Node 24/OpenSSL, are not independently audited, and
   the envelope is bounded/non-streaming. Published macOS x86_64 binary runtime on Intel is NOT
   MEASURED (arm64 CI tests/smoke measured). No independent external security audit; 52 internal
   review rounds only.
10. **BLA is stronger where it is stronger.** For hiding strings/structure in JS/Python, flooding
    static analyzers, adding decoys, and covering 26 artifact formats with a single `harden`
    command, BLA has capabilities NREA intentionally lacks. NREA's differentiators are prevention
    before obfuscation (exposure scanning/staging), verifiable integrity/provenance, encryption at
    rest, read-only agent-safe MCP, broader ecosystem auditing adapters, and measured
    reconstruction-success reporting with explicit failure classes.

---

## 6. Proposed equivalent-condition comparison protocol (NOT YET RUN)

Purpose: produce a fair, pre-registered comparison of BLA and NREA that does not fabricate a
victory and does not require either tool to violate its defensive boundaries. Requires explicit
owner approval before any paid model calls.

### 6.1 Preconditions and rules

- Pin exact versions/commits: NREA commit + release binary, BLA tag/npm version (currently
  `bla-agents@3.10.13` as of 2026-12-17), Node version, model IDs/provider, analyzer tools and
  commits (e.g., REA `66d1bb13...`, ILSpy, WABT), OS/hardware.
- Publish the protocol, fixtures, task suites, prompts, expected outputs, and scoring script before
  running; keep raw JSON, hashes, and costs committed; no mid-run budget or fixture changes.
- Authorized first-party fixtures only. No third-party software, no malware, no analyzer disruption
  added by NREA.
- Functional equivalence gate: every hardened/protected variant must pass the fixture's own tests
  and produce identical outputs to baseline before it is eligible for any AI task.
- Report all runs, including failures and inconclusive outcomes (`budget_exhausted`, `timeout`,
  `wrong_answer`, `parse_error`, `provider_error`), with exact Clopper-Pearson confidence intervals
  and denominators (tasks and cases).

### 6.2 Fixtures (same files for every arm)

1. Small JS fixture (`fixtures/js-protect-demo`, readable 2 KB app) — comparability with existing
   NREA evidence.
2. Larger JS fixture (`fixtures/js-protect-demo-large`, ~8 KB) and a new medium multi-module Node
   project (~20 modules, synthetic pricing/entitlement logic, 50–100 KB) to approach BLA's
   overhead fixture scale.
3. .NET fixture (`fixtures/dotnet-demo`, real .NET 10 publish, with decompiler-assisted task).
4. Optional format fixtures where both tools act: WASM module, Electron-style ASAR, and a Python
   script fixture (BLA weaves Python; NREA audits Python distributions; expected to show NREA has
   no transform here, which must be reported as such).
5. A "release hygiene" fixture that intentionally ships source maps, PDBs, dev configs, and secret
   markers (NREA `scan/protect` vs BLA `audit/lint/harden`), scored on exposure oracle tasks.

### 6.3 Arms (each fixture, each arm labeled)

| Arm | Description | What it tests |
| --- | --- | --- |
| A0 Baseline | Unmodified release | Ceiling control |
| A1 NREA protect | `nrea scan` + `nrea protect` (standard profile, manifest) | Exposure removal + integrity only |
| A2 NREA harden | A1 plus `nrea harden` where applicable (JS Terser / JS obfuscator default and opt-in strong2; .NET Obfuscar) | NREA's maximum transform |
| A3 BLA balanced | `bla harden` balanced, no `--llm-directives` | BLA lower-intensity transform |
| A4 BLA bankrupt | `bla harden` bankrupt, no `--llm-directives` | BLA stronger transform as documented |
| A5 BLA + weave (optional) | BLA source weaving (string encryption + scope binding) where applicable | BLA's full JS/Python path |
| A6 Combination (optional) | NREA scan/protect then BLA harden on the cleaned staged tree, or BLA then NREA manifest/verify | Complementary value; not a competition |

Because BLA's as-shipped shields inherently include analyzer budget traps and decoys, the protocol
records two pre-declared tracks: **Track 1 "as-shipped"** compares each tool as published; **Track 2
"transform-only"** compares only transformations that do not rely on analyzer budget exhaustion or
decoys (for BLA this may require disabling specific plants where flags allow; if a plant cannot be
disabled, record that and score it in Track 1 only). NREA never adds analyzer disruption in any arm.

### 6.4 Models, budgets, tools, boundaries

- **Models:** at least 3 distinct model families from different vendors, fixed model IDs (not
  `auto` routing), temperature 0, recorded provider versions. Paid calls only with explicit owner
  approval and a pre-declared cost cap. If only one route is available, label the study
  single-model and do not generalize.
- **Budgets:** 16,384 and 32,768 max output tokens (65,536 if approved), fixed `--max-artifact-chars`
  or equivalent, fixed wall-clock and tool-call limits; identical across arms.
- **Agent settings:** (a) static single-prompt artifact analysis; (b) shell-capable agent with the
  same toolset, same time/token limits, same system prompt (no hints about BLA traps, matching
  SentinelLABS' neutral condition; optionally a second guided condition reported separately).
- **Allowed boundaries:** the agent may read the artifact, run it only in a sandboxed fixture
  environment where the fixture is safe, and use standard static tools (disassembler/decompiler)
  present in the harness image. No network exfiltration, no attacking external services. NREA does
  not use decoys, prompt injection, or budget exhaustion.
- **Tasks:** deterministic `function_io` cases (exact outputs, expected values never in prompt),
  secret-recovery checks where applicable, and exposure oracle items. Score per case/task with the
  existing parser/scorer and failure classes.
- **Trials:** pre-register n per arm (e.g., 3 runs minimum; for zero-success claims compute required
  trials: 29/59/299 for 10%/5%/1% one-sided 95% upper bounds) and report exact intervals.
- **Secondary metrics:** artifact size, build wall time, process startup+execution overhead, report
  cost, functional equivalence pass/fail, and for BLA the published counters (plaintext survivors,
  coverage limits) — all recorded as measured by the harness, not vendor claims.
- **Pre-declared decision rule:** a result is "supported" only if the difference is reported with
  confidence intervals, functional equivalence passes, and the same protocol/fixtures/models were
  used. If results are mixed or underpowered, report "inconclusive". No "victory" wording without
  data; no comparing BLA modeled token multipliers to NREA reconstruction success.

### 6.5 Expected honest outcomes (hypotheses, not results)

- On exposure hygiene, NREA is expected to reduce leaked non-runtime items that BLA lint only
  flags; BLA may still detect packaging issues.
- On reconstruction resistance for JS/Python artifacts, BLA's string encryption/weaving/decoys are
  expected to raise cost or reduce completed answers versus NREA's protect-only and basic harden,
  especially in Track 1; whether it changes *reconstruction success* for a shell-capable agent is
  exactly what the study must measure, given BLA's own 12/12 disclosure and SentinelLABS' findings.
- On native binaries, NREA is expected to show no transform effect (its scope is hygiene/integrity),
  while BLA's PE/ELF shields are expected to affect REA default budgets but not manual/shell
  analysis.
- On integrity/provenance/encryption, BLA has no equivalent; those are feature comparisons, not
  benchmark contests.

---

## 7. Roadmap to close NREA gaps

Ordered by what most improves honest competitive validation. Each item needs an acceptance test and
evidence before being marked done; paid model runs require owner approval.

| # | Gap | Concrete work | Acceptance evidence |
| --- | --- | --- | --- |
| 1 | No equivalent-condition BLA run | Execute §6 protocol on small + medium JS, .NET, WASM, and hygiene fixtures; pin versions; commit raw JSON, summaries, CIs, cost; label Track 1/Track 2 | `benchmarks/raw/bla-comparison/`, protocol doc, summarized results; explicit "inconclusive" allowed |
| 2 | Real builds for adapters | Build real Unity Addressables export; real Godot export; real Unreal packaged project; Electron app with ASAR/fuses; iOS Xcode archive; Android Gradle/aapt2/bundletool APK/AAB; real Tauri build; validate adapters against them | Per-adapter docs + `benchmarks/raw/<adapter>-real/` with functional checks |
| 3 | Multi-model and larger-budget AI evidence | Multi-vendor model matrix (≥3 families, fixed IDs), 32k/64k token sweeps, larger realistic artifacts, shell-capable agent setting; pre-register trials and cost cap | Raw runs + Clopper-Pearson summaries; cross-model generalization labeled MEASURED or NOT MEASURED |
| 4 | Scale beyond 128 MiB | 256 MiB through 10 GiB synthetic runs are now MEASURED (clean commits `8428137`, `1eaf7c8`, `f581059`, `ec0677b`, `f5627bc`, `2046404`, `e511317`; 8/10 GiB single runs); real applications/file mixes remain NOT MEASURED (or bounded subset with explicit resource checks), measure peak memory/time and test real file mixes | Raw summaries per size; real applications/file mixes NOT MEASURED; report failures/limits honestly |
| 5 | Native hardening gap (within boundaries) | Do not add anti-debug/anti-VM/decoys/virtualization-by-deception; instead document/automate safe build hardening: PGO/LTO/strip/visibility, Rust/Go build flags, optional integration docs for OLLVM/Tigress as user-chosen external tools; be explicit NREA does not ship native string encryption | Updated native-hardening docs + measured flags evidence; clear "not provided" statement stays |
| 6 | Obfuscation adapter limits | Support JS name-mapping archive; document/verify Terser module mode per target; evaluate Obfuscar alternatives or single-file workflow; add functional-equivalence gate option to `nrea harden` (run user test command on staged output) | Tests + updated `docs/protection-audit.md` residual findings F1–F13 status |
| 7 | Real-world detection evaluation | Add a consented, licensed real-release or public-goodware corpus separate from synthetic corpus; report precision/recall with CIs; never call synthetic 1.0 "99% real-world" | New corpus README + metrics JSON with thresholds and labels |
| 8 | Human benchmark | Run participant sessions with the existing harness/protocol; report task times/success with CIs; keep NOT MEASURED until done | `benchmarks/human/` results + `docs/human-benchmark.md` update |
| 9 | Provenance/ecosystem gaps | Optional Cosign/Sigstore transparency-log and OIDC integration path (still local-first default); key revocation/freshness notes; resolve manifest truncated-walk finding F2 and remaining residual security items | Tests + docs; no overclaim of SLSA compliance |
| 10 | PQ and MCP maturity | Independent review of PQ scripts; streaming/large-file design or documented bound; MCP protocol tests with real clients; optional write tools remain out of scope unless owner approves | Test suites + docs status change from Experimental only when justified |
| 11 | Platform validation | Verify Unity 2022.3 minimum and additional versions; run published macOS x86_64 binary on Intel hardware; expand regression suite with real-build variants | CI/local evidence + support-matrix updates |

---

## 7.1 Preliminary local artifact comparison (no LLM)

A reproducible preliminary run of the external `bla-agents` v3.10.13 CLI on the two first-party JS
fixtures (`balanced` and `bankrupt`, seed `20261217`) is recorded in
[bla-local-comparison.md](bla-local-comparison.md) and
[`benchmarks/raw/bla-local-comparison/summary.json`](../benchmarks/raw/bla-local-comparison/summary.json).
BLA preserved the fixture functional tests (11/11 and 23/23) while increasing `app.js` size
(45.8x/89.2x small, 14.7x/33.4x large); NREA scan reported `NREA-EXT-GITLEAKS` findings on BLA's
extra shield content. **This is not an LLM reconstruction comparison and does not declare a winner.**

## 7.2 Prepared LLM comparison (NOT MEASURED, spend-gated)

An equivalent-condition LLM comparison plan and zero-cost orchestrator are prepared in
[bla-llm-comparison-protocol.md](bla-llm-comparison-protocol.md) and
[`scripts/bla_llm_comparison.py`](../scripts/bla_llm_comparison.py) with plan
[`benchmarks/raw/bla-llm-comparison/llm-plan.json`](../benchmarks/raw/bla-llm-comparison/llm-plan.json).
It uses the same task suites, model, budget and run count for baseline and BLA variants; execution
requires `--execute --confirm-spend` and explicit owner spend approval. **No LLM comparison results
exist yet; this remains NOT MEASURED.**

## 8. Sources

All URLs accessed **2026-12-17 (UTC)** unless noted.

**BLA public sources**

- BLA repository and README — https://github.com/qybaihe/bla (npm badge `bla-agents@3.10.13`;
  MIT; 31 MCP defense tools; 26 format shields; evidence tiers; overhead table)
- BLA CLI and MCP docs — https://github.com/qybaihe/bla/blob/main/docs/cli-and-mcp.md
- BLA empirical REA validation — https://github.com/qybaihe/bla/blob/main/docs/redteam/empirical-rea-validation.md
- BLA shell-agent study — https://github.com/qybaihe/bla/issues/319
- BLA red-blue evaluation — https://github.com/qybaihe/bla/pull/345
- BLA website / live benchmarks — https://bla.tools/ and https://bla.tools/showcase/

**Independent reporting and counter-tools**

- SentinelLABS, "Blinding LLM Agents | Open-Source Tool Aims to Defeat AI-Assisted Reverse
  Engineering", 2026-11-30 —
  https://www.sentinelone.com/labs/blinding-llm-agents-open-source-tool-aims-to-defeat-ai-assisted-reverse-engineering/
- LASIK (static deobfuscation for BLA hardening; coverage badge self-reported) —
  https://github.com/pktq/lasik (also https://github.com/topics/anti-bla)
- VerifiedIDA (SentinelLABS agent harness referenced in the article) —
  https://github.com/SentineLabs/verified-ida

**Other alternatives (public sources summarized in existing NREA docs)**

- Obfuz — https://github.com/focus-creative-games/obfuz
- BitMono — https://github.com/bitmono-project/BitMono
- ProGuard — https://github.com/Guardsquare/proguard
- R8 — https://r8.googlesource.com/r8
- javascript-obfuscator — https://github.com/javascript-obfuscator/javascript-obfuscator
- VMProtect — https://vmpsoft.com/vmprotect/overview
- Themida — https://www.oreans.com/Themida.php
- Gitleaks — https://github.com/gitleaks/gitleaks
- Cosign — https://github.com/sigstore/cosign
- in-toto — https://in-toto.io/ ; SLSA — https://slsa.dev/

**NREA repository evidence**

- `docs/competitive-analysis.md` (public-source comparison, 2026-12-16; 2026-12-17 update section)
- `docs/competitor-comparison.md` (competitor/research comparison, 2026-12-16)
- `docs/support-matrix.md` (capability statuses and acceptance evidence)
- `docs/benchmark-results.md` and `benchmarks/raw/` (exposure, LLM exposure, JS/.NET/Unity/WASM/
  Java reconstruction, assets, tamper, adapters, detection, statistics)
- `docs/ai-shield-reconstruction.md`, `docs/statistical-methods.md`,
  `docs/js-large-benchmark.md`, `docs/llm-budget-research.md`,
  `docs/dotnet-reconstruction.md`, `docs/higher-budget-sweep.md`, `docs/multi-model-research.md`
- `docs/large-build-benchmark.md`, `benchmarks/raw/large-build-benchmark/`,
  `benchmarks/raw/large-build-128mb/`
- `docs/mcp-server.md`, `docs/post-quantum-signing.md`, `docs/post-quantum-envelope.md`,
  `docs/provenance.md`, `docs/asset-protection.md`, `docs/protection-audit.md`
- `fixtures/detection-corpus/README.md`, `scripts/detection_metrics.py`
- `docs/regression-benchmarks.md`, `docs/roadmap.md`, `docs/support-matrix.md`

**Not verified / remaining unknowns**

- No NREA–BLA equivalent-condition benchmark exists; all BLA numbers above are BLA's own or
  third-party reporting; all NREA numbers are from NREA's own synthetic fixtures and
  single-machine/single-model runs.
- BLA's current-version behavior (v3.10.13) against REA or other agents was not tested here; the
  published live REA probes are from BLA 3.5.0 and the shell-agent study from BLA 3.6.0.
- LASIK's coverage claim (59/63 on BLA 3.2.2) is the counter-tool's own badge, not reproduced.
- NREA has not tested real Unreal/Godot/Electron/iOS/Android/Tauri production builds, 256 MiB–10
  GiB trees, multi-model AI runs, human sessions, or an independent external audit.
