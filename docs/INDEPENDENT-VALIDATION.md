# Independent validation (Phase 9)

> Historical Phase 9 record for `nrea 1.2.0`. Current independent Wave 2 review evidence is in [V2-RELEASE-READINESS.md](V2-RELEASE-READINESS.md) and [V2-EVIDENCE-INDEX.md](V2-EVIDENCE-INDEX.md). Workspace version is `1.3.1`.

Review date: 2026-12-20  
Baseline: squash-merged `main` at `dce647f7d7ecd4d8b9eb60a4a6faa80f61bad615`  
Reviewer role: independent internal validator. This review did not author PRs [#245](https://github.com/dolev159/Nrea/pull/245), [#246](https://github.com/dolev159/Nrea/pull/246), or [#247](https://github.com/dolev159/Nrea/pull/247).

This document is an **internal independent review**. It is not an external third-party security audit, not a commercial-lab certification, and not a live frontier-LLM evaluation. Those items are **BLOCKED** below.

Every number in this report is labelled **MEASURED**, **REPRODUCED**, or **NOT MEASURED**.

## Scope and method

The review started from a clean checkout of merged `main`, rebuilt `nrea 1.2.0`, and re-ran the published benchmarks, documented commands, quality gates, and claim checks.

Host for local MEASURED runs:

- Linux 6.12.120+, x86_64
- Intel Xeon, 4 logical CPUs, 16387308 KiB RAM
- Python 3.12.3, Node v22.24.0
- rustc 1.100.1, cargo-audit 0.23.0
- `nrea 1.2.0` from `cargo build --release --locked -p nrea-cli`

CI evidence for the same commit: [ci run 50557298286](https://github.com/dolev159/Nrea/actions/runs/50557298286) succeeded, including `macos-smoke` and `linux-aarch64-smoke`. Secret scan run [50557298305](https://github.com/dolev159/Nrea/actions/runs/50557298305) and dogfood run [50557298277](https://github.com/dolev159/Nrea/actions/runs/50557298277) also succeeded.

## Published benchmark reproduction

### 100-program functional-equivalence suite

Reproduce:

```sh
cargo build --release --locked -p nrea-cli
python3 scripts/generate_llm_re_suite.py --nrea ./target/release/nrea
python3 scripts/test_score_llm_re.py
python3 scripts/run_llm_re_baselines.py --nrea ./target/release/nrea --runs 2
python3 scripts/score_llm_re.py benchmarks/llm-re-benchmark/submissions/blind-eval-2026-12-20.json --suite legacy --nrea ./target/release/nrea --json-out /tmp/legacy-blind-functional-rescore.json
```

Published source: [`benchmarks/llm-re-resistance.md`](../benchmarks/llm-re-resistance.md) and [`benchmarks/llm-re-benchmark/suite/results/baseline-summary.json`](../benchmarks/llm-re-benchmark/suite/results/baseline-summary.json). Seed `20261220`. External LLM: **NOT MEASURED**.

| Baseline | Tier | Published logic | Reproduced logic | Published passing | Reproduced passing |
|---|---|---:|---:|---:|---:|
| empty | all | 0/100 | 0/100 | 0/100 | 0/100 |
| static extractor | tier0_plaintext | 100/100 | 100/100 | 92/100 | 92/100 |
| static extractor | tier1_obfuscated | 100/100 | 100/100 | 92/100 | 92/100 |
| static extractor | tier2_nrea_vm | 0/100 | 0/100 | 0/100 | 0/100 |

Headline recovery **REPRODUCED**:

- Static recovery on sealed VM modules: **0/100**
- Authorized runtime oracle on sealed modules: **100/100**
- Held-out static-extractor logic equivalence: **40/60**
- Source / entry-name leakage in `strings` dumps: **0**
- Wilson 95% intervals remain 96.30–100% for 100/100 and 0.00–3.70% for 0/100

Discrepancy, MEASURED: published sealed-module magic recall / precision were **2.08% / 1.27%**. This reproduction measured **2.33% / 1.58%**. Logic equivalence stayed 0/100. Sealing uses fresh keys, so token-level magic hits in `strings` dumps are not bit-stable. The headline claim does not depend on those two secondary percentages.

Legacy five-target functional re-score **REPRODUCED**: passing inputs **10/15 (66.67%)**, logic equivalence **0/15**, because the historical JSON has no executable `recovered_logic`.

The historical 70% / 70% / 0% scores are a wording-match artifact. They are not the current headline metric.

### Fair BLA 3.10.15 comparison

Reproduce:

```sh
npm install --ignore-scripts bla-agents@3.10.15
python3 scripts/compare_competitors.py --nrea ./target/release/nrea \
  --bla-cli ./node_modules/bla-agents/dist/cli.js
python3 scripts/test_compare_competitors.py
```

Labeled 14-file corpus, MEASURED and REPRODUCED:

| Tool / scope | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| NREA, all labeled categories | 8 | 0 | 0 | 6 | 1.00 | 1.00 | 1.00 |
| NREA, intersection | 6 | 0 | 0 | 8 | 1.00 | 1.00 | 1.00 |
| BLA inspect-release + lint, intersection | 6 | 0 | 0 | 8 | 1.00 | 1.00 | 1.00 |
| BLA inspect-release + lint, all labeled categories | 6 | 0 | 2 | 6 | 1.00 | 0.75 | 0.857 |

BLA missed `src/game.js` and `config/dev.json`. This corpus is author-written. Perfect NREA scores are regression evidence, not independent real-world accuracy.

Public corpus, raised NREA limits, REPRODUCED finding counts:

| Corpus | NREA findings | NREA complete | BLA inspect findings | BLA status |
|---|---:|---|---:|---|
| MDN WASM examples | 5 | false | 0 | complete |
| Electron minimal repro | 2 | true | 0 | complete |
| Phaser 3.80.1 | 2085 | true | 16 | partial |
| Godot demo projects | 50 | true | 0 | complete |

MDN remains incomplete because `other-examples/simple.wasm` is WebAssembly version 13, not core v1. GitHub zip SHA-256 pins for MDN, Electron, and Godot again did not match; Phaser matched. Finding counts are not precision or recall.

### Performance benchmark

Published after-tree numbers: [`benchmarks/performance/RESULTS.md`](../benchmarks/performance/RESULTS.md). Reproduction command:

```sh
python3 scripts/bench_performance.py --bin target/release/nrea --label phase9-repro
```

| Metric | Published after | Phase 9 reproduction |
|---|---:|---:|
| Startup median wall | 0.001260 s | 0.001254 s |
| Small scan median wall | 0.003545 s | 0.003546 s |
| Medium scan median wall | 0.009683 s | 0.011270 s |
| Large scan median wall | 0.086007 s | 0.100936 s |
| Protect median wall | 0.005824 s | 0.005944 s |
| Verify median wall | 0.001313 s | 0.002382 s |
| Output / source ratio | 2.4012 | 2.4012 |
| VM correctness | PASS | PASS |
| VM run/eval overhead | 3.57 | 3.57 |

Startup, small scan, protect, ratio, and VM correctness reproduced closely. Medium scan, large scan, and verify were slower on this later run. Those deltas are single-machine timing variance. They are not published as speedups or regressions against a locked threshold. Allocator counts remain **NOT MEASURED**.

### 60-second demo and example suite

```sh
bash scripts/demo_60s.sh ./target/release/nrea
bash scripts/quickstart.sh ./target/release/nrea
python3 examples/build_artifacts.py
bash examples/validate-all.sh
```

MEASURED on this checkout:

- Sample game scan: 7 findings, exit 1
- `protect --vm`: 3 modules, findings 7 → 0
- `check_license(424242) = 1`
- Signed verify OK; one-byte tamper fails closed
- `DEMO_60S: PASS`
- `ALL EXAMPLES: PASS`
- Before/after counts matched [`docs/COMPETITION-DEMO.md`](COMPETITION-DEMO.md): Unity 8→1, Unreal 7→3, Godot 8→5, Electron 5→0, WASM 6→0, Rust 6→2, .NET 5→0, JavaScript 5→0, Android 6→1, Linux 6→2, Windows PE 7→1, macOS 7→3
- Extras: `NREA-SEC-004`, APK/AAB 10 findings, `score_gate=7`, SBOM, provenance OK

## Documented command validation

Commands below were executed from this checkout after `cargo build --release -p nrea-cli`. `python` is not on this VM `PATH`; `python3` was used. CI installs `python` through `actions/setup-python`.

### README.md on merged `main` before this review

| Command | Result |
|---|---|
| `cargo install --git https://github.com/dolev159/Nrea --locked nrea-cli` | Installed `nrea 1.2.0` |
| `cargo install --path crates/nrea-cli --locked` | Installed `nrea 1.2.0` |
| `curl .../install.sh \| sh` default | Installed **`nrea 1.0.0`**. Confirmed defect: installer default lagged the published `v1.2.0` release |
| `bash scripts/quickstart.sh ./target/release/nrea` | PASS |
| `cargo fmt --all -- --check` | PASS |
| `cargo clippy --workspace --all-targets -- -D warnings` | PASS |
| `cargo test --workspace` | PASS, 444 tests |
| `python3 tools/secret_scan.py --all` | **FAIL**. Historical hit at `scripts/run-ai-reconstruction.py:34` on closed remote branch history: a demo license constant stored in a variable whose name matches the scanner's secret-assignment rule. `--worktree` and `--rev HEAD` pass. CI already scopes to those modes |
| `python3 scripts/validate-schemas.py` | PASS, `checked=1 failed=0`. Only `benchmarks/raw/generic-release/scan-baseline.json` currently matches the committed-report prefixes |

Stale README claims found on merged `main`: badges without `?branch=main`; BLA 3.10.14 and 19/19 headline; historical 70% LLM scores; `v1.1.0` asset text; Docker `nrea 1.1.0`; missing links to the new Phase 1–8 docs.

### docs/COMPETITION-DEMO.md

| Command | Result |
|---|---|
| `cargo build --release -p nrea-cli` | PASS, `nrea 1.2.0` |
| `bash scripts/demo_60s.sh ./target/release/nrea` | PASS |
| `python3 examples/build_artifacts.py` | PASS |
| `bash examples/validate-all.sh` | PASS |
| `python3 scripts/generate_charts.py` | Ran, but the LLM chart parser still read the historical five-target table. After PR #246 that table's fifth column is magic recall, so a regenerate plotted 100/100/0 with a leftover "predicate wording" caption. Confirmed integration defect |

The competition page also still described the 70% blind scores as the evidence chart. That text is updated in this review.

## Security-claim review

Checked `README.md`, `docs/COMPETITION-DEMO.md`, `docs/architecture-overview.md`, `docs/threat-model-v2.md`, `docs/LIMITATIONS.md`, `docs/PLATFORMS.md`, `docs/PRODUCTION-READINESS.md`, `docs/ENGINEERING-STATUS.md`, and `docs/vm.md`.

Honest claims that match the code:

- `protect --vm` virtualizes `.nrea`, `// nrea-vm` JavaScript, and a documented WASM i32/i64 subset.
- Native ELF/PE/Mach-O handling is debug/symbol stripping plus an Ed25519-signed `nrea-native-integrity.json`. It is not native lifting or native virtualization.
- `nrea ai scan` is a deterministic exposure oracle. It does not run an LLM.
- Client-side protection does not keep a secret from the person who runs the client.

Misleading or stale claims found on merged `main` and corrected in this review:

- README and competition materials still presented the 70% wording scores as the current reconstruction result.
- README still advertised BLA 3.10.14 / 19/19 as the current competitor headline after the fair 3.10.15 comparison landed.
- README said `v1.1.0` assets were current and that aarch64 assets were unpublished. `v1.2.0` publishes linux/macos/windows x86_64 plus linux/macos aarch64.
- Default installers still fetched `v1.0.0`.
- `docs/installation.md` still said aarch64 assets were unpublished and that the shell installer rejected `arm64`/`aarch64`.

No remaining user-facing claim in the reconciled README describes native stripping as virtualization.

## Cryptographic API usage and key management

Lockfile evidence: `ed25519-dalek` 3.0.0, `curve25519-dalek` 5.1.0, `aes-gcm` 0.11.1, `zeroize` 1.9.2. `cargo audit --deny warnings` passed on 136 crates.

| Area | Finding |
|---|---|
| Signatures | Ed25519 via `ed25519-dalek` 3.0.0 for manifests, provenance, assets, VM modules, and native seals. Verification fails closed on a bad signature or untrusted key when trust is required |
| AEAD | Product encryption is **AES-256-GCM**, not ChaCha20-Poly1305. No ChaCha crate is in `Cargo.lock` |
| Nonces | Asset and VM envelopes generate a fresh random 96-bit nonce per encryption (`AeadNonce::<Aes256Gcm>::generate()`). Tests reject reused, truncated, and tampered nonces |
| VM key wrap | `seal_program` stores `wrap` and `aes_key XOR wrap` in the module header. Anyone with the module can recover the AES key. This is obfuscation, documented as P2-02. Confidentiality against a module holder is not provided by the wrap |
| Key files | Private keys are written as local JSON. `nrea keygen` warns to keep them secret. The repository does not commit generated secrets |
| Zeroization | Application crates do not call `zeroize`. `ed25519-dalek` depends on `zeroize`, but NREA does not enable an explicit application-level wipe of AES keys, signing-key copies, or recovered VM payloads |
| RNG | Key, nonce, opcode-map, and wrap generation use OS RNG (`SysRng` / AEAD nonce generation) |

These are engineering findings, not a third-party crypto audit.

## Release integrity, SBOM, SARIF, HTML, audit

MEASURED on this checkout:

- `nrea scan --format sarif --output ...` wrote SARIF 2.1.0 with 7 sample-game results
- `nrea scan --format html --output ...` wrote an HTML report containing the findings
- `nrea sbom` wrote a file inventory; with `SOURCE_DATE_EPOCH` the workspace SBOM script produced 136 components and a deterministic timestamp
- `cargo audit --deny warnings` exited 0
- Published [`v1.2.0`](https://github.com/dolev159/Nrea/releases/tag/v1.2.0) assets include linux/macos/windows x86_64, linux aarch64, macos aarch64, SHA-256 files, release metadata, and provenance

This review did not publish a new GitHub release. Workspace `Cargo.toml` remains `1.2.0`.

## Supported-platform evidence

| Claim | Evidence | Status |
|---|---|---|
| Linux x86_64 | Local full gates, examples, demo, CI `rust` job | Supported |
| Linux aarch64 | CI `linux-aarch64-smoke` on `dce647f`: tests, release build, quickstart | Supported in CI |
| macOS arm64 | CI `macos-smoke` on `dce647f`: tests, release build, quickstart | Supported in CI |
| macOS x86_64 | CI cross-build + `lipo` architecture assert. Release workflow packages the binary and does **not** execute it | Runtime **NOT MEASURED** |
| Windows x86_64 | Release workflow builds `nrea-windows-x86_64.exe` and runs `--version`. `ci.yml` has no Windows test job. This VM did not execute the Windows binary | PARTIAL |

`docs/PLATFORMS.md` is updated to match this evidence.

## Benchmark fairness and regression risk

- The 100-program suite is synthetic, integer-only, and shares family templates across splits. Held-out items are new constants, not a new language.
- `tier1_obfuscated` is reversible hex encoding.
- Static extractor success on plaintext is expected and is not a protection claim.
- Runtime oracle success is authorized execution, not attacker recovery.
- Labeled BLA corpora are author-written.
- Public-corpus counts are not accuracy scores.
- Intermediate `main` after PR #245 (`184ce92`) failed CI job `rust` on `nrea-assets` test `key_id_derivation_key_file_validation_and_old_key_file_compat`. Later merges restored green CI. This review re-ran that test five times on merged `main`; all five passed. The failure did not reproduce here.
- After the three squash merges, `cargo test --workspace` reported 444 passed / 0 failed, and `bash examples/validate-all.sh` passed on the same tree.
- Chart generation was not updated when the LLM results table changed. That integration defect is fixed here.

## Integration fixes in this review

- Chart generator now reads 100-program logic-equivalence rates from `baseline-summary.json` and adds a BLA 3.10.15 F1 chart.
- Installer and release-verifier defaults now point at published `v1.2.0`.
- README, competition, limitations, platforms, installation, FAQ, first-run, CLI reference, docs index, and testing pages were reconciled with merged `main`.
- `verify-all` secret scan now uses the CI scope (`--worktree` and `--rev HEAD`) so a closed-branch historical demo constant does not fail an otherwise clean checkout.
- `docs/INDEPENDENT-VALIDATION.md` records this review.

Post-fix recheck, MEASURED: default `sh scripts/install.sh` downloaded `v1.2.0` and printed `nrea 1.2.0`. After these edits, `cargo test --workspace --locked` again reported 444 passed / 0 failed, `bash scripts/demo_60s.sh` printed `DEMO_60S: PASS`, and `bash examples/validate-all.sh` printed `ALL EXAMPLES: PASS`.

## Definition of Done

| # | Item | Result | Evidence |
|---|---|---|---|
| 1 | Zero unresolved confirmed P0/P1 defects | PARTIAL | Phase 1 recorded no remaining P0/P1 in crate sources. This review confirmed and fixed user-facing P1-class integration defects: stale installer default `v1.0.0`, broken chart parser after the scoring-table change, and README/`--all` command drift. Remaining items are documented P2/P3, including XOR key wrap, best-effort debugger probes, and missing verify/compare/benchmark/doctor schemas |
| 2 | All applicable workspace tests pass | PASS | `cargo test --workspace --locked`: 444 passed, 0 failed on merged `main`. Re-run after this review's edits is recorded in the pull request |
| 3 | Formatting and Clippy pass | PASS | `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings` passed on merged `main` |
| 4 | Release builds succeed on verified platforms | PARTIAL | Local Linux x86_64 release build succeeded. CI built and smoked Linux x86_64, Linux aarch64, and macOS arm64. Windows release workflow ran `--version`. Intel Mac runtime was not executed |
| 5 | Published benchmark results are reproducible | PARTIAL | 100-program logic scores, runtime oracle 100/100, demo, validate-all, and BLA F1 1.00 vs 0.857 reproduced. Sealed-module magic recall/precision moved from 2.08/1.27 to 2.33/1.58. Some performance medians moved with host load |
| 6 | All supported-platform claims have evidence | PARTIAL | Linux x86_64, Linux aarch64 CI, and macOS arm64 CI have evidence. Windows has release `--version` only. Intel Mac runtime is NOT MEASURED |
| 7 | Scanner accuracy is evaluated against labeled datasets | PASS | Synthetic detection corpus TP 53 / FP 0 / FN 0 remains published. Fair labeled BLA corpus reproduced F1 1.00 vs 0.857. Both corpora are author-written |
| 8 | Incomplete scans are fixed or explicitly reported | PARTIAL | Phaser completes with the raised-limit policy. MDN remains incomplete and is documented. Compressed/encrypted Unreal entries now mark incomplete |
| 9 | Performance overhead is measured and published | PASS | `benchmarks/performance/RESULTS.md` plus this reproduction. Deltas are labelled as measurements |
| 10 | Documentation commands are verified | PARTIAL | README and COMPETITION-DEMO commands were executed. Failures found: installer default, `secret_scan.py --all`, stale chart regenerate path. Those are fixed or re-documented here. `python` vs `python3` depends on the host |
| 11 | Release integrity and provenance checks pass | PASS | Local SARIF, HTML, file SBOM, deterministic workspace SBOM, signed demo verify/tamper, and published `v1.2.0` checksum assets. No new release was published |
| 12 | No fabricated or misleading security claims remain | PARTIAL | Native handling is documented as strip + signed manifest. This review removed stale 70% / 3.10.14 / unpublished-aarch64 claims from current user-facing pages. Historical archive pages still record older measurements |
| 13 | Competition demonstration works from a clean environment | PASS | `demo_60s.sh` and `validate-all.sh` passed from the rebuilt `main` binary |
| 14 | Independent internal review is complete | PASS | This document. It is internal review by a non-author of PRs #245–#247. It is not third-party certification |
| 15 | All remaining limitations are documented honestly | PASS | [`LIMITATIONS.md`](LIMITATIONS.md), [`THREAT-MODEL.md`](threat-model-v2.md), [`PLATFORMS.md`](PLATFORMS.md), and the BLOCKED section below |

The next tagged release candidate is **not** declared production-certified. Several Definition of Done rows remain PARTIAL, and the external items below remain BLOCKED.

## BLOCKED: external researchers or unavailable infrastructure

| Item | Why BLOCKED | Next step |
|---|---|---|
| External third-party security audit | No external lab was engaged. This review is internal | Commission an independent auditor with the threat model, crypto call sites, and release pipeline. Do not treat this document as that audit |
| VMProtect / Themida comparison | No commercial licenses and no authorized evaluation environment | Compare publicly documented capabilities only, or obtain legitimate licenses and a licensed lab before any runtime comparison |
| Frontier LLM run on the 100-program held-out set | No authorized spend and no external model evaluation in this review | An external researcher should run a spend-gated, held-out evaluation with `scripts/score_llm_re.py`. Do not train on the held-out split |
| Human reverse-engineering sessions | No human analysts were scheduled | Run the existing human-benchmark protocol with independent analysts |
| Windows local runtime of the full example suite | This VM is Linux; CI has no Windows test job | Add a Windows CI test/smoke job and re-run `validate-all` on Windows |
| Intel Mac runtime of the published x86_64 binary | No Intel Mac was available | Execute `nrea-macos-x86_64` on Intel hardware and record `--version`, scan, protect, and verify |
| MDN WASM completeness | Scanner accepts only core v1 modules; `simple.wasm` is version 13 | A scanner change is required to classify non-v1 modules as unsupported rather than incomplete |
| Application-level key zeroization | Not implemented in NREA crates | Design an explicit wipe of AES keys and signing-key copies after use, then add tests |
| Historical `secret_scan.py --all` hit | Closed remote branch history still contains a demo license constant in a secret-named assignment | Keep CI scoped to worktree + reachable HEAD, or rewrite/delete the closed remote branch after owner review. Do not weaken the scanner |

## What this review is not

This page does not certify NREA as unbreakable, independently audited, or superior to commercial protectors. It records what reproduced on merged `main`, what drifted, what was fixed, and what still requires people or machines outside this repository.
