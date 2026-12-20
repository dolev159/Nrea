# Competition demonstration

This page is the historical 1.2.0 judge walkthrough. Current competition materials, including a Wave 2 nine-step run on Atlas Board with `nrea 1.3.1`, live under [docs/competition/](competition/SUBMISSION.md). Numbers below remain the earlier MEASURED 1.2.0 sample-game run unless marked otherwise.

## Why NREA matters

Game and app releases leak the materials that make reconstruction cheap: source files, source maps, PDBs, development configs, and notes. NREA is a local, MIT-licensed CLI that:

1. scans the artifact you are about to ship,
2. stages a cleaner copy without touching the original,
3. virtualizes a documented logic subset into a signed bytecode module,
4. seals native binaries with symbol stripping and an Ed25519 integrity manifest,
5. fails closed when a signed file changes.

It does not claim that client code is impossible to reverse. Secrets and economy rules belong on a server.

## 60-second live demonstration

Prerequisite: `cargo build --release -p nrea-cli` (compile time is not part of the 60 seconds).

```bash
bash scripts/demo_60s.sh ./target/release/nrea
```

What the audience sees on `fixtures/sample-game`, MEASURED with `nrea 1.2.0`:

| Step | Result |
|---|---|
| BEFORE `nrea scan` | 7 findings (3 high): source map, development config, shipped C source, PDB, design notes, missing manifest |
| `protect --vm --sign-key` | 3 logic files become `.nreavm`; findings 7 → 0 |
| `vm run check_license 424242` | `1` |
| `verify --require-signature` | OK, signature valid and trusted |
| Flip one byte of `game.dat` | verify FAILED, `[modified] game.dat` |

The script prints `DEMO_60S: PASS` and exits 0. On this machine the script body finished in under one second after the binary existed.

Narration:

> This folder is a tiny game release that accidentally shipped its source map, a development config, a PDB, and a C file. NREA fails the scan. Protect virtualizes the license, rules, and score modules, signs the tree, and the rescan is clean. The license check still returns 1. Changing one byte fails verification.

## Three-minute presentation script

Aim for about three minutes. Speak the narration yourself. Show the terminal, not a mock.

**0:00 — Problem.** Players and competitors receive every byte of a client. The expensive mistakes are accidental: source maps, symbols, and design notes. NREA is the check that runs before that upload.

**0:30 — What it is.** One Rust CLI. Scan, stage, virtualize the documented subset, sign, verify. Show [architecture-overview.md](architecture-overview.md). Say plainly: native executables are stripped and sealed, not lifted into the VM.

**1:00 — Live demo.** Run `bash scripts/demo_60s.sh ./target/release/nrea`. Point at 7 → 0, the VM result `1`, and the tamper failure.

**1:50 — Evidence, with limits.** Show [docs/charts/llm-re-resistance-tiers.png](charts/llm-re-resistance-tiers.png). On the 100-program suite, the static extractor recovered functionally equivalent logic on 100/100 plaintext and 100/100 hex-obfuscated programs, and 0/100 sealed VM modules. The authorized runtime oracle still executed 100/100 sealed modules. A live frontier LLM run on this suite is NOT MEASURED. The historical five-target 70% scores were a wording-match artifact; see [benchmark-methodology-v2.md](benchmark-methodology-v2.md). Show [docs/charts/nrea-vs-bla-f1.png](charts/nrea-vs-bla-f1.png): labeled F1 1.00 for NREA versus 0.857 for BLA 3.10.15 on all labeled categories. That corpus is author-written and is not independent accuracy.

**2:30 — Close.** Platform samples under `examples/` cover Unity, Unreal, Godot, Electron, WASM, Rust, .NET, JavaScript, Android, and desktop natives. `bash examples/validate-all.sh` is the reproducible before/after. NREA is useful because the check is local, scriptable, and honest about what it does not do.

## Judge-friendly technical summary

- **Language:** Rust workspace, `nrea` CLI, version 1.2.0.
- **License:** MIT.
- **Scan:** deterministic release-exposure rules plus bounded PCK, pak, JAR, WASM, and PE/ELF/Mach-O metadata readers.
- **Protect:** staged copy, private archive, SHA-256 manifest, optional Ed25519 signature.
- **VM:** per-build opcode map, AES-256-GCM payload, Ed25519 module signature, runtime self-checksum. Inputs are `.nrea`, marked JS, and a WASM i32/i64 subset.
- **Native:** strip debug/symbol metadata where safe; `nrea-native-integrity.json` signed with Ed25519. Not native virtualization.
- **Reports:** JSON schema 1.0, SARIF 2.1.0, HTML.
- **CI:** reusable workflow `.github/workflows/nrea-reusable-check.yml` and `integrations/github-actions/`.
- **Charts:** `python3 scripts/generate_charts.py` reads committed JSON and writes `docs/charts/`.

## Reproducible before/after

```bash
cargo build --release -p nrea-cli
bash scripts/demo_60s.sh ./target/release/nrea
python3 examples/build_artifacts.py
bash examples/validate-all.sh
python3 scripts/generate_charts.py
```

Example before/after findings, MEASURED on Linux with `nrea 1.2.0`:

| Sample | Before | After `protect --vm` |
|---|---:|---:|
| Unity layout | 8 | 1 |
| Unreal layout + pak | 7 | 3 |
| Godot layout + PCK | 8 | 5 |
| Electron unpacked | 5 | 0 |
| WebAssembly | 6 | 0 |
| Rust debug ELF | 6 | 2 |
| .NET layout | 5 | 0 |
| JavaScript / TypeScript | 5 | 0 |
| Android unpacked | 6 | 1 |
| Linux ELF | 6 | 2 |
| Windows synthetic PE | 7 | 1 |
| macOS synthetic bundle | 7 | 3 |

Leftover findings are documented in each sample README. They are archive contents NREA does not rewrite, build-setting posture, or native metadata the stripper did not clear.

## Independent evaluation process

Anyone can repeat the commands above without an account, a network call, or an LLM. The scoring scripts and raw JSON are in the repository:

- `benchmarks/results/nrea-vs-bla.json`
- `benchmarks/results/detection-metrics-synthetic.json`
- `benchmarks/results/public-corpus.json`
- `benchmarks/results/vm-resistance.json`
- `benchmarks/llm-re-resistance.md`
- `benchmarks/llm-re-benchmark/suite/results/baseline-summary.json`
- `benchmarks/competitor/comparison.json`

How to judge a claim:

1. Reproduce the command and compare the exit code and counts.
2. If the number is not in a committed JSON or in a command you ran, treat it as unmeasured.
3. Author-labelled corpora show regression behavior. They are not a third-party accuracy study.
4. Public-corpus counts are not precision or recall. Incomplete scans are labelled incomplete.
5. This repository's own review is not an external certification. A third-party audit is NOT DONE.

Read [LIMITATIONS.md](LIMITATIONS.md) and [threat-model-v2.md](threat-model-v2.md) before scoring protection claims.
