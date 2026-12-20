# Competitor comparison

This document reports a detection comparison against BLA and records
commercial protectors only as a documented capability matrix. It does not
claim that NREA is a native virtualizer, DRM system, or anti-debug product.

Raw MEASURED data: [`benchmarks/competitor/comparison.json`](../benchmarks/competitor/comparison.json).

Reproduce:

```sh
cargo build --release --locked -p nrea-cli
npm install --ignore-scripts bla-agents@3.10.15
python scripts/compare_competitors.py --nrea ./target/release/nrea \
  --bla-cli ./node_modules/bla-agents/dist/cli.js
python scripts/compare_public_corpus.py --nrea ./target/release/nrea \
  --bla-cli ./node_modules/bla-agents/dist/cli.js \
  --policy benchmarks/competitor/scan-complete.policy.json \
  --out benchmarks/competitor/public-corpus-raised.json
python scripts/test_compare_competitors.py
```

Host for the recorded run: Linux 6.12, CPython 3.12.3, Node v22.24.0,
`nrea 1.2.0`, `bla-agents 3.10.15`.

> Historical comparison. Current pinned matrix, including NREA 1.3.1 category-aware F1 0.947368 and BLA 3.10.16, is [research/COMPETITOR-MATRIX.md](research/COMPETITOR-MATRIX.md).

## What is being compared

NREA `scan` and BLA are not the same product.

- NREA scans a release tree for shipped source, maps, debug symbols, dotenv
  files, internal docs, selected secrets, metadata, and WASM custom-section
  names.
- BLA `inspect-release` documents a read-only map / JS / TS / CSS exposure
  check.
- BLA `lint` adds packaging-gate findings, including dotenv, debug symbols,
  private keys, and solution writeups.

A fair score therefore has two layers:

1. **Intersection categories** both tools can reasonably be asked to detect:
   source maps, inline maps, debug symbols, dotenv files, private keys,
   internal writeups, hardcoded secrets.
2. **Full labeled categories**, which also include shipped source files.
   Missing those is a BLA capability gap, not an inspect-release bug.

Finding counts on public trees are not accuracy scores.

## Labeled corpus

`scripts/compare_competitors.py` materializes a 14-file authorized tree:

- 8 positives: `.map` with `sourcesContent`, inline map, `.pdb`, `.env`,
  private-key file, `docs/SOLUTION.md`, `src/game.js`, `config/dev.json`
- 6 clean decoys, including `.env.example` and `dist/app.js`, which only
  references a map

This corpus was written by the NREA authors. Perfect scores on it are not an
independent real-world precision estimate. An earlier scoring pass marked
`config/dev.json` and `dist/app.js` as ignored; that hid a real NREA
development-config hit and a BLA map-reference advisory. Those files are now
scored.

### MEASURED labeled results

| Tool / scope | TP | FP | FN | TN | Precision | Recall | F1 | FPR | FNR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| NREA, all labeled categories | 8 | 0 | 0 | 6 | 1.00 | 1.00 | 1.00 | 0.00 | 0.00 |
| NREA, intersection | 6 | 0 | 0 | 8 | 1.00 | 1.00 | 1.00 | 0.00 | 0.00 |
| BLA inspect-release + lint, intersection | 6 | 0 | 0 | 8 | 1.00 | 1.00 | 1.00 | 0.00 | 0.00 |
| BLA inspect-release + lint, all labeled categories | 6 | 0 | 2 | 6 | 1.00 | 0.75 | 0.857 | 0.00 | 0.25 |

BLA's misses on the full labeled set are `src/game.js` and `config/dev.json`.
BLA `inspect-release` found the standalone and inline maps, and also emitted
an `unverified-map-reference` on `dist/app.js`. That advisory is recorded and
is not scored as a source-map hit or as a false positive. BLA `lint` found
the dotenv file, PDB, private key, and solution writeup. Neither BLA command
flagged the shipped `src/` JavaScript file or `config/dev.json`.

NREA reported 9 findings on this tree: the 8 labeled exposures plus
`NREA-INT-001` for the missing integrity manifest. The manifest finding is
excluded from exposure scoring.

NREA scan completeness on the labeled tree: complete, 0.0105 s, peak RSS
0.20 MiB. BLA inspect-release status: complete, 0.1940 s, peak RSS 91.22 MiB.
BLA lint: 0.1963 s, peak RSS 89.18 MiB, exit 2 because lint gates failed.

## Incomplete public scans

Previous public-corpus output reported NREA `complete: false` for MDN
WebAssembly examples and Phaser 3.80.1.

### MDN WebAssembly examples

Root cause, MEASURED: `other-examples/simple.wasm` is 78 bytes and starts
with `00 61 73 6d 0d 00 00 00`. That is WebAssembly magic with version 13,
not core version 1 (`01 00 00 00`). NREA's WASM inspector accepts only core
v1 modules and fail-closes the scan as incomplete. The other 25 `.wasm`
files in the pinned archive are core v1.

This is not a timeout and not a file-size cap. Raising
`max_file_read_bytes` does not make the scan complete. The incomplete flag
is the scanner refusing to treat a non-v1 module as inspected. A scanner
change would be required to classify that file as unsupported rather than
incomplete; that code is outside this workstream.

BLA inspect-release on the same tree: status `complete`, 0 findings, 13
files inspected. BLA does not attempt WASM metadata inspection here.

### Phaser 3.80.1

Root cause, MEASURED: default NREA policy sets `max_file_read_bytes` to
1 MiB. 28 text-like files exceeded that cap, including `dist/phaser.js`
(7,773,269 bytes), several Spine plugin bundles and maps, `types/phaser.d.ts`
(6,067,254 bytes), and `types/phaser.json` (46,348,216 bytes). Those files
were skipped, so the scan was incomplete.

Resolution used in this comparison: scan again with
`benchmarks/competitor/scan-complete.policy.json`, which raises
`max_file_read_bytes` to 64 MiB. MEASURED result: 2,355 files, 0 skipped,
`complete: true`, still 2,085 findings. Finding count did not change because
the skipped files were runtime bundles, maps already flagged by extension,
or type declaration files; the incomplete flag was about unread content, not
missing path rules.

BLA inspect-release on Phaser remains `partial` with 41 limitations, many of
them `read-size-limit`. BLA `lint` also reported a walk truncation at 48
files on this tree.

## Phaser 2,085 findings: manual validation

MEASURED composition after the complete scan:

| Rule | Count | Manual reading |
|---|---:|---|
| `NREA-SRC-001` | 2,069 | shipped source paths |
| `NREA-MAP-001` | 15 | source-map files |
| `NREA-INT-001` | 1 | missing integrity manifest on `.` |

Duplicate finding ids: 0. Unique `(rule_id, path)` pairs: 2,085.

Of the 2,069 source findings, 1,993 sit under `src/`. A 20-file systematic
sample all existed, were `.js`/`.ts` source, and began with a comment header.
Example: `src/cameras/2d/Camera.js` is a 33,531-byte source file with an
author/license header.

All 15 map findings existed and contained a `"mappings"` field. 8 of 15
contained `sourcesContent`. 6 of 15 embedded webpack or absolute build paths,
including a `/Users/...` path in
`plugins/spine4.1/dist/SpineCanvasPluginDebug.js.map`.

The 2,085 count is therefore not duplicate noise. It is mostly one finding
per shipped Phaser source file in the npm package. That is a true exposure
under NREA's shipped-source policy. It is also a noisy headline if read as
"2,085 secrets". `NREA-INT-001` is expected on an unsigned third-party tree
and is not a leaked credential. `dist/phaser.js` is a runtime bundle and is
not counted as `NREA-SRC-001`.

BLA inspect-release reported 16 Phaser findings, consistent with its map
scope rather than with NREA's per-source-file rule.

## Public corpus completeness and cost

MEASURED, raised NREA limits unless noted.

| Corpus | NREA findings | NREA complete | NREA time | NREA peak RSS | BLA inspect findings | BLA status | BLA time | BLA peak RSS |
|---|---:|---|---:|---:|---:|---|---:|---:|
| MDN WASM examples | 5 | false | 0.0105 s | 0.10 MiB | 0 | complete | 0.1834 s | 92.14 MiB |
| Electron minimal repro | 2 | true | 0.0106 s | 0.30 MiB | 0 | complete | 0.1738 s | 88.35 MiB |
| Phaser 3.80.1 | 2085 | true | 0.4380 s | 158.81 MiB | 16 | partial | 0.3658 s | 134.16 MiB |
| Godot demo projects | 50 | true | 0.3479 s | 13.14 MiB | 0 | complete | 0.2952 s | 104.35 MiB |

Default-limit Phaser scan: 0.2354 s, 24.73 MiB, incomplete, 28 skipped files.

GitHub `codeload` zip SHA-256 values for MDN, Electron, and Godot did not
match the earlier download pins. The extracted folder names still contain the
pinned commits `49a0e4ce800c64f5365e56745b53163bc252c25a`,
`0ad340c06a39e75ea804c7cdeb3e0c3d17f47ebd`, and
`64e8cd6dd1495acf1dfa1461d632b9b18abeab0e`. The Phaser npm tarball matched
its pin. GitHub zip bytes are not a stable content hash.

These timings are one run on one machine. Small trees are dominated by
process start. Peak RSS is sampled from `/proc` every 10 ms and can miss
short spikes. BLA's Node process starts near 90 MiB even on tiny trees.

Godot demo projects are a public source tree, not a cooked player export.

## Supported formats, installation, CI

MEASURED or directly observed in this environment:

| Topic | NREA | BLA 3.10.15 |
|---|---|---|
| Install | `cargo build --release -p nrea-cli`; this VM first needed a current stable Rust because Cargo 1.83 could not parse a locked `clap` crate that requires `edition2024` | `npm install --ignore-scripts bla-agents@3.10.15` succeeded in under 1 s; 18 packages; Node `^22.23.4` or `>=24` required |
| Scan CLI | `nrea scan <dir> --json out.json` | `bla inspect-release <dir> --json` and `bla lint <dir> --json` |
| Maps / inline maps | yes | yes, inspect-release |
| Shipped `src/**/*.js` | yes | not observed on the labeled tree |
| WASM custom-section names | yes, core v1 only | inspect-release did not report WASM metadata on the MDN tree |
| Dotenv / PDB / PEM / writeups | yes | yes, via lint on the labeled tree |
| Completeness reporting | yes, skipped files and notes | inspect-release `status` and `limitations` |
| CI | repository GitHub Actions run `nrea scan` smoke tests | npm CLI; no BLA GitHub Action was executed here |
| SARIF | `nrea scan --sarif` exists | not measured |

NREA also ships protect/verify/VM commands. Those are outside this detection
comparison. BLA `protect` / `harden` advertise Counter-REA transforms,
including optional LLM directives. Those transforms were not executed here
and are not scored.

## Other open-source tools

Gitleaks, TruffleHog, and detect-secrets were not installed in this
environment. Their precision/recall on these corpora is **NOT MEASURED**.
They are secret scanners, not full release-exposure scanners, so a later
comparison should score them only on secret categories.

## Commercial capability matrix (documented, not benchmarked)

VMProtect and Themida were not installed. No license was purchased. The
table records vendor documentation fetched on 2026-12-19 UTC. It is not a
benchmark.

| Capability | VMProtect (vendor docs) | Themida (vendor docs) | NREA (this repository) |
|---|---|---|---|
| Native code virtualization | documented for x86/x64/ARM64 and .NET | documented VM emulation of selected blocks | `.nrea`, marked JS, and a WASM subset only; native files are stripped/sealed, not lifted |
| Packing / encryption of binaries | documented | documented | not a native packer |
| Licensing / serials | documented RSA serial system | WinLicense is the licensing sibling | not a license server |
| Anti-debug / anti-VM | documented | documented | out of scope by project boundary |
| Release exposure scan | not the documented primary product | not the documented primary product | yes |
| Signed integrity manifest | not the documented primary product | not the documented primary product | yes |
| Independent public resistance benchmark | not fetched | vendor page itself notes dump/unpack risk | synthetic MEASURED suites only |

Sources:

- https://vmpsoft.com/vmprotect/overview
- https://www.oreans.com/Themida.php
- https://www.npmjs.com/package/bla-agents
- https://github.com/qybaihe/bla/blob/main/docs/cli-and-mcp.md

## Negative results and competitor advantages

- BLA matches NREA on the labeled intersection categories in this small
  corpus.
- BLA missed the labeled development config and the shipped source file.
- BLA inspect-release is narrower and completed the MDN tree that NREA marks
  incomplete because of one non-v1 WASM module.
- BLA's documented mission is Counter-REA hardening, which NREA does not
  attempt.
- NREA reports shipped source files that BLA did not flag on the labeled
  tree or, at inspect-release scope, on Phaser.
- NREA's default 1 MiB read cap made the Phaser scan incomplete until the
  comparison policy raised the limit.
- NREA finding counts on Phaser are large because the npm package ships its
  source tree.
- No commercial protector was benchmarked.

## Limits

- Labeled corpus is small and author-written.
- Public trees have no independent human labels except the manual samples
  above.
- One host, one run, sampled RSS.
- BLA versions move quickly; this run pins 3.10.15.
- Detection accuracy is not protection efficacy.
