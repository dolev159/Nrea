# Competitor matrix (Wave 1D)

This matrix reports fair, pinned, MEASURED comparisons where a tool was
installed and executed on this VM. Commercial protectors are documented
from vendor pages only. Runtime comparison for those products is
**NOT_MEASURED (no license)**.

NREA wins, ties, and losses are listed separately. A higher finding count
is not treated as higher accuracy.

Machine-readable results:
`benchmarks/results/competitor-summary.json`.
Method: `docs/research/EVALUATION-METHODOLOGY.md`.

Host: Linux 6.12, CPython 3.12.3, Node v22.24.0.
Generated: `2026-12-20T01:27:19Z`.

## Tools measured

| Tool | Version | Role in this matrix | Installed | Runtime |
|---|---|---|---|---|
| NREA | 1.3.1 | Release exposure scanner | yes, `cargo build --release --locked --bin nrea` | MEASURED |
| BLA (`bla-agents`) | 3.10.16 | `inspect-release` + `lint` | yes, `/tmp/nrea-tools/bla` | MEASURED |
| Gitleaks | 8.30.1 | Secret scanner | yes | MEASURED |
| TruffleHog | 3.100.2 | Secret scanner, `--no-verification` | yes | MEASURED |
| Syft | 1.58.0 | SBOM / SCA inventory | yes | MEASURED, exposure F1 **NOT_MEASURED** |
| Trivy | 0.77.0 | Vulnerability / SCA scanner | yes | MEASURED, exposure F1 **NOT_MEASURED** |
| VMProtect | vendor docs | Native virtualizer / packer | no | **NOT_MEASURED (no license)** |
| Themida | vendor docs 3.2.6.0 page | Native protector | no | **NOT_MEASURED (no license)** |
| PreEmptive Dotfuscator | vendor docs | .NET obfuscator | no | **NOT_MEASURED (no license)** |

BLA `inspect-release` `unverified-map-reference` on `dist/app.js` is
recorded and not scored as a hit or a false positive.

## Identical labeled input

Author-written 17-file synthetic release:

- 10 positives: standalone map, inline map, PDB, `.env`, private key,
  `docs/SOLUTION.md`, `docs/design-notes.md`, `src/game.js`,
  `config/dev.json`, `config/secrets.json`
- 7 negatives, including `.env.example` and `dist/app.js`

Two NREA scores are reported:

1. **Path-level all-labeled**: any non-`NREA-INT-001` finding on a positive
   path counts as a hit.
2. **Category-aware**: the finding rule must match the independent label.
   `NREA-ASSET-001` on `config/secrets.json` does not convert a secret miss
   into a true positive.

Shared intersection categories: source maps, inline maps, debug symbols,
dotenv secrets, private keys, internal docs, hardcoded secrets.

### MEASURED labeled scores

| Tool / scope | TP | FP | FN | TN | Precision | Recall | F1 | Time | Peak RSS |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| NREA path-level, all labeled | 10 | 0 | 0 | 7 | 1.00 | 1.00 | 1.00 | 0.005231 s | 7,016 KiB |
| NREA category-aware, all labeled | 9 | 0 | 1 | 7 | 1.00 | 0.90 | 0.947368 | same run | same run |
| NREA intersection | 7 | 0 | 1 | 7 | 1.00 | 0.875 | 0.933333 | same run | same run |
| NREA secrets only | 2 | 0 | 1 | 7 | 1.00 | 0.666667 | 0.80 | same run | same run |
| BLA inspect-release + lint, all labeled | 6 | 0 | 4 | 7 | 1.00 | 0.60 | 0.75 | 0.188718 s + 0.190366 s | 95,964 KiB inspect |
| BLA inspect-release + lint, intersection | 6 | 0 | 2 | 7 | 1.00 | 0.75 | 0.857143 | same runs | same runs |
| Gitleaks, secrets only | 2 | 0 | 1 | 7 | 1.00 | 0.666667 | 0.80 | 0.406645 s | 63,340 KiB |
| TruffleHog, secrets only | 0 | 0 | 3 | 7 | n/a | 0.00 | n/a | 2.061297 s | 207,488 KiB |

BLA hits: `.env`, `bin/game.pdb`, `dist/app.js.map`, `dist/inline.js`,
`docs/SOLUTION.md`, `keys/server.key`.
BLA misses: `src/game.js`, `config/dev.json`, `config/secrets.json`,
`docs/design-notes.md`.

Gitleaks hits: `.env`, `keys/server.key`.
Gitleaks miss: `config/secrets.json`.

NREA secret-rule miss: `config/secrets.json`. The JSON assignment
`"api_key": "..."` did not match `NREA-SEC-004`. Path-level scoring still
counted the file because `NREA-ASSET-001` fired on the filename.

TruffleHog produced 0 detections on these synthetic secrets with
`--no-verification`. Precision and F1 are undefined because TP+FP = 0.

Syft reported 1 component in 1.19985 s, peak RSS 184,740 KiB.
Trivy reported 2 results in 0.062643 s, peak RSS 111,120 KiB.
Neither output is an exposure-detection score.

## Coverage sample (finding counts, not accuracy)

Six generated scanner-corpus projects were scanned with NREA and BLA
`inspect-release`. Counts are not precision or recall.

| Project | NREA findings | NREA complete | NREA s | BLA findings | BLA status | BLA s |
|---|---:|---|---:|---:|---|---:|
| javascript-alpha | 14 | true | 0.005156 | 1 | partial | 0.179224 |
| typescript-charlie | 17 | true | 0.010519 | 1 | partial | 0.173898 |
| wasm-bravo | 17 | false | 0.004890 | 1 | partial | 0.175702 |
| godot-alpha | 16 | true | 0.006003 | 1 | partial | 0.176306 |
| native-alpha | 16 | true | 0.004933 | 1 | partial | 0.173062 |
| electron-alpha | 14 | true | 0.004775 | 1 | partial | 0.180897 |

NREA `wasm-bravo` is incomplete because of `bin/legacy-v13.wasm`. That is a
completeness loss, not a clean scan.

## Where NREA wins

- Category-aware labeled F1 0.947368 versus BLA all-labeled F1 0.75 and
  BLA intersection F1 0.857143.
- Detects shipped `src/game.js` and `config/dev.json`, which BLA missed on
  this tree.
- Detects `docs/design-notes.md`, which BLA lint did not flag here.
- Secret-slice F1 0.80 versus TruffleHog 0 detections.
- Labeled-tree scan time 0.005231 s versus BLA inspect 0.188718 s and
  Gitleaks 0.406645 s.
- Peak RSS 7,016 KiB versus BLA inspect 95,964 KiB, Gitleaks 63,340 KiB,
  and TruffleHog 207,488 KiB.
- Completeness reporting: 5 / 6 coverage samples complete; BLA
  inspect-release status was `partial` on all 6.

## Where NREA ties

- Secret-slice F1 0.80 with Gitleaks: both hit `.env` and
  `keys/server.key`, both missed `config/secrets.json`.
- Precision 1.00 and FP 0 with BLA and Gitleaks on this small labeled tree.
- BLA matches NREA on standalone maps, inline maps, PDB, `.env`, private
  key, and `docs/SOLUTION.md`.

## Where NREA loses

- Category-aware labeled recall 0.90 because `config/secrets.json` is a
  secret miss. Path-level F1 1.00 overstates that case.
- Intersection recall 0.875 for the same JSON secret miss.
- Scanner-corpus recall 0.954712: 37 readable JavaScript / Godot script
  files outside NREA's default source globs were missed. See
  `docs/research/EVALUATION-METHODOLOGY.md`.
- `wasm-bravo` scan completeness is false. BLA inspect-release on that
  sample was `partial` for other reasons; NREA still fail-closes the non-v1
  module.
- Default 1 MiB read cap, documented previously on Phaser 3.80.1, can make
  a large public scan incomplete until limits are raised.
- Syft and Trivy inventory packages and vulnerabilities. NREA scan is not
  an SCA replacement. Their exposure F1 is **NOT_MEASURED**.
- VMProtect, Themida, and PreEmptive document native or .NET hardening
  features that NREA does not claim. Those products were not executed.

## Commercial capability matrix (documented, not benchmarked)

Vendor pages fetched 2026-12-20 UTC. This is not a runtime comparison.

| Capability | VMProtect | Themida | PreEmptive Dotfuscator | NREA |
|---|---|---|---|---|
| Native code virtualization | documented for x86/x64/ARM64 and .NET | documented VM emulation of selected blocks | not the documented primary product | `.nrea`, marked JS, and a WASM subset only; native files are stripped/sealed, not lifted |
| Packing / encryption of binaries | documented | documented | .NET hardening, not a native packer | not a native packer |
| .NET renaming / control flow / string encryption | documented .NET support | not the documented primary product | documented | not a .NET obfuscator |
| Licensing / serials | documented RSA serial system | WinLicense is the licensing sibling | documented shelf-life controls | not a license server |
| Anti-debug / anti-VM | documented | documented | documented debug detection | out of scope by project boundary |
| Release exposure scan | not the documented primary product | not the documented primary product | not the documented primary product | yes |
| Signed integrity manifest | not the documented primary product | not the documented primary product | not the documented primary product | yes |
| Runtime comparison on this VM | **NOT_MEASURED (no license)** | **NOT_MEASURED (no license)** | **NOT_MEASURED (no license)** | MEASURED scan only |

Sources:

- https://vmpsoft.com/vmprotect/overview/
- https://www.oreans.com/Themida.php
- https://www.preemptive.com/products/dotfuscator/
- https://www.npmjs.com/package/bla-agents
- https://github.com/gitleaks/gitleaks
- https://github.com/trufflesecurity/trufflehog
- https://github.com/anchore/syft
- https://github.com/aquasecurity/trivy

## Reproduce

```sh
cargo build --release --locked --bin nrea
python3 benchmarks/competitors/run.py --nrea ./target/release/nrea
```

BLA 3.10.16, Gitleaks 8.30.1, TruffleHog 3.100.2, Syft 1.58.0, and Trivy
0.77.0 must be installed at the paths recorded by the runner, or those
tools are marked `NOT_MEASURED`.

## Limits

- The labeled tree is small and author-written.
- BLA, Gitleaks, TruffleHog, Syft, and Trivy are different products.
  Shared-category scores are the fair slice.
- One host, one recorded run per tool after the RSS helper fix.
- Detection accuracy is not protection efficacy.
- Commercial protector efficacy is **NOT_MEASURED**.
