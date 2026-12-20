# Fair 6-tool competitor comparison

Generated: `2026-12-20T14:35:38Z`  
Measurement: **MEASURED**  
NREA: `nrea 2.1.0`

Scores below are from the author-written labeled tree plus unseen
public labeled cases. Secret scanners are scored only on secret
categories. Syft is OUT_OF_SCOPE for secrets and exposure. BLA is
OUT_OF_SCOPE for CycloneDX SBOM generation.

## Tool versions

| Tool | Version | Status |
|---|---|---|
| nrea | `nrea 2.1.0` | EVALUATED |
| bla | `3.10.16` | EVALUATED |
| gitleaks | `8.30.1` | EVALUATED |
| trufflehog | `trufflehog 3.100.2` | EVALUATED |
| syft | `1.58.0` | EVALUATED |
| trivy | `0.77.0` | EVALUATED |

## CLI flags

- `nrea_scan`: `target/release/nrea --no-config scan <tree> --json <out>`
- `nrea_sbom`: `target/release/nrea --no-config sbom <tree> --output <out>`
- `bla`: `node /tmp/nrea-tools/bla/node_modules/bla-agents/dist/cli.js inspect-release <tree> --json && node /tmp/nrea-tools/bla/node_modules/bla-agents/dist/cli.js lint <tree> --json`
- `gitleaks`: `/home/ubuntu/.local/bin/gitleaks detect --no-git --redact --source <tree> --report-format json --report-path <out>`
- `trufflehog`: `/home/ubuntu/.local/bin/trufflehog filesystem <tree> --json --no-update --no-verification`
- `syft`: `/home/ubuntu/.local/bin/syft scan dir:<tree> -o cyclonedx-json -q`
- `trivy_secrets`: `/home/ubuntu/.local/bin/trivy fs --quiet --format json --scanners secret <tree>`
- `trivy_sbom`: `/home/ubuntu/.local/bin/trivy fs --quiet --format cyclonedx <tree>`

## Labeled-tree scores

- NREA path-level all-labeled: TP 10 / FP 2 / FN 0 / TN 5 / F1 0.909091 / 1.672654 s / RSS 185032 KiB
- NREA category-aware: TP 9 / FP 2 / FN 1 / TN 5 / F1 0.857143 / 1.672654 s / RSS 185032 KiB
- NREA intersection: TP 7 / FP 0 / FN 1 / TN 7 / F1 0.933333 / 1.672654 s / RSS 185032 KiB
- NREA secrets: TP 2 / FP 0 / FN 1 / TN 7 / F1 0.8 / 1.672654 s / RSS 185032 KiB
- BLA all-labeled: TP 6 / FP 0 / FN 4 / TN 7 / F1 0.75
- BLA intersection: TP 6 / FP 0 / FN 2 / TN 7 / F1 0.857143
- BLA SBOM: **OUT_OF_SCOPE**
- gitleaks secrets: TP 2 / FP 0 / FN 1 / TN 7 / F1 0.8 / 0.408436 s / RSS 64748 KiB
- trufflehog secrets: TP 0 / FP 0 / FN 3 / TN 7 / F1 None / 1.977444 s / RSS 207104 KiB
- trivy secrets: TP 2 / FP 0 / FN 1 / TN 7 / F1 0.8 / 0.062053 s / RSS 111116 KiB
- syft SBOM: status EVALUATED; components 2; CycloneDX valid True; 0.91008 s; secrets/exposure **OUT_OF_SCOPE**
- trivy SBOM: components 0; CycloneDX valid True; 0.056405 s
- nrea SBOM: components 17; CycloneDX valid True; 0.002555 s; inventory kind file

## Unseen public labeled cases

### secrets

| Tool | Scope | TP | FP | FN | TN | F1 | Seconds |
|---|---|---:|---:|---:|---:|---:|---:|
| nrea | MEASURED | 1 | 0 | 0 | 56 | 1.0 | 11.655577 |
| gitleaks | MEASURED | 1 | 0 | 0 | 56 | 1.0 | 3.102033 |
| trufflehog | MEASURED | 1 | 1 | 0 | 55 | 0.666667 | 12.331517 |
| trivy | MEASURED | 0 | 0 | 1 | 56 | None | 1.103767 |
| syft | OUT_OF_SCOPE |  |  |  |  |  |  |
| bla | OUT_OF_SCOPE |  |  |  |  |  |  |

### exposure

| Tool | Scope | TP | FP | FN | TN | F1 | Seconds |
|---|---|---:|---:|---:|---:|---:|---:|
| nrea | MEASURED | 102 | 6 | 0 | 50 | 0.971429 | 11.655577 |
| bla | MEASURED | 28 | 2 | 74 | 54 | 0.424242 | 3.227123 |
| trivy | OUT_OF_SCOPE |  |  |  |  |  |  |
| gitleaks | OUT_OF_SCOPE |  |  |  |  |  |  |
| trufflehog | OUT_OF_SCOPE |  |  |  |  |  |  |
| syft | OUT_OF_SCOPE |  |  |  |  |  |  |

## Unseen SBOM sample

| Tree | Tool | Components | CycloneDX valid | Seconds | Scope |
|---|---|---:|---|---:|---|
| `jquery-npm-3.7.1` | nrea | 125 | True | 0.004613 | MEASURED |
| `jquery-npm-3.7.1` | syft | 0 | True | 0.974069 | MEASURED |
| `jquery-npm-3.7.1` | trivy | 0 | True | 0.056518 | MEASURED |
| `jquery-npm-3.7.1` | bla | None | None | None | OUT_OF_SCOPE |
| `preact-npm-10.26.4` | nrea | 134 | True | 0.005189 | MEASURED |
| `preact-npm-10.26.4` | syft | 0 | True | 1.026009 | MEASURED |
| `preact-npm-10.26.4` | trivy | 0 | True | 0.056273 | MEASURED |
| `preact-npm-10.26.4` | bla | None | None | None | OUT_OF_SCOPE |
| `serde-json` | nrea | 94 | True | 0.003893 | MEASURED |
| `serde-json` | syft | 11 | True | 0.857956 | MEASURED |
| `serde-json` | trivy | 0 | True | 0.055346 | MEASURED |
| `serde-json` | bla | None | None | None | OUT_OF_SCOPE |

## Coverage sample (finding counts, not accuracy)

| Project | NREA findings | NREA complete | NREA s | BLA findings | BLA status | BLA s |
|---|---:|---|---:|---:|---|---:|
| `javascript-alpha` | 18 | True | 1.71185 | 1 | partial | 0.188108 |
| `typescript-charlie` | 19 | True | 1.671371 | 1 | partial | 0.17124 |
| `wasm-bravo` | 21 | True | 1.651205 | 1 | partial | 0.168509 |
| `godot-alpha` | 19 | True | 1.671541 | 1 | partial | 0.165838 |
| `native-alpha` | 18 | True | 1.772796 | 1 | partial | 0.174806 |
| `electron-alpha` | 18 | True | 1.812929 | 1 | partial | 0.174961 |

## Commercial protectors

- vmprotect: **NOT_MEASURED** — NOT_MEASURED (no license): VMProtect is a commercial native protector and was not installed or executed on this VM.
- themida: **NOT_MEASURED** — NOT_MEASURED (no license): Themida is a commercial native protector and was not installed or executed on this VM.
- preemptive: **NOT_MEASURED** — NOT_MEASURED (no license): PreEmptive Dotfuscator is a commercial .NET obfuscator and was not installed or executed on this VM.

## Reproduce

```sh
cargo build --release --locked --bin nrea
python3 benchmarks/competitors/run.py --nrea ./target/release/nrea
```

