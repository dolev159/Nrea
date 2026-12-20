# Production readiness

Assessment date: 2026-12-19  
Tree: workstream A on top of `c124bc48414fc299e5226a1e8824e1537e0f630f`  
This is an engineering self-assessment. It is independent third-party certification only after an external review.

## Verdict

NREA 1.3.1 is usable as a local, offline release-audit and integrity CLI on Linux x86_64 when operators treat scan completeness, signatures, and server-side authority as required controls. It is ready for continued open-source use with the limitations below. It is not a claim of absolute reverse-engineering resistance, native machine-code virtualization, or production certification on every platform. This page is an engineering self-assessment, not third-party certification. See [V2-RELEASE-READINESS.md](V2-RELEASE-READINESS.md).

## What is in place

- Offline CLI with documented exit codes 0/1/2/3
- Bounded directory walks, archive parsers, and VM resource limits
- Fail-closed handling for malformed policies, keys, manifests, VM modules, and oversized inputs
- SHA-256 manifests and Ed25519 signatures with trusted-key checks
- AES-256-GCM asset envelopes
- SARIF 2.1.0 and HTML reports, including `--format sarif` and `--format html`
- File-inventory SBOM plus a reproducible workspace dependency SBOM
- `cargo audit` gate and locked CI builds
- Reproducible performance measurements in `benchmarks/performance/`

## Measured performance (Linux x86_64)

Source: `benchmarks/performance/RESULTS.md` and `benchmarks/performance/raw/*.json`.

Machine: Linux 6.12.120+, Intel Xeon, 4 logical CPUs, 16387308 KiB RAM, Python 3.12.3, rustc 1.100.1.

| Workload | Median wall | Notes |
|---|---:|---|
| Startup (`nrea --no-config --version`) | 0.001260 s | Peak RSS 18156 KiB |
| Small scan (`fixtures/generic-release`) | 0.0035 s | 11 files |
| Medium synthetic scan | 0.0097 s | 401 files, 819267 bytes |
| Large synthetic scan | 0.0860 s | 4001 files, 16384067 bytes |
| Protect small fixture | 0.0058 s | Output/source ratio 2.4012 |
| 4-worker concurrent medium scans | 0.0448 s for 8 jobs | 178.59 jobs/s |
| VM protected run | 0.004495 s | Correctness PASS; run/eval overhead 3.57 |

Before/after wall-clock deltas versus the baseline `c124bc4` release binary are recorded in `RESULTS.md`. Those deltas are measurements. They are not published as speedups.

Allocator counts were not measured. Synthetic `.dat` trees are not commercial game builds.

## Security and integrity posture

| Control | Status | Notes |
|---|---|---|
| Trusted signature required when policy demands it | Pass | Missing or untrusted signatures fail verification |
| Path traversal / symlink refusal | Pass | Walk and key/config readers reject links and unsafe relative paths |
| VM module authenticity | Pass | Ed25519 signature required before decrypt/run |
| VM confidentiality | Limited | AES-256-GCM protects the payload; XOR wrapping of the AES key is obfuscation |
| Native protection | Limited | Debug/symbol strip plus signed hashes; machine code is not lifted into the VM |
| Client-side secrets | Out of scope as a trust boundary | Scan reports exposure; authoritative checks belong on a server |
| Supply chain | Pass for current lockfile | `cargo audit --deny warnings` is clean after the dalek 5.1.0 upgrade |
| Debugger checks | Best-effort | Probe failure currently returns “not present” (P2-01) |

## Platform status

| Platform | This workstream | Notes |
|---|---|---|
| Linux x86_64 | Full local gates executed | fmt, Clippy, tests, release build, audit, performance suite |
| Linux aarch64 | CI job exists | Not re-executed in this local session |
| macOS arm64 | CI job exists | Not re-executed in this local session |
| macOS x86_64 | Cross-build assertion in CI | Runtime on Intel Macs remains a CI/release concern |
| Windows | Existing support-matrix claims | Not re-executed in this local session |

## Operational limitations

- Scan completeness can be false when archives are truncated, encrypted, compressed, or unread. Use `--fail-on-incomplete` in release gates.
- Built-in Unreal and IoStore adapters inspect bounded metadata and selected text; they do not decrypt or decompress payloads.
- `nrea protect` stages a copy. The source tree is left unchanged.
- Unsigned manifests provide integrity only. Authenticity requires `--sign-key` and a trusted `--public-key`.
- HTML/SARIF are generated from the same finding set as JSON. SARIF rule text currently keeps the first title for a repeated rule id.
- README and CHANGELOG updates are deferred until the parallel workstream PRs merge.

## Release checklist

- [x] Format, Clippy `-D warnings`, workspace tests, release build
- [x] Dependency audit clean on the updated lockfile
- [x] SARIF, HTML, file SBOM, workspace SBOM
- [x] Deterministic scan JSON (timestamp excluded) and deterministic SBOM with `SOURCE_DATE_EPOCH`
- [x] Malformed-input and resource-limit tests
- [x] Performance suite with raw JSON and machine specs
- [ ] Dedicated schemas for verify/compare/benchmark/doctor
- [ ] Fail-closed debugger probe
- [ ] Independent third-party review (phase 9)

## Related documents

- [Engineering status and backlog](ENGINEERING-STATUS.md)
- [Quality gates](QUALITY-GATES.md)
- [Performance results](../benchmarks/performance/RESULTS.md)
- [Support matrix](support-matrix.md)
- [Threat model](threat-model.md)
