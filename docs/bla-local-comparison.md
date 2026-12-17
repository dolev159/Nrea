# Preliminary local comparison: NREA vs BLA on first-party JS fixtures

Date: 2026-12-17 (UTC). **Scope: preliminary artifact comparison, no LLM runs.**
This is not an equivalent-condition reconstruction benchmark and does not declare a winner. It
records what happened when the externally installed `bla-agents` CLI (v3.10.13) was run on
temporary copies of two first-party synthetic fixtures, with the same functional tests and NREA
scanner applied to baseline and BLA-hardened directories.

Reproduction script: [`scripts/bla_local_comparison.py`](../scripts/bla_local_comparison.py)
Raw path-hygienic summary: [`benchmarks/raw/bla-local-comparison/summary.json`](../benchmarks/raw/bla-local-comparison/summary.json)
Related analysis: [competitive validation](competitive-validation.md) and
[competitive analysis](competitive-analysis.md).

## What was run

- BLA CLI: external `bla-agents` v3.10.13 (`dist/cli.js`), seed `20261217`, presets `balanced` and
  `bankrupt`, command `protect <fixture-release> -o <temp-output> --intensity <preset> --seed ...`.
  The BLA package was installed outside the repository in a temporary tool directory; its output
  artifacts are not committed.
- NREA: `nrea 0.9.0` release binary; `nrea scan --no-config` on baseline and BLA outputs (the
  optional gitleaks adapter was present on the host and ran during the scan).
- Functional checks: the fixture's own deterministic Node test (`11` checks for
  `js-protect-demo`, `23` checks for `js-protect-demo-large`).
- **NOT run:** LLM reconstruction tasks, human tasks, BLA's 16-target showcase, or any paid model
  calls. BLA's displayed token/cost numbers are self-reported/modeled by BLA and are recorded only
  as such in `summary.json`; they were not independently reproduced.

## Measured artifact results

| Fixture | Variant | `app.js` bytes | Functional test | NREA scan findings (rules) |
| --- | --- | ---: | --- | --- |
| `js-protect-demo` | baseline | 2,166 | PASS 11/11 | 2 (`NREA-ARCH-001` 1, `NREA-INT-001` 1) |
| `js-protect-demo` | BLA balanced | 99,252 (45.8x) | PASS 11/11 | 17 (`NREA-EXT-GITLEAKS` 14, `NREA-ARCH-001` 2, `NREA-INT-001` 1) |
| `js-protect-demo` | BLA bankrupt | 193,198 (89.2x) | PASS 11/11 | 41 (`NREA-EXT-GITLEAKS` 38, `NREA-ARCH-001` 2, `NREA-INT-001` 1) |
| `js-protect-demo-large` | baseline | 8,070 | PASS 23/23 | 3 (`NREA-ARCH-001` 2, `NREA-INT-001` 1) |
| `js-protect-demo-large` | BLA balanced | 118,548 (14.7x) | PASS 23/23 | 17 (`NREA-EXT-GITLEAKS` 14, `NREA-ARCH-001` 2, `NREA-INT-001` 1) |
| `js-protect-demo-large` | BLA bankrupt | 269,686 (33.4x) | PASS 23/23 | 41 (`NREA-EXT-GITLEAKS` 38, `NREA-ARCH-001` 2, `NREA-INT-001` 1) |

All NREA scans were `complete=true`; BLA protect exited `0` on all four runs. BLA's own console
output reported its modeled REA exposure score dropping to `2/100` and modeled token multipliers
from roughly 1,833x to 2,946x on these runs; these are **BLA self-reported/modeled** numbers, not
NREA measurements.

## Honest interpretation

1. **BLA preserved functional compatibility** on both fixtures under balanced and bankrupt presets
   while increasing `app.js` size substantially. NREA's `protect` stages files byte-identically and
   does not itself obfuscate JS; these tools solve different parts of the release problem.
2. **BLA's extra decoy/shield content triggered NREA's optional gitleaks adapter** (14 balanced /
   38 bankrupt `NREA-EXT-GITLEAKS` findings) while NREA's own built-in rules added only the
   architecture advisory and missing-manifest finding. This is consistent with public reporting
   that analyzer traps can also create detection signatures; it is not evidence of malicious intent
   and is reported here as an observed artifact interaction.
3. **No LLM or human resistance conclusion is possible from this run.** BLA's modeled token
   amplification and NREA's deterministic exposure oracle measure different things; an
   equivalent-condition LLM/human comparison would require authorized paid model calls and a
   pre-registered protocol (see [competitive validation](competitive-validation.md)).
4. **Where NREA is different, not universally better:** NREA contributes release-directory
   exposure scanning, staged cleanup/private archiving, deterministic manifests, Ed25519 and
   optional ML-DSA-65 signing, AES-256-GCM asset encryption, provenance, real-engine auditing
   (Unity/Godot/Addressables) and measured evidence. BLA contributes JS/Python source weaving,
   many format shields and decoy/budget traps, which NREA deliberately does not implement.
