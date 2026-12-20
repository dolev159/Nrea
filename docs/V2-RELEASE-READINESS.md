# V2 release readiness

Independent internal review date: 2026-12-20.  
Reviewer role: Wave 2 Independent Internal Final Reviewer. This review did not implement Wave 1.  
Baseline: `main` at `17e9a4c13c0f12c8e7b133ce51703dc826e79b48` after PRs #251, #252, #253, and #254.  
Workspace version: **2.0.0**.  
This document is an **internal AI review**. It is **not** independent third-party certification and not a published release.

## Verdict

Owner authorization was granted on 2026-12-20 to promote NREA from `2.0.0-rc.1` to stable `v2.0.0` as the new Latest GitHub Release. This tree records that authorization and bumps the workspace to `2.0.0`. It is not tagged yet. No GitHub Release was published from this branch. Competition materials were not submitted. After this PR merges, tag `v2.0.0` on `main`. The tag workflow must run the signing step and publish `v2.0.0` as Latest. `--prerelease` must not be set for `v2.0.0`.

NREA remains a local defensive CLI. Client-side protection is not absolute secrecy.

## What Wave 2 independently confirmed

- Format, Clippy, version consistency, and secret scans passed on the clean Wave 1 merge.
- Five consecutive `cargo test --workspace` runs: 473 passed / 0 failed each time.
- Documented CLI commands ran. Live JSON matched `schemas/`.
- Three original real-world apps completed scan, `protect --vm`, verify, smoke, and tamper rejection.
- Scanner corpus headline metrics matched the committed Wave 1D numbers.
- Scientific eval headline rates matched across three seeds.
- Scalability completed; timings differed from the committed run and are reported as a separate MEASURED host result.
- `bash scripts/demo_60s.sh` printed `DEMO_60S: PASS`.
- `bash examples/validate-all.sh` printed `ALL EXAMPLES: PASS`.

## Defects found and handled

| ID | Severity | Finding | Action |
|---|---|---|---|
| W2-P2-01 | P2 | `scripts/validate-schemas.py` default CI run checked 1 file and did not load dedicated scan/verify/doctor/SARIF schemas | Fixed in this PR; tests added |
| W2-P2-02 | P2 | Current-facing docs still claimed 444 tests, 1.2.0 as current, missing schemas, and no Windows `cargo test` | Reconciled in this PR |
| W2-P3-01 | P3 | Cask Meter post-protect scan incomplete due to empty ELF `.gnu_debuglink` | Documented; fail-closed behavior kept |
| W2-P3-02 | P3 | Historical sample READMEs still say MEASURED with `nrea 1.2.0` | Left as historical measurements; examples index notes the 1.3.1 rerun |

No P0 or P1 product defect was confirmed.

## Internal review versus third-party certification

Wave 2 re-ran commands from a cloud checkout and edited documentation. That is internal engineering review by an AI agent. It does not replace an external security audit, a licensed-lab evaluation, or a human analyst study. Those remain **NOT_MEASURED** or **NOT DONE**.

## PR #243 and `cursor/*` branches

Cited from [`scripts/branch-audit-report.md`](../scripts/branch-audit-report.md). Owner authorization was granted on 2026-12-20 to close PR #243 and delete the leftover `cursor/*` branches. That cleanup is performed on GitHub, not by rewriting this repository history.

1. Do not merge PR #243. It is conflicting and would rewind later releases.
2. Close #243 as superseded by #242/#244 and later releases.
3. Delete the leftover branches `cursor/flagship-anti-re-72d5`, `cursor/flagship-anti-re-clean-72d5`, `cursor/launch-ready-anti-re-8635`, and `cursor/v1.2.0-vm-launch-d245`.
4. Do not rewrite `main` history to chase the historical secret-scan hit.

The Wave 1 audit was taken at `537c16b`. Wave 2 left those refs untouched pending authorization. Authorization is now recorded.

## Exact `v2.0.0` plan, owner authorization granted 2026-12-20

Owner authorization was granted on 2026-12-20 to promote the workspace from `2.0.0-rc.1` to stable `2.0.0`.

1. The `v2.0.0-rc.1` bump is merged to `main`.
2. Workspace and crate versions are bumped from `2.0.0-rc.1` to `2.0.0` on this authorized branch.
3. CHANGELOG, README release references, installer defaults, and verifier defaults are updated in the same change. README names `v2.0.0` as the latest stable release.
4. Run `python3 scripts/check-version-consistency.py --release --tag v2.0.0 --binary ./target/release/nrea`.
5. After this PR is merged to `main`, tag `v2.0.0` on that `main` commit. Do not tag from this branch before merge.
6. The tag workflow must run the signing step for stable tag `v2.0.0` and publish it as GitHub Latest. `--prerelease` must not be set for `v2.0.0`. Tags containing `-` remain prereleases.
7. `v2.0.0` is the latest stable release.

## Remaining blockers

- Merge this version-bump PR to `main`, then tag `v2.0.0` on `main`. Do not tag from the PR branch.
- Publish the GitHub Latest release only after the tag workflow produces checksums and signed metadata.
- Optional competitor CLI reinstall if a fresh Wave 2 competitor rerun is required.
- Open P2 product limitations listed on the engineering board.
