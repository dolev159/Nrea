# V2 release readiness

Independent internal review date: 2026-12-20.  
Reviewer role: Wave 2 Independent Internal Final Reviewer. This review did not implement Wave 1.  
Baseline: `main` at `17e9a4c13c0f12c8e7b133ce51703dc826e79b48` after PRs #251, #252, #253, and #254.  
Workspace version: **1.3.1**.  
This document is an **internal AI review**. It is **not** independent third-party certification and not a published release.

## Verdict

The tree is ready for owner review as a release-candidate *preparation* branch. It is not tagged `v2.0.0-rc.1`. No GitHub Release was published. Competition materials were not submitted.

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

Cited from [`scripts/branch-audit-report.md`](../scripts/branch-audit-report.md). Wave 2 did not close PR #243 and did not delete any `cursor/*` branch.

Recommendation, awaiting owner authorization:

1. Leave PR #243 open until the owner decides. Do not merge it. It is conflicting and would rewind later releases.
2. After owner authorization, close #243 as superseded by #242/#244 and later releases.
3. After owner authorization, delete the leftover branches `cursor/flagship-anti-re-72d5`, `cursor/flagship-anti-re-clean-72d5`, `cursor/launch-ready-anti-re-8635`, and `cursor/v1.2.0-vm-launch-d245`.
4. Do not rewrite `main` history to chase the historical secret-scan hit.

The Wave 1 audit was taken at `537c16b`. Wave 2 re-read the report and left those refs untouched.

## Exact `v2.0.0-rc.1` plan, awaiting owner authorization

Do not execute this plan until the owner authorizes it.

1. Confirm this Wave 2 PR is merged to `main` and CI is green.
2. Bump workspace and crate versions from `1.3.1` to `2.0.0-rc.1` only after authorization. Until then, `scripts/check-version-consistency.py` must keep passing at `1.3.1`.
3. Update CHANGELOG, README release references, installer defaults, and verifier defaults in the same change.
4. Run `python3 scripts/check-version-consistency.py --release --tag v2.0.0-rc.1 --binary ./target/release/nrea`.
5. Tag `v2.0.0-rc.1` on the authorized commit. Do not tag from this Wave 2 branch before merge and authorization.
6. Publish a GitHub prerelease only after the tag workflow produces checksums and the owner approves.
7. Keep `v1.3.1` as the latest stable release until a later stable 2.0.0 decision.

## Remaining blockers

- Owner authorization for version bump, tag, and any GitHub Release.
- Owner decision on PR #243 and leftover branches.
- Optional competitor CLI reinstall if a fresh Wave 2 competitor rerun is required.
- Open P2 product limitations listed on the engineering board.
