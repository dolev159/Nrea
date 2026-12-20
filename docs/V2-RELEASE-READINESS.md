# V2 release readiness

## v2.1.0 independent internal review

Independent internal review date: 2026-12-20.  
Reviewer role: v2.1 Wave 2 Independent Internal Reviewer. This review did not implement Wave 1 PRs #259–#262.  
Baseline: `main` at `079da2cba198a015a0987566ef6119309b0bcd76` after PRs #259, #260, #261, and #262.  
Workspace version on this branch: **2.1.0**.  
This section is an **internal AI review**. It is **not** independent third-party certification and not a published release.

### Verdict

This branch prepares `v2.1.0`. It does not tag or publish a GitHub Release. After this PR merges to `main`, tag `v2.1.0` on that `main` commit. The tag workflow must run the signing step and publish `v2.1.0` as Latest. `--prerelease` must not be set for `v2.1.0`. Until that workflow finishes, the currently published GitHub Latest release remains `v2.0.0`.

NREA remains a local defensive CLI. Client-side protection is not absolute secrecy.

### Defects found and handled in this Wave 2 review

| ID | Severity | Finding | Action |
|---|---|---|---|
| V21-W2-P1-01 | P1 | README, charts README, competition docs, and evaluation methodology still quoted scanner-corpus F1 0.976832 / FN 37 and scalability 1.449567 s / 1.07048 s after PRs #261 and #262 | Reconciled to committed `benchmarks/results/` files |
| V21-W2-P1-02 | P1 | `docs/charts/generate_charts.py` still plotted `performance-scalability.json` and `competitor-summary.json`, and hardcoded F1 0.976832 | Charts regenerated from `scanner-corpus-summary.json`, `scalability-summary.json`, `competitors-summary.json`, and `real-world-oss-results.json` |
| V21-W2-P2-01 | P2 | README warned that charts still plot earlier 100-program / BLA 3.10.15 measurements | Warning removed; charts now match unified committed results |
| V21-W2-P2-02 | P2 | Dual competitor JSON files remain (`competitor-summary.json` from Wave 1D and refreshed `competitors-summary.json` from PR #262). Labeled F1 scores match; coverage-sample timings differ | Charts and current docs now cite the refreshed `competitors-summary.json` |
| V21-W2-P2-03 | P2 | Competition and README demo captures still said sample-game 7 findings and Atlas Board 7 → 0 after PR #261 started flagging readable JavaScript | Recaptured with `nrea 2.1.0`: sample-game 8 → 0; Atlas Board 9 → 2 remaining `NREA-SRC-001` findings on shipped `js/app.js` and `js/board.js` |

No P0 product defect was confirmed on this checkout.

### Remaining known limitations

- Frontier LLMs on the held-out split: **NOT_MEASURED** (`benchmarks/results/external-model-eval.json`).
- Commercial protectors: **NOT_MEASURED (no license)**.
- Scanner corpus and scientific eval remain first-party synthetic regression evidence.
- 70-repository public OSS finding counts are not precision or recall. 18/70 scans are incomplete.
- Scanner corpus complete scans: 59/60. Remaining incomplete scan: truncated `wasm-delta/bin/truncated.wasm`.
- Historical MEASURED benchmark artifacts still record `nrea 2.0.0` because that was the binary used for those committed runs.
- P2 items on the engineering board remain: best-effort debugger probes, unread Unreal compressed payloads, IoStore unread chunks, Cask Meter empty `.gnu_debuglink`.
- Protect keeps shipped JavaScript runtime entry points, so a web release that must ship readable `js/*.js` can still fail `--fail-on high` after `protect --vm`. Atlas Board MEASURED this as 9 → 2.
- The advisory planner lists those runtime JS files as removal targets even though protect intentionally keeps them.

### Exact `v2.1.0` plan

1. Workspace, crate, installer, verifier, schema-example, and version-checked files are bumped from `2.0.0` to `2.1.0` on this branch.
2. CHANGELOG, README release references, installer defaults, and verifier defaults name `v2.1.0`.
3. Run `python3 scripts/check-version-consistency.py --release --tag v2.1.0 --binary ./target/release/nrea`.
4. After this PR is merged to `main`, tag `v2.1.0` on that `main` commit. Do not tag from this branch before merge.
5. The tag workflow must run the signing step for stable tag `v2.1.0` and publish it as GitHub Latest. `--prerelease` must not be set for `v2.1.0`.
6. This PR must not push a git tag or create a GitHub Release.

### Five consecutive `cargo test --workspace --locked` runs

Host: Linux 6.12.120+, rustc 1.100.1. Binary after version bump: `nrea 2.1.0`.

| Run | Suites | Passed | Failed | Ignored | Elapsed |
|---|---:|---:|---:|---:|---:|
| 1 | 58 | 483 | 0 | 0 | 47.665 s |
| 2 | 58 | 483 | 0 | 0 | 19.571 s |
| 3 | 58 | 483 | 0 | 0 | 19.918 s |
| 4 | 58 | 483 | 0 | 0 | 19.898 s |
| 5 | 58 | 483 | 0 | 0 | 19.881 s |

Run 1 includes compile after the version bump.

### Other gates measured on this checkout

| Command | Result |
|---|---|
| `./target/release/nrea --version` | `nrea 2.1.0` |
| `cargo fmt --all -- --check` | exit 0 |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | exit 0 |
| `python3 scripts/check-version-consistency.py` | PASSED v2.1.0 |
| `python3 scripts/check-version-consistency.py --release --tag v2.1.0 --binary ./target/release/nrea` | PASSED v2.1.0 |
| `GITHUB_REF=refs/tags/v2.1.0 GITHUB_REF_TYPE=tag GITHUB_REF_NAME=v2.1.0 python3 scripts/test_version_consistency.py` | 25 OK |
| `python3 scripts/validate-schemas.py` | checked=31 failed=0 |
| `python3 scripts/check-docs-links.py` | files=169 broken=0 |
| `python3 scripts/check-workflow-hardening.py` | 6 workflows PASSED |
| `python3 tools/secret_scan.py --worktree` | exit 0 |
| `python3 scripts/test_release_workflow.py` | 86 OK |
| `python3 scripts/test_release_metadata.py` | 60 OK |
| `python3 scripts/test_verify_release.py` | 37 OK |
| `python3 scripts/test_offline_eval.py` | 22 OK |
| `bash scripts/demo_60s.sh ./target/release/nrea` | `DEMO_60S: PASS` |
| `bash scripts/quickstart.sh ./target/release/nrea` | `QUICKSTART: PASS` |
| Scanner corpus rerun with `nrea 2.1.0` | TP 817 / FP 0 / FN 0 / TN 602, F1 1.0, complete 59/60; matched committed headline metrics |

### Internal review versus third-party certification

This Wave 2 review re-ran commands from a cloud checkout and edited documentation. That is internal engineering review by an AI agent. It does not replace an external security audit, a licensed-lab evaluation, or a human analyst study. Those remain **NOT_MEASURED** or **NOT DONE**.

## Historical v2.0 Wave 2 review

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
