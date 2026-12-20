# V2 quality gates

Honest Wave 2 evaluation of G01–G25. `main` did not contain a committed numbered G01–G25 list for this campaign. The IDs below map the v2.0 campaign requirements, including the named G19 privacy rule and G24 claim-honesty rule from the Wave 2 instructions.

Review baseline: `17e9a4c13c0f12c8e7b133ce51703dc826e79b48`.  
This is an independent internal AI review, not third-party certification.  
Workspace version: `2.0.0-rc.1`. Owner authorization for this RC bump and for PR #243 / leftover `cursor/*` branch cleanup was granted on 2026-12-20.

| ID | Gate | Result | Evidence | Remaining limitation |
|---|---|---|---|---|
| G01 | `cargo fmt --all -- --check` | PASS | Wave 2 clean checkout exit 0; post-commit `516874a` exit 0 | One Linux VM |
| G02 | Clippy `-D warnings` | PASS | `cargo clippy --workspace --all-targets -- -D warnings` exit 0 on baseline and after `516874a` | One Linux VM |
| G03 | Workspace tests, 5 consecutive runs | PASS | Baseline: 58 suites, 473 passed, 0 failed. Times: 64.453s, 24.847s, 23.038s, 23.755s, 24.075s. After `516874a`: 473 passed five times; 20.576s, 20.658s, 22.613s, 21.120s, 21.716s | One Linux VM |
| G04 | Version consistency at 2.0.0-rc.1 | PASS | `python3 scripts/check-version-consistency.py` and `--release --tag v2.0.0-rc.1` | Tag is applied on `main` after merge, not from this branch |
| G05 | Secret scan worktree and HEAD | PASS | baseline `--worktree` and `--rev HEAD` exit 0; after `516874a`, `--worktree`, `--rev HEAD`, and `--range origin/main..HEAD` exit 0 | Historical `--all` remote-branch hit remains out of CI scope |
| G06 | Native/release integrity | PASS | Wave 1A unexpected-native tests; Wave 2 tamper rejects on Tideclock, Atlas Board, Cask Meter | Strip + seal, not native lifting |
| G07 | Archive resource safety | PASS | `zip_preflight` before ZIP parse; policy archive limits | Uninspected packed formats remain incomplete |
| G08 | Dedicated JSON schemas | PASS after Wave 2 fix | Live CLI JSON checked=50 failed=0; default validator now checked=31 failed=0 including examples | Filename matching still skips unlabeled summary JSON |
| G09 | SARIF 2.1.0 stability | PASS | Wave 1A SARIF work; live SARIF validated against `sarif.schema.json` | Report format only |
| G10 | Dependency audit | PASS | `cargo audit --deny warnings` exit 0, 204 crates | Advisory DB is time-dependent |
| G11 | CLI DX and documented commands | PASS | All top-level commands exercised; expected exits 0/1/2 | `harden` live transform needs `tools/js-hardening` npm deps; dry-run passed after `npm ci` |
| G12 | Offline HTML dashboard | PASS | Atlas Board HTML: no CDN, export JSON/CSV, theme toggle, measured counts | Not a universal security score |
| G13 | CI/CD least privilege | PASS | workflows SHA-pinned; reusable scan requests `contents: read` | Hosted Windows/macOS not re-run on this Linux VM |
| G14 | Installer integrity | PASS | lifecycle tests; checksum distinguished from authenticity | `pwsh` runtime tests skipped locally |
| G15 | Real-world lab | PASS | Wave 2 end-to-end on 3 original apps; committed lab 12/12 PASS | Wave 2 did not rebuild Godot/Android/Electron samples |
| G16 | Scanner corpus | PASS | Reproduced F1 0.976832, complete 56/60 | Synthetic first-party corpus; 37 FN |
| G17 | Scientific evaluation | PASS | 3 seeds reproduced; external LLMs NOT_MEASURED | Static extractor is not a live LLM |
| G18 | Competitor honesty | PASS with gap | Committed matrix records wins, ties, losses, NOT_MEASURED licenses | Wave 2 did not reinstall competitor CLIs |
| G19 | No private owner data or credentials | PASS | Cloud-only public repo; demo keys kept in scratch dirs | Review cannot inspect unpublished owner machines |
| G20 | Scalability lab | PASS | Wave 2 rerun completed all sizes | Timings are host-specific |
| G21 | Independent reproduction | PASS | CLI, schemas, demo_60s, validate-all, corpus, scalability, scientific eval | Competitor tool rerun NOT_MEASURED |
| G22 | Documentation quality | PASS after Wave 2 edits | README deep links; stale current-version claims reconciled | Some historical pages remain dated on purpose |
| G23 | Competition presentation | PASS as draft | `docs/competition/` with real Atlas Board output | NOT SUBMITTED |
| G24 | Claim and version honesty | PASS after Wave 2 edits | README no longer headlines 444 tests or 1.2.0 as current; BLA 1.00 labeled historical | Charts still plot earlier committed measurements |
| G25 | RC readiness without unauthorized release | PASS as authorized bump | Owner authorization 2026-12-20; workspace `2.0.0-rc.1`; no tag or GitHub Release from this branch | Tag `v2.0.0-rc.1` on `main` after merge; keep `v1.3.1` as Latest stable |

Gates passed: **25 / 25** as preparation gates, with the remaining limitations in the table. G18 and G25 are PASS for honesty and process, not for a completed external competitor rerun or a published RC.

P0 open: none confirmed.  
P1 open: merge this bump, then tag `v2.0.0-rc.1` on `main` and publish a GitHub prerelease.  
P2 open: debugger probe fail-open, Unreal unread payloads, IoStore unread chunks, unsupported-OS strict debugger behavior.
