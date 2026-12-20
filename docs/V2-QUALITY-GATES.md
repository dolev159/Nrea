# V2 quality gates

## v2.1.0 Wave 2 gates

Independent internal review of the unified `main` `079da2c` tree plus this `v2.1.0` preparation branch. This is an independent internal AI review, not third-party certification.

| ID | Gate | Result | Evidence | Remaining limitation |
|---|---|---|---|---|
| V21-G01 | Unified scanner-corpus numbers | PASS | `benchmarks/results/scanner-corpus-summary.json`: TP 817 / FP 0 / FN 0 / TN 602, F1 1.0, complete 59/60 | Synthetic first-party corpus; remaining incomplete scan is truncated WASM |
| V21-G02 | Real-world public OSS | PASS | 70 repos, 349,961 files, 0 failures, 52/70 complete; SHAs and licenses in `benchmarks/real-world-oss/manifest.json` | Finding counts are not precision/recall; 18 incomplete scans |
| V21-G03 | Scalability | PASS | `scalability-summary.json`: 100,000 files 1.382973 s; 500 MiB 0.722155 s | Timings are host-specific |
| V21-G04 | Charts match committed results | PASS after Wave 2 regeneration | `docs/charts/` regenerated from unified JSON | Charts are generated artifacts |
| V21-G05 | Honest NOT_MEASURED disclosures | PASS | Frontier LLMs and unlicensed commercial protectors remain NOT_MEASURED | External evaluation still absent |
| V21-G06 | Version bump to 2.1.0 without tagging | PASS as preparation | Workspace `2.1.0`; no tag or GitHub Release from this branch | Tag `v2.1.0` on `main` after merge |

| V21-G07 | `cargo fmt --all -- --check` | PASS | exit 0 | One Linux VM |
| V21-G08 | Clippy `-D warnings` | PASS | `cargo clippy --workspace --all-targets --locked -- -D warnings` exit 0 | One Linux VM |
| V21-G09 | Workspace tests, 5 consecutive runs | PASS | 58 suites, 483 passed, 0 failed each run. Times: 47.665s, 19.571s, 19.918s, 19.898s, 19.881s | One Linux VM |
| V21-G10 | Version consistency at 2.1.0 | PASS | checker, `--release --tag v2.1.0 --binary`, and tag-env unit tests | Tag is applied on `main` after merge, not from this branch |
| V21-G11 | Demo commands | PASS | `demo_60s.sh` and `quickstart.sh` PASS with `nrea 2.1.0`; sample-game 8 → 0 | Atlas Board after protect still has 2 readable runtime JS findings |

Full command log: [V2-RELEASE-READINESS.md](V2-RELEASE-READINESS.md).

## Historical v2.0 Wave 2 gates

Honest Wave 2 evaluation of G01–G25. `main` did not contain a committed numbered G01–G25 list for this campaign. The IDs below map the v2.0 campaign requirements, including the named G19 privacy rule and G24 claim-honesty rule from the Wave 2 instructions.

Review baseline: `17e9a4c13c0f12c8e7b133ce51703dc826e79b48`.  
This is an independent internal AI review, not third-party certification.  
Workspace version: `2.0.0`. Owner authorization to promote `2.0.0-rc.1` to stable `v2.0.0` was granted on 2026-12-20.

| ID | Gate | Result | Evidence | Remaining limitation |
|---|---|---|---|---|
| G01 | `cargo fmt --all -- --check` | PASS | Wave 2 clean checkout exit 0; post-commit `516874a` exit 0 | One Linux VM |
| G02 | Clippy `-D warnings` | PASS | `cargo clippy --workspace --all-targets -- -D warnings` exit 0 on baseline and after `516874a` | One Linux VM |
| G03 | Workspace tests, 5 consecutive runs | PASS | Baseline: 58 suites, 473 passed, 0 failed. Times: 64.453s, 24.847s, 23.038s, 23.755s, 24.075s. After `516874a`: 473 passed five times; 20.576s, 20.658s, 22.613s, 21.120s, 21.716s | One Linux VM |
| G04 | Version consistency at 2.0.0 | PASS | `python3 scripts/check-version-consistency.py` and `--release --tag v2.0.0` | Tag is applied on `main` after merge, not from this branch |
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
| G25 | Stable readiness without unauthorized release | PASS as authorized bump | Owner authorization 2026-12-20; workspace `2.0.0`; no tag or GitHub Release from this branch | Tag `v2.0.0` on `main` after merge; publish as Latest after signing |

Gates passed: **25 / 25** as preparation gates, with the remaining limitations in the table. G18 and G25 are PASS for honesty and process, not for a completed external competitor rerun or a published RC.

P0 open: none confirmed.  
P1 open: merge this bump, then tag `v2.0.0` on `main` and publish a signed GitHub Latest release.  
P2 open: debugger probe fail-open, Unreal unread payloads, IoStore unread chunks, unsupported-OS strict debugger behavior.
