# V2 engineering board

Independent Wave 2 board for the NREA v2.0 campaign. Owner authorization was granted on 2026-12-20 for `v2.0.0-rc.1` and for PR #243 / leftover `cursor/*` branch cleanup. Workspace version is `2.0.0-rc.1`. Status values: `TODO`, `IN_PROGRESS`, `IMPLEMENTED`, `VERIFIED`, `BLOCKED`, `NOT_APPLICABLE`.

Baseline reviewed: `17e9a4c13c0f12c8e7b133ce51703dc826e79b48` after Wave 1 PRs #251, #252, #253, and #254 merged. Wave 2 did not implement Wave 1.

| ID | Priority | Owner | Status | Commit | Tests | Evidence | Remaining limitation |
|---|---|---|---|---|---|---|---|
| W1A-2A native integrity | P1 | Wave 1A | VERIFIED | `d762353` | `cargo test --workspace`; unexpected-native unit tests | Native verify rejects unexpected artifacts | Native handling is strip + seal, not lifting |
| W1A-2B archive safety | P1 | Wave 1A | VERIFIED | `d762353` | ZIP preflight tests | `zip_preflight` before `ZipArchive::new`; `max_archive_entries` | Nested/uninspected packed archives stay incomplete |
| W1A-2C dedicated schemas | P1 | Wave 1A | VERIFIED | `d762353` | `crates/nrea-cli/tests/schemas.rs`; Wave 2 live JSON vs schemas checked=50 failed=0 | `schemas/*.json` and examples | Python CI validator coverage was incomplete until Wave 2 |
| W1A-2D SARIF | P2 | Wave 1A | VERIFIED | `d762353` | SARIF regression tests | Stable rule metadata and dedup | SARIF is a report, not a protection proof |
| W1A-2E dependencies | P2 | Wave 1A | VERIFIED | `d762353` | `cargo audit --deny warnings` | Unused CLI hash deps moved to dev-dependencies | `cargo-fuzz` / `proptest` still unwired |
| W1A-9 CLI DX | P2 | Wave 1A | VERIFIED | `d762353` | Wave 2 CLI command sweep | `--color`, `--dry-run`, templates | Completions do not complete paths |
| W1A-10 HTML dashboard | P2 | Wave 2 review | VERIFIED | `d762353` | Atlas Board HTML capture | Offline dashboard, export JSON/CSV, no CDN | Dashboard reports scan counts, not a protection score |
| W1A-12 tests | P1 | Wave 1A | VERIFIED | `17e9a4c` | 5 consecutive `cargo test --workspace`: 473 passed | `/tmp` Wave 2 logs summarized in evidence index | Flake freedom is MEASURED on this VM only |
| W1B-3 version guard | P1 | Wave 1B | VERIFIED | `24b2326` | `scripts/test_version_consistency.py` | `scripts/check-version-consistency.py` accepts stable and prerelease workspace versions | Tag `v2.0.0-rc.1` after merge to `main` |
| W1B-3 installers | P1 | Wave 1B | VERIFIED | `24b2326` | installer lifecycle 12 OK, skipped=1 | Atomic install, checksum vs authenticity | PowerShell runtime tests skipped: no `pwsh` on this Linux VM |
| W1B-11 CI/CD | P1 | Wave 1B | VERIFIED | `24b2326` | `check-workflow-hardening.py` 6 workflows | SHA-pinned actions, least privilege, reusable scan | Untrusted PRs still cannot prove hosted Windows locally |
| W1B-16 branch audit | P2 | Wave 1B | VERIFIED | `24b2326` | read-only | `scripts/branch-audit-report.md` | Owner authorized PR #243 / branch cleanup on 2026-12-20 |
| W1C-4 real-world lab | P1 | Wave 1C | VERIFIED | `d0b0d26` | Wave 2 reran 04, 10, 11 end-to-end | Findings 7→2, 7→0, 9→3; smoke and tamper PASS | Wave 2 did not rebuild all 12 samples; committed `results.json` records the original 12/12 PASS |
| W1D-5 scanner corpus | P1 | Wave 1D | VERIFIED | `17e9a4c` | Wave 2 full corpus rerun | TP 780 / FP 0 / FN 37 / TN 602; F1 0.976832 | 37 source-glob false negatives; corpus is synthetic |
| W1D-6 scientific eval | P1 | Wave 1D | VERIFIED | `17e9a4c` | Wave 2 three-seed rerun | plaintext 100/100, sealed static 0/100, runtime 100/100 | External LLMs NOT_MEASURED |
| W1D-7 competitor matrix | P2 | Wave 1D | IMPLEMENTED | `17e9a4c` | committed matrix | Category-aware F1 0.947368 | Wave 2 did not reinstall BLA/gitleaks/trivy/syft; those reruns are NOT_MEASURED here |
| W1D-8 scalability | P2 | Wave 1D | VERIFIED | `17e9a4c` | Wave 2 full scalability rerun | 100–100000 files and 10–500 MB completed | Timings differ from the committed VM run; both labeled MEASURED on their hosts |
| W2-12/15 independent audit | P1 | Wave 2 | VERIFIED | `17e9a4c` then Wave 2 PR | fmt, clippy, version, secrets, 5 test runs | This review | Internal AI review, not third-party certification |
| W2-P2 schema CI gap | P2 | Wave 2 | VERIFIED | Wave 2 PR | `validate-schemas.py` checked=31 failed=0; `test_validate_schemas.py` 4 OK | Dedicated schemas now in default validator | Default committed raw scan still only `scan-baseline.json` by filename |
| W2-13 docs | P2 | Wave 2 | VERIFIED | Wave 2 PR | docs link check after edits | README deep links; stale 1.2.0/444-test claims reconciled | Historical sample READMEs still record original 1.2.0 MEASURED lines |
| W2-14 competition pack | P2 | Wave 2 | VERIFIED | Wave 2 PR | 9-step Atlas Board demo | `docs/competition/` | NOT SUBMITTED |
| W2-17 defensive docs | P1 | Wave 2 | VERIFIED | Wave 2 PR | documentation review | `docs/DEFENSIVE-BOUNDARIES.md` | Client-side secrecy remains impossible |
| W2-18 RC artifacts | P1 | Wave 2 | VERIFIED | Wave 2 PR | this board and companion docs | quality gates, readiness, evidence index | Tag/release happens after merge to `main` |
| RC bump `2.0.0-rc.1` | P1 | owner | VERIFIED | this PR | version consistency at `2.0.0-rc.1` | owner authorization 2026-12-20 | Tag `v2.0.0-rc.1` only after merge to `main` |
| P2-01 debugger probe | P2 | nrea-vm | TODO | `17e9a4c` | existing guard tests | probe returns false when OS query fails | Strict runtime does not fail closed on probe failure |
| P2-02 VM key wrap | P2 | nrea-vm | TODO | `17e9a4c` | documented | AES key XOR-wrapped with header nonce | Obfuscation, not a confidentiality boundary |
| P2-04 Unreal compressed | P2 | nrea-scan | TODO | `17e9a4c` | incomplete pak tests | completeness false | Payloads unread |
| P2-05 IoStore | P2 | nrea-scan | TODO | `17e9a4c` | experimental docs | container flags only | `.ucas` chunks unread |
| P2-09 unsupported debugger OS | P2 | nrea-vm | TODO | `17e9a4c` | docs vs implementation | best-effort strict checks | Unsupported targets need fail-closed strict mode |
| Cask Meter empty debuglink | P3 | nrea-scan | TODO | Wave 2 repro | post-protect scan complete=false | empty `.gnu_debuglink` name | Honest incomplete, not a silent clean |
| RC tag `v2.0.0-rc.1` | P1 | owner | BLOCKED | n/a | bump authorized 2026-12-20 | readiness plan | Tag on `main` after this PR merges; do not tag the PR branch |
| GitHub Release / competition submit | P1 | owner | NOT_APPLICABLE | n/a | n/a | hard rule | This PR must not publish a release or submit a competition entry |

No P0 defect was confirmed on the Wave 2 checkout.
