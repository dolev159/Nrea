# Release engineering priorities

Before accepting the [combined installer and receipt changes](../../docs/archive/EVIDENCE-INDEX.md#installer-and-receipt-replay),
rerun discovery with a full JDK and .NET SDK, then run the Windows PowerShell cases on
Windows. Verify a failed upgrade leaves a working previous installation on each supported host.

Before dispatch, reconcile the proposed workflow with the [reviewed job sequence](../../scripts/receipt_jobs.py).
A new named preflight step needs a corresponding reviewer change and fixture replay;
do not relax the sequence to accept arbitrary intermediate steps.

Next desktop gate: [review the source](../intel-build-input.md), build and independently
approve the Intel wheel, then run [local capture](../offline-desktop-capture.md) on both
hosts. For hosted collection instead, preserve both upload digests separately for
[intake](../receipt-intake.md). Do not substitute hosted smoke for either path.

Use [TASKS](../../docs/archive/TASKS.md) for historical work and [engineering status](ENGINEERING-STATUS.md) for current evidence. No row is a release approval.

| Priority | Next deliverable | Acceptance gate |
|---|---|---|
| P0 | Recheck the [combined branch replay](../../docs/archive/EVIDENCE-INDEX.md#release-review-replay) | Run the workspace on the combined revision; then run native signed checkout on Windows and Intel macOS. Preserve the JSON receipts and the reviewed revision. No checksum-only fallback for a publisher claim. |
| P0 | Qualify the exact [desktop candidate](../../docs/archive/EVIDENCE-INDEX.md#signed-desktop-handoff) | Resolve Intel dependencies without dropping hashes. Archive both native job logs, compare the signed pair against the approved release commit and run, then verify revocation and floor policy separately. No native claim on mismatch or missing host. |
| P0 | Reproduce first-party release checks from a fresh checkout | Full JDK, locked dependencies, Rust gates and Linux fixtures pass on the exact commit. Review the [ELF](https://github.com/dolev159/Nrea/pull/32) and [client](https://github.com/dolev159/Nrea/pull/33) proposals; apply approved patches separately and verify actual CI results. |
| P0 | Verify the [integration candidate](../../docs/archive/EVIDENCE-INDEX.md#development-replays) | Repeat the signed archive checks and first-run guide on one reviewed revision. Require actual macOS job completion, not just Linux results. |
| P0 | [Signed SDK integration](../../docs/archive/EVIDENCE-INDEX.md#signed-sdk-integration) | On the selected revision, run the full SDK suite with the release CLI and JDK, confirm no missing-tool skips, then repeat with the packaged CLI. Keep these results separate from the portable checks. |
| P0 | Authenticate the downloadable CLI | Provision a trusted key independently and sign the reviewed final set using the [statement format](../release-verification.md#publisher-signature-and-rollback-floor). Test rotation, revocation and [installation recovery](https://github.com/dolev159/Nrea/pull/34) before distribution. |
| P0 | Review [concurrent state updates](../../docs/archive/EVIDENCE-INDEX.md#desktop-and-writer-replay) | Verify the final ledger head and freshness floor after contention and interrupted writes. Check actual installer activation separately; no automatic stale-lock removal. |
| P0 | Complete the [submission](../SUBMISSION-CHECKLIST.md) | Verify individual eligibility, freeze the reviewed commit, privately attach Nexus proof, check the human demo and public links, save the timestamped receipt. Owner submits. |
| P0 | Recheck [publisher controls](../../docs/archive/EVIDENCE-INDEX.md#publisher-and-release-replay) | Run unskipped SDK replays and real desktop upgrades on the reviewed tree. Verify signed metadata before smoke and retain the detached statement for offline installation. |
| P1 | Expand native and packaging evidence | Review the [native runner proposal](../proposals/native-checkout.md), provision reviewed Intel wheels and record real job links. Vary SDK and linker roots independently; test macOS on-device, Gradle APK/AAB, signed iOS fixtures and real game exports. Record failures and size, startup, peak memory and throughput against an unchanged app. |
| P1 | Evaluate rule recovery separately from literal exposure | Freeze fresh private cases before runs; record task hashes, model route, tool versions, limits, latency and cost. Separate missing input, partial answers, timeouts, invalid output and tool failures. Publish raw redacted evidence and interval assumptions. |

Do not spend on model calls until metering and an allocation are confirmed. Do not count public
fixture replays as held-out trials or compare vendors without matched inputs and license review.
