# Release engineering priorities

Use [TASKS](TASKS.md) for historical work and [engineering status](ENGINEERING-STATUS.md) for current evidence. No row is a release approval.

| Priority | Next deliverable | Acceptance gate |
|---|---|---|
| P0 | Reproduce first-party release checks from a fresh checkout | Full JDK, locked dependencies, Rust gates and Linux fixtures pass on the exact commit. Add the ELF and offline marker comparisons to CI with negative controls. |
| P0 | Authenticate the downloadable CLI | Bind platform, architecture, version and digest to a verified publisher identity. Test wrong signer, modified bytes, platform mismatch and rollback; keep private material outside artifacts. |
| P0 | Complete the [submission](docs/SUBMISSION-CHECKLIST.md) | Verify individual eligibility, freeze the reviewed commit, privately attach Nexus proof, check the human demo and public links, save the timestamped receipt. Owner submits. |
| P1 | Expand native and packaging evidence | Vary SDK and linker roots independently; test macOS on-device, Gradle APK/AAB, signed iOS fixtures and real game exports. Record failures and size, startup, peak memory and throughput against an unchanged app. |
| P1 | Evaluate rule recovery separately from literal exposure | Freeze fresh private cases before runs; record task hashes, model route, tool versions, limits, latency and cost. Separate missing input, partial answers, timeouts, invalid output and tool failures. Publish raw redacted evidence and interval assumptions. |

Do not spend on model calls until metering and an allocation are confirmed. Do not count public
fixture replays as held-out trials or compare vendors without matched inputs and license review.
