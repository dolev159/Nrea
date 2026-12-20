# Judge FAQ

## What does NREA actually do?

It scans a release directory for accidental exposure, stages a cleaner copy, virtualizes a documented logic subset, signs an integrity manifest, and verifies that copy offline.

## Does it make reverse engineering impossible?

No. Client-side code can still be analysed. NREA raises casual reconstruction cost and detects tampering. Secrets, license authority, entitlements, and economy rules must stay on a trusted server. See [LIMITATIONS.md](../LIMITATIONS.md) and [server-isolation.md](../server-isolation.md).

## Is `nrea ai scan` an LLM?

No. It is a deterministic exposure oracle. Live frontier LLM runs on the held-out suite are **NOT_MEASURED**.

## Are the benchmark numbers independent?

The 100-program suite, scanner corpus, and labeled competitor trees are first-party and synthetic. They are MEASURED regression evidence, not independent real-world accuracy. Wave 2 re-ran the scanner corpus on a clean checkout and reproduced TP 780 / FP 0 / FN 37 / TN 602, F1 0.976832.

## Did Wave 2 certify the product?

No. Wave 2 is an independent internal AI review. It is not third-party certification.

## Why is the workspace 2.0.0?

Owner authorization was granted on 2026-12-20 to promote the workspace from `2.0.0-rc.1` to stable `2.0.0`. `v2.0.0` is the latest stable release. Tagging `v2.0.0` happens on `main` after the version-bump PR merges.

## Was a competition entry submitted?

No. [SUBMISSION.md](SUBMISSION.md) is a draft pack only.

## What remains unfixed?

Documented P2 items include best-effort debugger probes, unread Unreal compressed/encrypted payloads, and IoStore chunk unreadability. Cask Meter can report an incomplete native scan when an ELF `.gnu_debuglink` name is empty. See [V2-ENGINEERING-BOARD.md](../V2-ENGINEERING-BOARD.md).
