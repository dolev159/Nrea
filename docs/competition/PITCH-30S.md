# 30-second pitch

NREA is a local MIT-licensed CLI that shows what a game or app release is about to leak, stages a cleaner signed copy, and fails closed when a shipped file changes.

On the original Atlas Board sample, `nrea 2.1.0` found 9 exposures, including shipped TypeScript, readable runtime JavaScript, and a development config. `protect --vm` dropped that to 2 remaining high findings on the readable `js/app.js` and `js/board.js` runtime files that the app still needs. The app still printed `ATLAS_BOARD_PASS checksum=32`, and a one-byte edit failed verification.

Committed first-party scanner-corpus evidence: 1,423 labeled cases, TP 817 / FP 0 / FN 0 / TN 602, F1 1.0. That corpus is synthetic regression evidence, not independent real-world accuracy.

NREA raises reconstruction cost. It does not make client code secret. Keep keys, entitlements, and economy rules on a server you control.
