# 30-second pitch

NREA is a local MIT-licensed CLI that shows what a game or app release is about to leak, stages a cleaner signed copy, and fails closed when a shipped file changes.

On the original Atlas Board sample, `nrea 2.0.0` found 7 exposures, including shipped TypeScript and a development config. `protect --vm` dropped that to 0, the app still printed `ATLAS_BOARD_PASS checksum=32`, and a one-byte edit failed verification.

NREA raises reconstruction cost. It does not make client code secret. Keep keys, entitlements, and economy rules on a server you control.
