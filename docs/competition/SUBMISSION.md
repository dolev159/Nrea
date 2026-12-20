# Competition submission pack

Status: **NOT SUBMITTED**. This directory is a draft pack for owner review. This stream did not file an external entry, publish a GitHub Release, or change the workspace version.

## Pack

- [PITCH-30S.md](PITCH-30S.md)
- [DEMO-60S.md](DEMO-60S.md)
- [DEMO-3MIN.md](DEMO-3MIN.md)
- [JUDGE-FAQ.md](JUDGE-FAQ.md)
- [TECHNICAL-OVERVIEW.md](TECHNICAL-OVERVIEW.md)

## Product

- Repository: https://github.com/dolev159/Nrea
- License: MIT
- Current published stable release: [`v2.0.0`](https://github.com/dolev159/Nrea/releases/tag/v2.0.0)
- Workspace version on this branch: `2.0.0`
- Latest campaign baseline reviewed: `32f688aa72dc54df05327872f628a6eaa56df183`

## Honest claims

- MEASURED Atlas Board demo with `nrea 2.0.0`: 7 findings → 0, signed verify OK, one-byte tamper rejected, smoke `ATLAS_BOARD_PASS checksum=32`.
- MEASURED scanner corpus F1 0.976832 on a first-party synthetic corpus.
- MEASURED 3-seed scientific eval: sealed static extractor 0/300; runtime oracle 300/300.
- Native protection is strip + signed seal, not native virtualization.
- Client-side protection is not absolute secrecy.
- External LLM and commercial protector comparisons: **NOT_MEASURED**.
- This pack is internal preparation, not third-party certification.

## Owner actions still required

1. Review this pack.
2. Decide whether to submit externally.
3. Keep `v2.0.0` as the published stable release until a later authorized version bump.
4. Do not treat this draft as a filed competition entry.
