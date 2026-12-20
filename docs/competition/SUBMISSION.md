# Competition submission pack

Status: **NOT SUBMITTED**. This directory is a draft pack for owner review. This stream did not file an external entry, publish a GitHub Release, or push a git tag.

## Pack

- [PITCH-30S.md](PITCH-30S.md)
- [DEMO-60S.md](DEMO-60S.md)
- [DEMO-3MIN.md](DEMO-3MIN.md)
- [JUDGE-FAQ.md](JUDGE-FAQ.md)
- [TECHNICAL-OVERVIEW.md](TECHNICAL-OVERVIEW.md)

## Product

- Repository: https://github.com/dolev159/Nrea
- License: MIT
- Workspace version on this branch: `2.1.0`
- Currently published stable release until the `v2.1.0` tag workflow finishes: [`v2.0.0`](https://github.com/dolev159/Nrea/releases/tag/v2.0.0)
- Latest campaign baseline reviewed: `079da2cba198a015a0987566ef6119309b0bcd76`

## Honest claims

- MEASURED Atlas Board demo with `nrea 2.1.0`: 9 findings → 2 remaining readable runtime JS findings, signed verify OK, one-byte tamper rejected, smoke `ATLAS_BOARD_PASS checksum=32`.
- MEASURED scanner corpus F1 1.0 (TP 817 / FP 0 / FN 0 / TN 602) on a first-party synthetic corpus; 59/60 complete scans.
- MEASURED 3-seed scientific eval: sealed static extractor 0/300; runtime oracle 300/300.
- MEASURED 70-repository public OSS scans: 349,961 files, 0 failures, 52/70 complete. Finding counts are not precision or recall.
- Native protection is strip + signed seal, not native virtualization.
- Client-side protection is not absolute secrecy.
- External LLM and commercial protector comparisons: **NOT_MEASURED**.
- This pack is internal preparation, not third-party certification.

## Owner actions still required

1. Review this pack.
2. Decide whether to submit externally.
3. Merge this `v2.1.0` preparation PR, then tag `v2.1.0` on `main`. Do not tag the PR branch.
4. Do not treat this draft as a filed competition entry.
