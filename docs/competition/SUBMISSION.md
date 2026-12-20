# Competition submission pack

Status: **NOT SUBMITTED**. This directory is a draft pack for owner review. Wave 2 did not file an external entry, publish a GitHub Release, or tag `v2.0.0-rc.1`.

## Pack

- [PITCH-30S.md](PITCH-30S.md)
- [DEMO-60S.md](DEMO-60S.md)
- [DEMO-3MIN.md](DEMO-3MIN.md)
- [JUDGE-FAQ.md](JUDGE-FAQ.md)
- [TECHNICAL-OVERVIEW.md](TECHNICAL-OVERVIEW.md)

## Product

- Repository: https://github.com/dolev159/Nrea
- License: MIT
- Current published release: `v1.3.1`
- Workspace version on this branch: `1.3.1`
- Latest campaign baseline reviewed: `17e9a4c13c0f12c8e7b133ce51703dc826e79b48`

## Honest claims

- MEASURED Atlas Board demo: 7 findings → 0, signed verify OK, one-byte tamper rejected, smoke `ATLAS_BOARD_PASS checksum=32`.
- MEASURED scanner corpus F1 0.976832 on a first-party synthetic corpus.
- Native protection is strip + signed seal, not native virtualization.
- Client-side protection is not absolute secrecy.
- External LLM and commercial protector comparisons: **NOT_MEASURED**.
- This pack is internal preparation, not third-party certification.

## Owner actions still required

1. Review this pack.
2. Decide whether to submit externally.
3. Authorize or decline `v2.0.0-rc.1` tagging.
4. Decide PR #243 and leftover `cursor/*` branch cleanup using [scripts/branch-audit-report.md](../../scripts/branch-audit-report.md).
