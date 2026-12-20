# PR #243 and `cursor/*` branch audit

Read-only inspection on 2026-12-20. No pull request was closed and no branch was deleted.

Baseline: `main` at `537c16b` (`v1.3.1`).

## Remote `cursor/*` branches

| Branch | HEAD | PR | PR state | Ahead / behind `main` | Recommendation |
| --- | --- | --- | --- | --- | --- |
| `cursor/flagship-anti-re-72d5` | `9f3cab1` | [#241](https://github.com/dolev159/Nrea/pull/241) | Closed, not merged | 5 ahead / 8 behind | Safe to delete after owner review. Contains commit `5ec286d`, which recorded the public demo fixture string as a secret-like assignment. |
| `cursor/flagship-anti-re-clean-72d5` | `b124828` | [#243](https://github.com/dolev159/Nrea/pull/243) | Open, conflicting | 2 ahead / 8 behind | Do not merge. The flagship work already landed through later PRs. Close only with owner authorization. |
| `cursor/launch-ready-anti-re-8635` | `8671d85` | [#242](https://github.com/dolev159/Nrea/pull/242) | Merged 2026-12-19 | 6 ahead / 8 behind | Merged source branch. Safe to delete after owner review. Tip is not an ancestor of current `main` because the PR was squash/merge-committed as `fc3912f`. |
| `cursor/v1.2.0-vm-launch-d245` | `27a577d` | [#244](https://github.com/dolev159/Nrea/pull/244) | Merged 2026-12-19 | 7 ahead / 7 behind | Merged source branch. Safe to delete after owner review. Tip is not an ancestor of current `main` because the PR landed as `c124bc4`. |

`git cherry` reports the unique commits on the two merged branches as not patch-equivalent to `main`, which is expected after squash merges. The product content from #242 and #244 is present on `main` (`crates/nrea-vm` exists; later releases v1.3.0 and v1.3.1 followed).

## PR #243 evidence

- Title: Ship flagship anti-RE toolkit with CI repairs
- Head: `cursor/flagship-anti-re-clean-72d5` at `b124828`
- Base recorded by GitHub: `1a174af` (stale relative to current `main`)
- Mergeable: `CONFLICTING` / `DIRTY`
- Diff against current `main`: 195 files, including deletions of large `benchmarks/raw/large-build-*` dumps
- Checks on the PR head: `rust`, `macos-smoke`, `schemas-and-secrets`, and `dogfood` succeeded; `secret-scan` failed
- The PR body states the secret-scan failure came from fetching every remote branch, including closed `cursor/flagship-anti-re-72d5` commit `5ec286d`
- Current `main` secret scanning is scoped to the worktree, `HEAD`, and `origin/main..HEAD`

The flagship VM, installer, and CI-repair work from this line already shipped through merged PR #242 and later release PRs. Merging #243 now would rewind or conflict with v1.2.0–v1.3.1.

## Cleanup recommendation

1. Leave PR #243 open until the owner decides; this campaign did not close it.
2. After owner authorization, close #243 as superseded by #242/#244 and later releases.
3. After owner authorization, delete the four leftover `cursor/*` branches listed above.
4. Do not rewrite history on `main` to chase the historical secret-scan hit; keep CI scoped to the current branch.

This report is advisory only.
