# GitHub Actions supply-chain hardening

Date: 2026-12-17 (UTC)

Scope: all files under `.github/workflows/` (`ci.yml`, `secret-scan.yml`, `release.yml`,
`dogfood.yml`). There are no composite actions or other workflow files in `.github/`.
This document records the commit-SHA pinning of third-party actions, the current
permissions/trigger review, the repeatable verification procedure, and the remaining
supply-chain risks.

## Action pinning

Every `uses:` reference to a third-party action is pinned to a full 40-hex commit SHA with
the original tag as a trailing YAML comment. No action is referenced by a mutable tag or
branch. Official GitHub-maintained actions are pinned the same way as `dtolnay/rust-toolchain`.

Resolution method (2026-12-16 UTC):

1. `git ls-remote https://github.com/OWNER/REPO refs/tags/<tag>` for tags, and
   `git ls-remote https://github.com/dtolnay/rust-toolchain refs/heads/stable` for the
   `stable` branch.
2. Cross-checked with `gh api repos/OWNER/REPO/git/ref/tags/<tag>` (and dereferenced
   annotated tags via `gh api repos/OWNER/REPO/git/tags/<tag-object-sha>` when
   `object.type == "tag"`) or `gh api repos/dtolnay/rust-toolchain/commits/stable`.
3. Verified each pinned commit exists with `gh api repos/OWNER/REPO/commits/<sha>`.

All five tagged actions resolved to lightweight tags (`object.type == "commit"`), so no
annotated-tag dereference was required. Both methods returned the same commit SHA for every
action.

| Action | Ref used before | Ref type | Pinned commit SHA | Pinned commit date (UTC) | Resolved (UTC) |
| --- | --- | --- | --- | --- | --- |
| `actions/checkout` | `v4` | lightweight tag | `11d5960a326750d5838078e36cf38b85af677262` | 2026-07-16T19:43:47Z | 2026-12-16 |
| `actions/setup-python` | `v5` | lightweight tag | `a26af69be951a213d495a4c3e4e4022e16d87065` | 2025-04-24T02:42:27Z | 2026-12-16 |
| `actions/setup-node` | `v4` | lightweight tag | `49933ea5288caeca8642d1e84afbd3f7d6820020` | 2025-04-02T19:20:51Z | 2026-12-16 |
| `actions/upload-artifact` | `v4` | lightweight tag | `ea165f8d65b6e75b540449e92b4886f43607fa02` | 2025-03-19T17:34:59Z | 2026-12-16 |
| `actions/download-artifact` | `v4` | lightweight tag | `d3f86a106a0bac45b974a628896c90dbdf5c8093` | 2025-04-24T16:25:03Z | 2026-12-16 |
| `dtolnay/rust-toolchain` | `stable` | **moving branch** | `e3de266d830a87de7ef0d2a8fd0427848d6e58f1` | 2026-12-10T02:05:09Z | 2026-12-16 |

### Note on `dtolnay/rust-toolchain@stable`

`stable` is a **branch**, not a tag (`git ls-remote` reports `refs/heads/stable`; there is no
`refs/tags/stable`). The pinned SHA `e3de266d830a87de7ef0d2a8fd0427848d6e58f1` is the branch
head at the review date (commit message `toolchain: stable`, 2026-12-10T02:05:09Z). Pinning
the action SHA freezes the action code but, by design, the action still installs the latest
stable Rust toolchain at run time. To freeze the Rust compiler version as well, pass an
explicit `toolchain: <version>` input (or use a `rust-toolchain.toml`); that is a deliberate
behavior change and was not made here. Because `stable` moves, update this pin explicitly
using the update policy below.

### Where each pin is used

| Workflow | Job | Step / action |
| --- | --- | --- |
| `ci.yml` | `rust` | `actions/checkout@11d5960...` (`persist-credentials: false`), `dtolnay/rust-toolchain@e3de266...` |
| `ci.yml` | `schemas-and-secrets` | `actions/checkout@11d5960...` (`persist-credentials: false`), `actions/setup-python@a26af69...` |
| `ci.yml` | `macos-smoke` | `actions/checkout@11d5960...` (`persist-credentials: false`), `dtolnay/rust-toolchain@e3de266...` |
| `secret-scan.yml` | `scan` | `actions/checkout@11d5960...` (`fetch-depth: 0`, `persist-credentials: false`) |
| `release.yml` | `build` | `actions/checkout@11d5960...` (`persist-credentials: false`), `dtolnay/rust-toolchain@e3de266...`, `actions/upload-artifact@ea165f8...` |
| `release.yml` | `publish` | `actions/checkout@11d5960...` (`persist-credentials: false`), `actions/download-artifact@d3f86a1...` |
| `dogfood.yml` | `dogfood` | `actions/checkout@11d5960...` (`persist-credentials: false`), `dtolnay/rust-toolchain@e3de266...`, `actions/setup-node@49933ea...`, `actions/upload-artifact@ea165f8...` |

`persist-credentials: false` was added to every `actions/checkout` step. No workflow step
performs a `git push` or needs the checkout token in `.git/config`; disabling credential
persistence reduces token exposure, especially in the `publish` job (`contents: write`).
Behavior is otherwise unchanged (same triggers, inputs, commands, matrix and artifact names).
The `macos-smoke` job uses the same pinned checkout/toolchain actions with non-persisted
credentials, canonical temporary paths and no secrets; the release workflow cross-builds the macOS
`x86_64` target with `rustup target add x86_64-apple-darwin` (Rust toolchain distribution, no new
third-party action) and asserts `lipo -archs == x86_64`.

## Permissions and triggers review

All workflows declare top-level `permissions: contents: read`; jobs only widen permissions
where required. No workflow uses `pull_request_target`, `workflow_run`, PATs, or third-party
non-GitHub actions. The only automatic credential is `github.token` (`GH_TOKEN` env) in
`release.yml`. The `publish` job also references two optional environment secrets in
`environment: release-signing` for owner-key-gated release metadata signing
(`NREA_RELEASE_METADATA_KEY_PEM` and `NREA_RELEASE_METADATA_PUBLIC_KEY_PEM`); both are absent
in the repository, and when the signing key is absent the signing step skips and the release
remains unsigned.

| Workflow | Triggers | Top-level permissions | Job | Job permissions | Token use |
| --- | --- | --- | --- | --- | --- |
| `ci.yml` | `push` (all refs), `pull_request` | `contents: read` | `rust` | inherits `contents: read` | checkout only (not persisted) |
| `ci.yml` | same | `contents: read` | `schemas-and-secrets` | inherits `contents: read` | checkout only (not persisted) |
| `ci.yml` | same | `contents: read` | `macos-smoke` | inherits `contents: read` | checkout only (not persisted) |
| `secret-scan.yml` | `push`, `pull_request` | `contents: read` | `scan` | inherits `contents: read` | checkout only (`fetch-depth: 0`, not persisted) |
| `release.yml` | `push` tags `v*` | `contents: read` | `preflight` | `contents: read`, `actions: read` | `GH_TOKEN=${{ github.token }}` to list completed `ci.yml` runs for `GITHUB_SHA` (read-only) |
| `release.yml` | same | `contents: read` | `build` | `contents: read` | checkout only (not persisted) |
| `release.yml` | same | `contents: read` | `publish` (`environment: release-signing`) | `contents: write` | `GH_TOKEN=${{ github.token }}` to create/upload explicit allowlisted release assets (write, required); optional environment secrets `NREA_RELEASE_METADATA_KEY_PEM`/`NREA_RELEASE_METADATA_PUBLIC_KEY_PEM` for metadata signing (signing skipped if key absent) |
| `dogfood.yml` | `push`/`pull_request` on `crates/**`, `fixtures/**`, `benchmarks/**`, `.github/workflows/dogfood.yml`; `workflow_dispatch` | `contents: read` | `dogfood` | inherits `contents: read` (timeout 10 min) | checkout only (not persisted) |

Triggers were not changed. `release.yml` keeps its `preflight` green-CI gate; `publish`
remains the only job with `contents: write` and now runs in the protected `release-signing`
environment. It verifies the explicit six-asset allowlist (`scripts/prepare_release_assets.py`),
optionally signs metadata through `scripts/release_workflow_sign.py`, uploads only allowlisted
assets plus metadata when produced, and uses no `--clobber`. `release.yml` and `dogfood.yml` do
not interpolate untrusted event fields into `run:` scripts (values come from fixed matrix
constants, `GITHUB_*` environment variables, or step `env:`).

## Verification procedure

Run from the repository root. These commands are read-only and need network access for the
GitHub queries (authenticated `gh` is recommended; unauthenticated `gh api` is rate-limited).

### 1. Re-resolve official refs and compare to the pins

```bash
# Tags (repeat for each action/tag in the table above)
git ls-remote https://github.com/actions/checkout refs/tags/v4
git ls-remote https://github.com/actions/setup-python refs/tags/v5
git ls-remote https://github.com/actions/setup-node refs/tags/v4
git ls-remote https://github.com/actions/upload-artifact refs/tags/v4
git ls-remote https://github.com/actions/download-artifact refs/tags/v4

# Cross-check with GitHub API; if .object.type is "tag", dereference it first:
gh api repos/actions/checkout/git/ref/tags/v4 --jq '.object.sha + " " + .object.type'
# For an annotated tag:
# gh api repos/OWNER/REPO/git/tags/<tag-object-sha> --jq '.object.sha'

# dtolnay/rust-toolchain: stable is a branch
git ls-remote https://github.com/dtolnay/rust-toolchain refs/heads/stable
gh api repos/dtolnay/rust-toolchain/commits/stable --jq '.sha'
```

The SHA printed for each ref must equal the pin in the workflow file and in the table above.
A mismatch means the upstream tag/branch moved; review the upstream diff before updating the
pin, or keep the old SHA if no update is intended.

### 2. Check every workflow `uses:` is SHA-pinned

```bash
python - <<'PY'
import glob, re, sys
pat = re.compile(r'^\s*-?\s*uses:\s*([^\s#]+)(?:\s*#\s*(.*))?$')
bad = []
for f in sorted(glob.glob('.github/workflows/*.yml') + glob.glob('.github/workflows/*.yaml')):
    for n, line in enumerate(open(f, encoding='utf-8'), 1):
        s = line.rstrip('\n')
        if 'uses:' not in s:
            continue
        m = pat.match(s)
        if not m:
            bad.append((f, n, s))
            continue
        ref, comment = m.group(1), m.group(2)
        repo, _, sha = ref.rpartition('@')
        if not repo or not re.fullmatch(r'[0-9a-f]{40}', sha) or not comment:
            bad.append((f, n, s))
        else:
            print(f'{f}:{n}: {repo}@{sha} # {comment}')
print('UNPINNED:', bad)
sys.exit(1 if bad else 0)
PY
```

### 3. Validate workflow syntax

```bash
python -c "import glob, yaml; [yaml.safe_load(open(f, encoding='utf-8')) for f in glob.glob('.github/workflows/*.yml')]"
actionlint -no-color   # if actionlint is installed
python tools/secret_scan.py --all
```

Also scan the changed working-tree files with the `tools/secret_scan.py` rule set (the
script's built-in modes scan git history/staged diffs, not unstaged files) or inspect the
diff before staging. Never commit keys, tokens, `.env` files or personal paths.

## Update policy

- **Manual pin updates (current):** update pins deliberately when a security advisory
  affects an action, when a needed bug fix is available, or at a regular review point
  (suggested: each release cycle). Dependabot/Renovate is not configured in this repository;
  if added later, its PRs must still be reviewed and the SHA verified against the official
  repository before merge.
- **Update steps:** (1) inspect the upstream release notes/diff between the old and new
  commit; (2) resolve the new tag/branch SHA with `git ls-remote` and cross-check with
  `gh api` (dereferencing annotated tags); (3) replace the SHA in every workflow use and
  update the `# <tag>` comment; (4) update the pin table and date in this document;
  (5) run YAML parsing/`actionlint`, the unpinned-uses check, `python tools/secret_scan.py
  --all`, and let CI run on the branch before merging.
- **`dtolnay/rust-toolchain@stable`:** because `stable` is a moving branch, its pin does not
  track upstream automatically. Re-resolve `refs/heads/stable` at each review and update
  deliberately. If reproducible compiler versions become a requirement, add an explicit
  `toolchain:` input and document it as a behavior change.
- **No tag-pinned fallbacks:** do not merge a workflow that references an action by tag or
  branch, even temporarily on a development branch.
- **Workflow changes:** keep top-level `permissions: contents: read`; add job-level
  permissions only for what the job actually calls; do not add `pull_request_target`,
  `workflow_run`, repository secrets or non-GitHub third-party actions without a security
  review and an entry in this document.

## Residual risks and limitations

- **Pinned commit trust:** SHA pinning prevents a retargeted tag or branch from changing
  what CI runs. It does not make the pinned commit itself trusted: a compromised action
  maintainer could publish a malicious new commit under a new SHA (which requires an
  explicit pin update) or delete/replace repository refs (availability risk). Existing
  commit objects are content-addressed, and GitHub immutable releases/tag protection are
  defense-in-depth for upstreams that use them.
- **Runtime downloads are not SHA-pinned:** `dtolnay/rust-toolchain` installs the current
  stable Rust toolchain from Rust distribution infrastructure; `actions/setup-python`
  (`python-version: '3.12'`) and `actions/setup-node` (`node-version: '20'`) resolve the
  latest matching patch release at run time; Cargo crates, PyPI `jsonschema`, npm packages
  used by fixtures, and GitHub-hosted runner images (`ubuntu-latest`, `windows-latest`,
  `macos-latest`) are also moving inputs outside the action-pin boundary. `cargo build` in
  `dogfood.yml` and `release.yml` uses `--locked`; `ci.yml` still does not pass `--locked`.
- **Moving branch pin:** `dtolnay/rust-toolchain@stable` is pinned to the 2026-12-16 branch
  snapshot; until manually updated it will not receive upstream action-code fixes.
- **Release asset integrity:** release `.sha256` files are generated and uploaded by the same
  release workflow; `scripts/prepare_release_assets.py` verifies each binary against its sidecar
  before upload and only the explicit allowlist is uploaded. Checksums verify integrity and
  transport but do not prove publisher identity; trust still relies on GitHub release access
  control and workflow run history. The workflow has an optional owner-key-gated Ed25519
  metadata signing step (`scripts/release_workflow_sign.py`), but no owner key is provisioned
  and no signed metadata has been published; there is no GPG/minisign publisher signing of
  release assets (see `docs/release-verification.md`, `docs/release-metadata.md`).
- **Token scope in `publish`:** the `publish` job necessarily has `contents: write` and runs
  `actions/checkout` even though its steps do not use the checked-out repository files
  (`persist-credentials: false` prevents the token from being written to `.git/config`).
  Removing the unused checkout is a possible follow-up, but was not done here to keep the
  change limited to pinning/credential persistence.
- **No artifact attestations/SLSA provenance:** workflows do not generate GitHub artifact
  attestations or SLSA provenance for release binaries.
- **Branch protection / required checks:** not managed by files in this repository; enable
  required `ci`, `secret-scan` and `dogfood` checks in GitHub branch protection separately.

## Validation performed (2026-12-17 UTC)

- YAML parse with Python 3.12.10 + PyYAML 6.0.3: all four workflow files parsed successfully
  (`ci.yml` jobs `rust`, `macos-smoke`, `schemas-and-secrets`; `dogfood.yml` job `dogfood`;
  `release.yml` jobs `preflight`, `build`, `publish`; `secret-scan.yml` job `scan`).
- Earlier 2026-12-16 `actionlint -no-color`: exit 0, no findings (re-run after workflow edits is
  recommended in CI/local tooling when available). Cycle 66 workflow edits were YAML-parsed and
  checked by `scripts/test_release_workflow.py` (19 tests).
- Pin check: all 16 `uses:` entries across the four workflows matched
  `owner/repo@<40-hex-sha> # <tag>`; zero unpinned entries.
- Secret scan: `python tools/secret_scan.py --all` passed and a working-tree scan of the
  changed workflow files and this document against the `tools/secret_scan.py` rules found no
  hits.
- No commit, push or merge was performed as part of this hardening change.
