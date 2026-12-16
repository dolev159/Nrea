# GitHub Actions integration (reusable composite action)

`action.yml` is a composite action that runs the Nrea CLI on a release directory, enforces a severity threshold, uploads the JSON report as a workflow artifact, and can optionally emit a SARIF 2.1.0 report and upload it with `github/codeql-action/upload-sarif`. It is a local/reusable action in this repository, not a Marketplace listing.

## Inputs

| Input | Default | Description |
|---|---|---|
| `path` | `.` | Release directory to scan. |
| `profile` | `standard` | Nrea policy profile: `audit`, `standard`, or `hardened`. |
| `output` | `nrea-report.json` | Path of the JSON report to write and upload. |
| `baseline` | (empty) | Optional previous `nrea scan` JSON report; findings with the same stable id are suppressed so only new findings gate the job. Treat as trusted input. |
| `fail-on-severity` | `high` | Lowest severity that fails the job: `info`, `low`, `medium`, `high`, or `critical`. |
| `sarif` | `false` | Set to `"true"` to also write a SARIF report and upload it with `github/codeql-action/upload-sarif`. Requires the caller to grant `security-events: write`. |
| `sarif-output` | `nrea-report.sarif` | Path of the SARIF report to write and upload when `sarif` is `"true"`. |

Existing inputs and the JSON artifact (`nrea-report-<job id>`) are unchanged.

## How it works

1. **Locate or build nrea** — uses `nrea` if it is already on `PATH`. Otherwise, if `Cargo.toml` exists in the workspace root, runs `cargo build --release --locked` and adds `target/release` to `GITHUB_PATH`. If neither is available, the step fails with a clear message.
2. **Run nrea scan** — executes:

   ```sh
   nrea scan "<path>" --profile "<profile>" --json "<output>" --fail-on "<fail-on-severity>"
   ```

   When `sarif: "true"` it also passes `--sarif "<sarif-output>"`; when
   `baseline` is non-empty it also passes `--baseline "<baseline>"`. The step fails when `nrea` exits non-zero (exit `1` = policy gate failed, exit `2` = usage or IO error).
3. **Upload Nrea report** — uploads the JSON report with `actions/upload-artifact@v4` (artifact `nrea-report-<job id>`, `if: always()`, `if-no-files-found: warn`).
4. **Upload Nrea SARIF report** (only when `sarif: "true"`) — runs `github/codeql-action/upload-sarif@v3` with `if: always()`, so SARIF is uploaded even when the scan step failed the policy gate after writing the report. The SARIF report is emitted by the CLI (`nrea scan --sarif`).

The action uses the Nrea CLI flags `scan <dir> --profile <profile> --json <report> --sarif <sarif-report> --fail-on <severity>`. If your CLI build differs, adjust the scan step.

## Permissions

Least privilege is caller-controlled; a composite action cannot elevate the token itself.

- JSON-only usage (default): `contents: read` is enough.
- SARIF upload (`sarif: "true"`): the calling job needs `security-events: write` in addition to `contents: read`. Grant it only to the job that enables SARIF, not workflow-wide. On pull requests from forks, GitHub normally gives a read-only token, so SARIF upload from untrusted fork PRs is not expected to work.

## Usage

```yaml
permissions:
  contents: read

jobs:
  nrea:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: ./integrations/github-actions
        with:
          path: dist/release
          profile: hardened
          output: nrea-report.json
          fail-on-severity: high
```

With SARIF upload (job-scoped write permission):

```yaml
permissions:
  contents: read

jobs:
  nrea-sarif:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: ./integrations/github-actions
        with:
          path: dist/release
          profile: hardened
          output: nrea-report.json
          sarif: "true"
          sarif-output: nrea-report.sarif
          fail-on-severity: high
```

From another repository, reference the action by git path:

```yaml
- uses: <owner>/Nrea/integrations/github-actions@main
```

A full example with three jobs (two JSON-only fixtures and one SARIF upload) is in `examples/nrea.yml`. Copy it to `.github/workflows/` to enable it.

## Limitations

- Not published to GitHub Marketplace and not verified against a released `nrea` binary in this repo.
- Building from source requires a Rust toolchain and `Cargo.toml` at the workspace root; on GitHub-hosted `ubuntu-latest` runners `cargo` is preinstalled, and `--locked` requires a committed `Cargo.lock`.
- Running the action more than once in the same job overwrites the same artifact name (job-scoped) and report path; use separate jobs or distinct `output`/job names.
- The SARIF upload path (`github/codeql-action/upload-sarif@v3`) has **not** been executed on GitHub Actions in local validation; only local YAML/input checks and local CLI SARIF generation were performed. If `nrea scan` fails with exit `2` before writing the SARIF file, the SARIF upload step will also fail because the file is missing.
- The action references `actions/upload-artifact@v4` and `github/codeql-action/upload-sarif@v3` by tag. If your repository requires SHA-pinned actions (as `.github/workflows/` does), pin those refs to reviewed commit SHAs.
- See `docs/ci-integration.md` for Docker, pre-commit, and detailed CI caveats.
