# GitHub Actions integration (reusable composite action)

`action.yml` is a composite action that runs the Nrea CLI on a release directory, enforces a severity threshold, and uploads the JSON report as a workflow artifact. It is a local/reusable action in this repository, not a Marketplace listing.

## Inputs

| Input | Default | Description |
|---|---|---|
| `path` | `.` | Release directory to scan. |
| `profile` | `standard` | Nrea policy profile: `audit`, `standard`, or `hardened`. |
| `output` | `nrea-report.json` | Path of the JSON report to write and upload. |
| `fail-on-severity` | `high` | Lowest severity that fails the job: `info`, `low`, `medium`, `high`, or `critical`. |

## How it works

1. **Locate or build nrea** — uses `nrea` if it is already on `PATH`. Otherwise, if `Cargo.toml` exists in the workspace root, runs `cargo build --release --locked` and adds `target/release` to `GITHUB_PATH`. If neither is available, the step fails with a clear message.
2. **Run nrea scan** — executes:

   ```sh
   nrea scan "<path>" --profile "<profile>" --json "<output>" --fail-on "<fail-on-severity>"
   ```

   The step fails when `nrea` exits non-zero (exit `1` = policy gate failed, exit `2` = usage or IO error).
3. **Upload Nrea report** — uploads the report with `actions/upload-artifact@v4` (artifact `nrea-report-<job id>`, `if: always()`, `if-no-files-found: warn`).

The action uses the Nrea CLI flags `scan <dir> --profile <profile> --json <report> --fail-on <severity>`. If your CLI build differs, adjust the scan step.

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

From another repository, reference the action by git path:

```yaml
- uses: <owner>/Nrea/integrations/github-actions@main
```

A full example with two jobs (one per fixture) is in `examples/nrea.yml`. Copy it to `.github/workflows/` to enable it.

## Limitations

- Not published to GitHub Marketplace and not verified against a released `nrea` binary in this repo.
- Building from source requires a Rust toolchain and `Cargo.toml` at the workspace root; on GitHub-hosted `ubuntu-latest` runners `cargo` is preinstalled, and `--locked` requires a committed `Cargo.lock`.
- Running the action more than once in the same job overwrites the same artifact name (job-scoped) and report path; use separate jobs or distinct `output`/job names.
