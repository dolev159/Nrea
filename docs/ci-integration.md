# CI and developer integrations

This document covers the packaging pieces around the existing `nrea` CLI:

- `Dockerfile` and `.dockerignore` (container image for `nrea`)
- `.pre-commit-hooks.yaml` plus `scripts/pre-commit-nrea.sh` and
  `scripts/pre-commit-nrea.ps1` (read-only pre-commit gate)
- `integrations/github-actions/action.yml` and its `README.md` / `examples/nrea.yml`
  (composite GitHub Action with optional SARIF output/upload)

The NREA CLI remains a single native binary with no required external runtime
dependencies; these files only wrap it for developer and CI workflows. Optional external
tools (gitleaks, syft, osv-scanner, trivy, cosign) are still detected only if present on
`PATH` inside the environment where `nrea` runs.

## Docker image

`Dockerfile` is a multi-stage build:

1. **Builder** (`rust:1-bookworm`): copies only `Cargo.toml`, `Cargo.lock`, and `crates/`
   from the build context (enforced by `.dockerignore`) and runs
   `cargo build --release --locked -p nrea-cli`.
2. **Runtime** (`debian:bookworm-slim`): copies `/build/target/release/nrea` to
   `/usr/local/bin/nrea`, runs as non-root user `10001:10001`, sets `WORKDIR /workspace`,
   and uses `ENTRYPOINT ["nrea"]` with default `CMD ["--help"]`.

Build and run (requires Docker; build stage needs Cargo registry access for crate
dependencies, the same as a local `cargo build --release --locked`):

```sh
docker build -t nrea-cli .
docker run --rm nrea-cli --version
docker run --rm -v "$PWD:/workspace:ro" nrea-cli scan /workspace --profile standard --fail-on high
```

Notes:

- Mount the target directory read-only (`:ro`) when scanning; `nrea scan` is read-only,
  and reports are only written if you pass `--json`/`--sarif`/`--html` to a writable path.
- The container runs as UID/GID `10001`; if you need to write a report into a bind mount,
  mount a writable output directory or override `--user`.
- The build uses `rust:1-bookworm` and `debian:bookworm-slim` tags. No image digest is
  pinned and no extra packages are installed in the runtime stage.
- **Validation status: NOT BUILT / NOT TESTED locally.** Docker was not available in the
  local validation environment, so neither the image build nor a container run was
  executed. Only the Dockerfile/.dockerignore contents were reviewed and YAML/file checks
  were run on the other integration files. Build the image in a Docker-capable
  environment before relying on it in CI.

## Pre-commit hook

`.pre-commit-hooks.yaml` exposes hook id `nrea-scan`. It uses `language: script` with
`entry: scripts/pre-commit-nrea.sh`, `pass_filenames: false`, and `always_run: true`, so
the script scans a directory rather than individual staged files (the CLI `scan` command
accepts a directory).

The hook is read-only: it calls only:

```sh
nrea scan "<path>" --profile "<profile>" --fail-on "<fail-on>" [--baseline "<report.json>"]
```

It does not pass `--json`, `--sarif`, or `--html`, and never invokes `protect` or
`harden`, so no files are created or modified in the scanned tree.

### Installation

1. Install `nrea` on `PATH` (see `docs/installation.md`) and install `pre-commit`.
   The shell hook requires `bash`; on Windows use Git Bash/WSL for the pre-commit hook,
   or run the PowerShell script directly (below).
2. Ensure `scripts/pre-commit-nrea.sh` has the executable bit in git (for example
   `chmod +x scripts/pre-commit-nrea.sh` or `git update-index --chmod=+x
   scripts/pre-commit-nrea.sh` before committing).
3. Add the hook to `.pre-commit-config.yaml` in your repository:

```yaml
repos:
  - repo: https://github.com/dolev159/Nrea
    rev: <tag-or-commit>
    hooks:
      - id: nrea-scan
        args: ["--path", "dist/release", "--profile", "standard", "--fail-on", "high"]
```

Without `args`, the hook scans the current directory (`--path .`) with profile
`standard` and fails on `high` (the CLI defaults are made explicit by the script).

### Configuration

Options can be passed as hook `args` or through environment variables:

| Option | Environment variable | Default | Meaning |
|---|---|---|---|
| `--path <dir>` | `NREA_PRECOMMIT_PATH` | `.` | Directory to scan. |
| `--profile <name>` | `NREA_PRECOMMIT_PROFILE` | `standard` | Policy profile: `audit`, `standard`, `hardened`, or `custom` (custom requires a policy file through the CLI; the hook uses profiles only). |
| `--fail-on <level>` | `NREA_PRECOMMIT_FAIL_ON` | `high` | Lowest severity that fails: `info`, `low`, `medium`, `high`, `critical`. |
| `--baseline <file>` | `NREA_PRECOMMIT_BASELINE` | (empty) | Optional previous `nrea scan` JSON report; only new findings gate the commit. Treat as trusted input. |
| `--nrea <binary>` | `NREA_BIN` | `nrea` | Path/name of the `nrea` binary. |

Exit behavior:

- `0`: scan completed with no findings at or above `--fail-on`; prints a `PASS` line.
- `1`: policy gate failed (findings at or above the threshold); prints a `FAIL` line and
  blocks the commit.
- `2`: usage or IO error (missing binary, scan path is not a directory, bad arguments, or
  the CLI's own exit `2`).

Windows PowerShell equivalent (manual or local hook use):

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\pre-commit-nrea.ps1 -Path . -Profile standard -FailOn high
```

The PowerShell script has the same options (`-Path`, `-Profile`, `-FailOn`, `-Nrea`), the
same environment variables, and the same exit codes. `pre-commit` itself is not installed
in the local validation environment, so the hook was not exercised through the
`pre-commit` runner; the scripts were syntax-checked and tested directly against the local
`nrea` binary.

### Limitations

- The hook scans a directory, not the staged diff; `pass_filenames: false` avoids treating
  staged filenames as scan directories. Use `--path` to point at a release directory if
  scanning a full repository is too broad or slow (the CLI has policy file/byte limits and
  skips `.git` by default).
- A custom policy file is not exposed by the hook script; use the CLI directly if you need
  `--policy`.
- Pre-commit does not run the hook on files if `always_run` is removed; the shipped hook
  intentionally runs on every commit attempt for the configured path.

## GitHub Actions composite action

`integrations/github-actions/action.yml` preserves the existing inputs (`path`, `profile`,
`output`, `fail-on-severity`) and the existing JSON artifact upload
(`nrea-report-<job id>`). It adds two optional inputs:

| Input | Default | Description |
|---|---|---|
| `sarif` | `false` | Set to `"true"` to pass `--sarif <sarif-output>` to `nrea scan` and upload the result with `github/codeql-action/upload-sarif`. |
| `sarif-output` | `nrea-report.sarif` | SARIF report path used when `sarif` is `"true"`. |
| `baseline` | (empty) | Optional previous `nrea scan` JSON report passed as `--baseline`; findings with the same stable id are suppressed and only new findings gate the job. |

When `sarif: "true"`, the scan step passes `--sarif`; when `baseline` is non-empty it
also passes `--baseline`. The CLI writes SARIF 2.1.0 before evaluating `--fail-on`, so
the SARIF upload step (`if: always() && inputs.sarif == 'true'`) still runs when the
policy gate fails with exit `1`. If the scan exits `2` before writing
the file, the upload step will fail on the missing SARIF file.

### SARIF artifact locations (development)

`scan --sarif`, `protect --sarif` and `report --format sarif` emit release-relative URI paths,
not paths relative to the checkout. For example, `src/a #1%.c` becomes `src/a%20%231%25.c`.
Input is a filename, never a pre-encoded URI. Backslashes are treated as separators. Empty
segments, absolute paths, colons, controls and segments ending in a dot or space cause the
location to be omitted. The result still carries `properties.findingId` and is marked
`properties.locationOmitted: true`; the original scan JSON retains the path. This does not
map archive entries to checkout files. Check viewer behavior before relying on clickable links.

Regression checks: `cargo test -p nrea-report sarif` and
`cargo test -p nrea-cli --test security_extra sarif_conversion`. The historical generic release
SARIF remains unchanged; regenerate reports from scan JSON to get single-copy evidence messages.

### Permissions and least privilege

- Default JSON-only usage needs only `contents: read`.
- SARIF upload requires `security-events: write` on the calling job (composite actions
  cannot grant permissions). Keep `contents: read` at workflow level and grant
  `security-events: write` only on the job that sets `sarif: "true"`; see the
  `scan-generic-release-sarif` job in `integrations/github-actions/examples/nrea.yml`.
- Pull requests from forks normally receive a read-only token, so SARIF upload from
  untrusted fork PRs is not expected to work. Do not switch to `pull_request_target` to
  work around this.
- The action uses `actions/upload-artifact@v4` (existing) and
  `github/codeql-action/upload-sarif@v3` (new) by tag. Repositories that require
  SHA-pinned actions should pin these refs after review; `.github/workflows/` in this
  repository is SHA-pinned and was not modified by this task.

### Validation status and limitations

- Local validation: YAML parsed with PyYAML; action inputs/outputs cross-checked against
  `examples/nrea.yml` and `README.md`; local `nrea scan --sarif` generation produced a
  SARIF 2.1.0 file (`version: 2.1.0`).
- **SARIF upload was NOT TESTED on GitHub Actions.** No workflow run was performed
  locally or remotely for this task, so the `upload-sarif` step and `security-events:
  write` permission behavior are unverified in a real runner. Treat the SARIF job in
  `examples/nrea.yml` as an example to verify in a test branch/workflow before relying on
  code-scanning alerts.
- The action still builds from source when `nrea` is not on `PATH` and `Cargo.toml`
  exists; that path requires a Rust toolchain and committed `Cargo.lock`.
- Existing caveat: running the action more than once in the same job overwrites the same
  artifact name and report path.

## Local validation commands

From the repository root (read-only checks; no Docker or GitHub Actions execution):

```sh
python -c "import yaml; [yaml.safe_load(open(p, encoding='utf-8')) for p in ['.pre-commit-hooks.yaml','integrations/github-actions/action.yml','integrations/github-actions/examples/nrea.yml']]"
bash -n scripts/pre-commit-nrea.sh
./target/release/nrea scan fixtures/generic-release --profile standard --fail-on high --sarif /tmp/nrea-check.sarif
```

See also `integrations/github-actions/README.md` for action usage.
