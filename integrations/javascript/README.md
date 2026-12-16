# JavaScript / Node integration

`scan-release.mjs` is a zero-dependency Node 24+ wrapper that runs `nrea scan` on a release directory and fails the process when findings reach a severity threshold. It is meant for CI or npm `prepublishOnly` / `postbuild` scripts.

## Requirements

- Node 24+ (uses `node:` imports and modern syntax; no `npm install` needed).
- The `nrea` CLI binary, either on `PATH` or via `NREA_BIN` / `--nrea-bin`.

## CLI contract

The wrapper invokes the Nrea CLI as:

```sh
nrea scan <release-dir> --profile <profile> --json <report.json> --fail-on <severity>
```

(`--fail-on` is omitted when the wrapper threshold is `none`.) It reads the JSON report written by `--json`: a `findings` array (or `issues` / `results` / `vulnerabilities` / `items`, or a top-level array). Each finding's severity comes from `severity`, `level`, `risk` or `priority`. Recognized levels: `info`, `low`, `medium`, `high`, `critical` (plus `informational`, `note`, `moderate`, `warn`, `warning`, `error`, normalized to the CLI's five levels before `--fail-on` is passed).

- If the report is parsed, the wrapper enforces the threshold from the report: it fails when any finding is at or above the threshold (unknown severities fail conservatively unless the threshold is `none`). The CLI's own policy-gate exit (`1`) is not double-counted; CLI usage/IO errors (exit `>= 2`) always fail.
- With `--fail-on-severity none`, the wrapper is report-only: it omits `--fail-on` and never fails on findings, but still fails on CLI errors (`>= 2`) or a missing/unparseable report.
- If the report is missing or unparseable, the wrapper prints a warning and falls back to the CLI exit code (any non-zero exit fails; exit `0` passes).

If your `nrea` build uses different flags or report keys, adjust `cliArgs` / `FINDING_KEYS` near the top of the script.

## Usage

```sh
# Uses NREA_BIN if set, otherwise "nrea" on PATH
node integrations/javascript/scan-release.mjs fixtures/javascript-demo \
  --profile standard \
  --fail-on-severity high \
  --output nrea-report.json

# Explicit binary
node integrations/javascript/scan-release.mjs dist/release \
  --nrea-bin ./target/release/nrea --profile hardened --fail-on-severity medium
```

Options:

| Option | Default | Description |
|---|---|---|
| `--profile` | `standard` | `audit`, `standard` or `hardened` |
| `--fail-on-severity` | `high` | `info`, `low`, `medium`, `high`, `critical`, or `none` (report-only) |
| `-o`, `--output` | temp file | Path for the JSON report; any existing file at that path is replaced before the run (temp file deleted after the run if omitted) |
| `--nrea-bin` | `$NREA_BIN` or `nrea` | CLI binary path |

Exit codes: `0` pass, `1` findings at/above threshold or `nrea` failed, `2` usage error or CLI could not be started.

## Example package script

```json
{
  "scripts": {
    "release:check": "node integrations/javascript/scan-release.mjs dist/release --profile standard --fail-on-severity high --output nrea-report.json"
  }
}
```
