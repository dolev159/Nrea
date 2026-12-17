# Optional external tools (adapters)

NREA works with zero external tools. The external adapters below are strictly
optional: they run only when the tool is found on `PATH` and
`policy.scan.secret_scan` is `true`. When `policy.scan.secret_scan` is `false`,
every external adapter is reported as `skipped` (not clean) and no external
process is started.

Known limitation: external tools scan the target root with their own traversal
rules; NREA policy limits (`max_depth`, `max_files`, `max_total_bytes`) and
symlink rules are enforced by NREA's built-in scanner and traversal, not by the
external tool process. Each external run is bounded by a 60 s timeout, output
capture is capped at 4 MiB per stream, and gitleaks writes its JSON report into
a fresh private temp directory (0700 on Unix) that is deleted immediately after
a bounded, symlink-checked read. Tool output paths containing `..` are reduced
to a safe basename before they enter reports.

Missing, skipped, timed-out, or failed tools are reported honestly in the scan
report `capabilities` list as `unknown` or `skipped` with a detail that says
"UNKNOWN, not clean" / "SKIPPED, not clean". A missing tool is never reported
as a clean result. stdout/stderr capture is capped at 4 MiB per stream, so a
reported syft SBOM byte count is the captured size (not the full output size
when larger).

Reports never include absolute personal paths, temp file paths, or raw secret
values. Capability details contain tool names/versions and relative paths only.

## Adapters

### gitleaks (secret scanning)

- Trigger: `gitleaks` found on `PATH` and `policy.scan.secret_scan == true`.
- Exact command (no shell, stdin is null, bounded timeout 60 seconds):

  ```
  gitleaks detect --no-git --redact --source <root> --report-format json --report-path <tempfile>
  ```

- A fresh private temp directory (`nrea-gitleaks-<pid>-<nanos>-<seq>/`, mode 0700
  on Unix) is created under the OS temp directory; the report file `report.json`
  inside it is read at most 16 MiB after a symlink/regular-file check, and the
  directory is deleted immediately after reading (also on failure).
- Exit codes: `0` = no leaks reported; `1` = leaks found (not an error); any
  other exit code, spawn failure, or timeout is reported as `unknown`.
- Parsed fields: `RuleID`, `File`, `StartLine`, `Description`. `Match` and
  `Secret` values are never copied into the report.
- Mapping to NREA findings:
  - `rule_id`: `NREA-EXT-GITLEAKS`
  - `origin`: `external:gitleaks`
  - `category`: `secret-exposure`
  - `severity`: `critical` when `RuleID` mentions `private-key` /
    `private_key` / `privatekey`, otherwise `high`
  - `path`: relative to the scanned root (absolute `File` values are stripped
    to the root; if they cannot be made relative, only the file name is kept)
  - `evidence`: rule id, line number, and a truncated/redacted description
    (matched/secret values are replaced with `[redacted]` if present)
  - `remediation`: "Remove/rotate secret; use a secret manager instead of
    shipping it in the release."
- Deduplication: external findings are kept alongside built-in findings with
  their distinct rule id (`NREA-EXT-GITLEAKS` vs `NREA-SEC-*`).
- Finding ids include path, line, and rule so multiple leaks in one file get
  distinct ids and deterministic ordering.
- Gitleaks is **not vendored** and not bundled with NREA. Install it from the
  upstream project. Gitleaks is distributed under the MIT License
  (https://github.com/gitleaks/gitleaks). The adapter was implemented and
  tested against gitleaks 8.30.1; flag behavior may vary across major versions.
  Upstream defaults/config (including `.gitleaks.toml` in the scanned tree and
  `GITLEAKS_CONFIG*` environment variables) apply because gitleaks is invoked
  as-is.

### syft (SBOM generation)

- Trigger: `syft` found on `PATH` and `policy.scan.secret_scan == true`.
- Exact command (stdin null, timeout 60 seconds):

  ```
  syft <root> -o cyclonedx-json
  ```

- The adapter strictly validates the CycloneDX JSON output: duplicate JSON keys
  are rejected, `bomFormat` must be `CycloneDX`, `specVersion` must be a dotted
  numeric version (2-3 numeric components, 1-3 digits each), and optional
  `components` must be an array of objects capped at 20,000 entries. On success the capability detail records the tool
  version, output size, component count and spec version, and the scan report
  includes an optional `external_sbom` object (`tool`, `spec_version`,
  `component_count`; omitted when absent/invalid). The generated SBOM itself is
  **not** embedded in the scan report. Invalid JSON/output, failures and
  timeouts are reported as `unknown` (not clean).
- Syft is not vendored. Upstream project: Anchore Syft
  (https://github.com/anchore/syft), Apache-2.0 License.

### osv-scanner, trivy, cosign (availability/version check only)

- Trigger: tool found on `PATH` and `policy.scan.secret_scan == true`.
- These adapters do **not** run a full scan. They run a bounded version check
  only (`<tool> --version`, timeout 5 seconds; `cosign version` fallback).
- If found and the version check succeeds: capability status `supported` with
  detail "availability/version check only, full scan not run".
- If missing: status `unknown` ("Not installed on PATH ... UNKNOWN, not
  clean"). If found but the version check fails: status `unknown`.
- Not vendored. Upstream projects/licenses: OSV-Scanner
  (https://github.com/google/osv-scanner, Apache-2.0), Trivy
  (https://github.com/aquasecurity/trivy, Apache-2.0), Cosign
  (https://github.com/sigstore/cosign, Apache-2.0).

## Limits and safety

- No shell is used; arguments are passed directly to the process.
- stdin is null for every invocation.
- Timeouts: 60 seconds for gitleaks and syft, 5 seconds for version checks.
- Process output from gitleaks (stdout/stderr) is discarded; only the bounded
  JSON report file is parsed.
- Windows child processes are spawned with `CREATE_NO_WINDOW`.
- Errors from spawn/timeout are classified into generic reasons without
  embedding executable or temp paths in the report.

## Policy gate

The adapter gate is `policy.scan.secret_scan` (default `true` in the built-in
profiles). There is no separate `external_tools` policy field in `nrea-core`;
setting `scan.secret_scan` to `false` disables both built-in secret scanning
and external adapters, and records each external capability as `skipped`.
