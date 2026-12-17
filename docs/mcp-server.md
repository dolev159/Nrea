# NREA MCP server (local stdio, experimental)

`integrations/mcp/nrea-mcp.mjs` is an experimental, local-only
[Model Context Protocol](https://modelcontextprotocol.io/) (MCP) server for NREA.
It lets a coding agent run a small, read-only subset of the NREA CLI (`scan`,
`verify`, `plan`, `doctor`) through newline-delimited JSON-RPC 2.0 over stdio.

The server uses Node.js standard-library modules only. There are no npm
dependencies, no network calls, and no shell execution. It does not replace the
NREA CLI, its policies, or its documentation; it exposes bounded summaries of
four existing commands.

## Safety model

- **Read-only tool surface.** Only `nrea_scan`, `nrea_verify`, `nrea_plan`, and
  `nrea_doctor` are exposed. There are no protect, harden, init, keygen, attest,
  asset, report, compare, or benchmark tools. The MCP server does not modify the
  scanned/verified directory. Each CLI invocation writes its JSON report to a
  private temporary directory created with `mkdtemp` (mode `0700` where
  supported); that directory is removed in a `finally` block.
- **Root confinement.** All input paths must stay inside the allowed root:
  `NREA_MCP_ROOT` if set, otherwise the server process's current working
  directory. Relative paths are resolved against the allowed root. The server
  resolves the real path of the root and of each target, then rejects paths
  outside the root, symlink/junction escapes, NUL bytes, missing paths, and
  wrong target kinds (for example a file passed where a directory is required).
  This applies to `path`, `public_key`, and `scan_report_path`.
- **No shell.** The CLI is launched with `spawnSync` using `shell: false` and a
  fixed argument array. Stdin for the child is ignored, `windowsHide` is true,
  the child runs with the allowed root as its working directory, and only the
  NREA CLI resolved as described below is launched. The MCP server itself never
  invokes a shell or makes network calls. NREA's own CLI behavior (for example
  optional external tool probes in `doctor` or optional adapters in `scan`) is
  documented in [`docs/cli-reference.md`](cli-reference.md).
- **`--no-config` everywhere.** Each command is run with `--no-config`, so an
  auto-discovered `nrea.config.json` cannot silently change profiles, policy
  paths, or gates. Tool arguments are validated against fixed enums and ranges.
- **Bounded child process.** `NREA_MCP_TIMEOUT_MS` defaults to `120000` ms and
  is clamped to `1000`-`600000` ms. Child stdout/stderr uses a 16 MiB
  `maxBuffer`. Timeouts, spawn failures, crashes, non-gate exit codes, and
  invalid JSON reports become tool errors.
- **Strict JSON and message bounds.** Protocol messages and CLI reports are parsed with a strict
  duplicate-key/BOM/trailing-data-rejecting parser (shared with the PQ tooling); messages over
  1 MiB are rejected, and the stdio queue is capped with input pause/resume backpressure.
- **Bounded output.** Report JSON is parsed and summarized, never dumped raw.
  Findings are capped at `max_findings` (1-200, default 50); verify issues are
  capped at 200; plan actions are capped at 50; strings, arrays, skipped items,
  limitations, notes, and capabilities have fixed caps. `content[0].text` is a
  valid JSON summary (also mirrored in `structuredContent`) with an `isError`
  boolean on the tool result.
- **Temporary path hygiene.** Temporary report paths are redacted to `<temp>`
  in summaries and error details. Temporary directories are removed after each
  call, including on failure. Report content itself is not a general
  secret-redaction system; see [Limitations](#limitations-and-non-goals).

## Requirements and CLI resolution

- Node.js 18 or newer (tested with Node.js 24). No `npm install` is needed.
- An NREA CLI binary or Node CLI script. Build the release binary from the
  repository root with:

  ```sh
  cargo build --release -p nrea-cli
  ```

CLI resolution order:

1. `NREA_BIN`, if set. A relative value is resolved from the server process's
   current working directory. If it points to a `.js`, `.mjs`, or `.cjs` file,
   the server runs it with the current Node executable (`process.execPath`) and
   still uses `shell: false`.
2. `target/release/nrea.exe` or `target/release/nrea` under the repository root
   (resolved relative to `integrations/mcp/nrea-mcp.mjs`).
3. `target/debug/nrea.exe` or `target/debug/nrea` under the repository root.

If none exists, tool calls return a clear tool error explaining how to build
the CLI or set `NREA_BIN`.

## Running and MCP client configuration

The server reads newline-delimited JSON-RPC 2.0 on stdin and writes one JSON
response per line on stdout. stdout is reserved for protocol messages;
diagnostics go to stderr only. EOF or a broken stdin exits with code 0.

Example generic MCP client configuration (use an absolute path to the script if
your client does not launch from the repository root):

```json
{
  "mcpServers": {
    "nrea": {
      "command": "node",
      "args": ["integrations/mcp/nrea-mcp.mjs"],
      "env": {
        "NREA_MCP_ROOT": "/path/to/allowed/root",
        "NREA_BIN": "/path/to/nrea"
      }
    }
  }
}
```

`NREA_BIN` is optional when the release/debug binary is present in this
repository. `NREA_MCP_ROOT` is optional and defaults to the client's working
directory; set it explicitly to confine the agent to one project directory.

### Environment variables

| Variable | Default | Meaning |
| --- | --- | --- |
| `NREA_BIN` | unset | Path to the NREA executable, or to a `.js`/`.mjs`/`.cjs` CLI script run with the current Node executable. |
| `NREA_MCP_ROOT` | server process cwd | Allowed root directory. All tool paths are realpath-checked against it. |
| `NREA_MCP_TIMEOUT_MS` | `120000` | Per-CLI-call timeout in milliseconds, clamped to `1000`-`600000`. Invalid values fall back to the default. |

## Protocol

Supported methods:

- `initialize` — returns `protocolVersion`, `capabilities.tools`, and
  `serverInfo`. Supported protocol versions are `2025-06-18`, `2025-03-26`, and
  `2024-11-05`; an unrecognized requested version receives the latest supported
  version.
- `notifications/initialized` — accepted and ignored (no response).
- `ping` — returns `{}`.
- `tools/list` — returns the four tool definitions and JSON input schemas.
- `tools/call` — runs a tool and returns an MCP tool result with `content`,
  `structuredContent`, and `isError`.

Errors use standard JSON-RPC codes: `-32700` parse error, `-32600` invalid
request, `-32601` unknown method, `-32602` unknown tool or invalid params, and
`-32603` internal error. Unknown tools and schema/type/range violations are
`-32602` protocol errors. Path confinement failures, missing CLI, CLI crashes,
timeouts, and malformed CLI reports are tool results with `isError: true` and a
JSON error summary in `content[0].text`.

Batch JSON-RPC arrays are not supported; send one JSON message per line.

## Tools

### `nrea_scan`

Runs `nrea --no-config scan <path> --json <temp-report>`.

| Argument | Type | Required | Notes |
| --- | --- | --- | --- |
| `path` | string | yes | Directory inside the allowed root. |
| `profile` | string | no | `audit`, `standard`, or `hardened`. |
| `fail_on` | string | no | `info`, `low`, `medium`, `high`, or `critical`. |
| `max_findings` | integer | no | `1`-`200`; default `50`. |

CLI exit code 0 and exit code 1 (policy gate failed) are both normal tool
results with `isError: false`; the summary includes `gate_failed`. Exit code 2,
crashes, timeouts, and missing/invalid reports are tool errors.

Summary fields include `schema_version`, `tool`, `root_label`, `profile`,
`policy_name`, `files_scanned`, `directories_scanned`, `total_bytes`, `complete`,
`completeness` (`complete`, capped `skipped`, capped `notes`),
`findings_by_severity` (`critical`, `high`, `medium`, `low`, `info`, `total`),
`findings_total`, `findings_returned`, `findings_truncated`, capped `findings`
(`rule_id`, `severity`, `path`, `category`, and `title`/`message` when present;
`message` falls back to `title`), capped `limitations`, `notes`, and
`gate_failed`. Raw evidence, remediation, asset lists, and capability details
from the CLI report are not returned.

### `nrea_verify`

Runs `nrea --no-config verify <path> --json <temp-report> --provenance-json
<temp-provenance-report>` with optional flags.

| Argument | Type | Required | Notes |
| --- | --- | --- | --- |
| `path` | string | yes | Directory inside the allowed root. |
| `public_key` | string | no | Regular file inside the allowed root, passed as `--public-key`. |
| `require_signature` | boolean | no | Passes `--require-signature`. |
| `provenance` | boolean | no | Passes `--provenance`. |

CLI exit code 0 and exit code 1 (verification failed) are normal tool results
with `isError: false`; inspect `ok`, `signature_ok`, `signature_trusted`,
`provenance`, and `gate_failed`. Exit code 2, usage/IO errors, crashes,
timeouts, and invalid reports are tool errors.

Summary fields include `ok`, `manifest_present`, `manifest_ok`,
`signature_present`, `signature_ok`, `signature_trusted`, `files_expected`,
`files_verified`, `files_missing`, `files_modified`, `files_unexpected`,
`issues_total`, `issues_returned`, `issues_truncated`, capped `issues`
(`kind`, `path`, `detail`), capped `notes`, and `gate_failed`. When a provenance
verification report is present, the summary also includes `provenance`
(`present`, `valid`, `signature_valid`, `signature_trusted`,
`subject_digest_matches_manifest`, capped `issues`, capped `notes`) plus
`provenance_present` and `provenance_valid`.

### `nrea_plan`

Runs `nrea --no-config plan <scan_report_path> --platform <platform> --json
<temp-report>` with optional `--policy`.

| Argument | Type | Required | Notes |
| --- | --- | --- | --- |
| `scan_report_path` | string | yes | Existing scan report JSON regular file inside the allowed root. |
| `policy` | string | no | `audit`, `standard`, `hardened`, or `custom`. |
| `platform` | string | no | `auto`, `js`, `electron`, `tauri`, `dotnet`, `unity`, `unreal`, `godot`, `android`, `ios`, `python`, `web`, `java`, `native`, or `generic`; default `auto`. |

Summary fields include `schema_version`, `plan_id`, `planner`, `source`,
`policy`, `platform` (with capped `signals`), `summary` (`risk_level`,
`findings_total`, `findings_by_severity`, capped `findings_by_rule`,
`actions_total`, `actions_by_priority`, capped `actions_by_category`,
`automated_actions`), capped `actions` (50; `id`, `priority`, `category`,
`title`, capped `targets`/`rule_ids`, capped `rationale`, `command`, `snippet`,
`reversible`, `automated_by_nrea`), `actions_total`, `actions_returned`,
`actions_truncated`, capped `capabilities` (50) with totals/truncation fields,
capped `limitations`, and capped `next_commands`.

### `nrea_doctor`

Runs `nrea --no-config doctor --json <temp-report>`. No arguments are accepted.

Summary fields include `schema_version`, `tool`, `os`, `arch`, `tools_total`,
`tools_found`, `tools_returned`, `tools_truncated`, capped `tools` (50; `name`,
`found`, `detail`, and `version`/`path` when present), and capped `notes`.
`doctor` reports what the CLI found on `PATH`; paths in its report are bounded
and temp paths are redacted, but local tool paths may still appear.

## Testing

Run the stdio server tests from the repository root:

```sh
node --test integrations/mcp/nrea-mcp.test.mjs
```

The suite uses a temporary fake CLI script configured through `NREA_BIN` and
`NREA_MCP_ROOT`. It covers protocol handling, tool schemas, exit-code-1 policy
and verification results, path traversal and symlink/junction escape rejection,
CLI crashes and timeouts, output caps, temporary directory cleanup, and
temporary path redaction. A real-binary integration test runs when
`target/release/nrea.exe` exists and is skipped automatically when it is
absent.

## Limitations and non-goals

- **Experimental.** The MCP surface, summary shapes, and caps may change.
- **No protection/write tools.** This server cannot stage protected copies,
  harden code, generate keys, sign manifests, or attest releases. Use the NREA
  CLI directly for those workflows, with the appropriate review and approvals.
- **Confinement, not an OS sandbox.** Path confinement and argument validation
  prevent the agent from naming files outside `NREA_MCP_ROOT` and prevent shell
  injection through tool arguments. The NREA CLI still runs with the invoking
  user's OS privileges and reads whatever the allowed target contains. Treat
  `NREA_MCP_ROOT` and the NREA binary as trusted local inputs.
- **No general secret redaction guarantee.** Summaries omit raw report
  evidence/remediation and redact temporary report paths, but NREA findings,
  paths, titles, notes, and doctor tool paths can still contain sensitive local
  information. NREA's scan output is not a substitute for a dedicated secret
  scanner or DLP control.
- **No network, HTTP, or multi-user server.** Transport is local stdio only;
  there is no authentication, remote transport, or tenant isolation.
- **No absolute protection claim.** NREA audits, verification, planning, and
  environment checks reduce avoidable exposure and help prove integrity; they
  do not make software unreconstructable or universally protected. See the
  repository's threat model and CLI documentation for the actual guarantees
  and limits.
- **Summary fidelity.** Large reports are intentionally truncated. Treat
  truncated summaries as partial views and use the CLI directly when full
  reports are required.
