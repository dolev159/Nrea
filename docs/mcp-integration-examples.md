# MCP client integration examples

Practical copy-and-paste examples for connecting MCP clients to NREA's local
read-only stdio server (`integrations/mcp/nrea-mcp.mjs`). For the protocol,
tool schemas, output caps, and the full safety model, see
[MCP server](mcp-server.md).

> **Verification scope.** These are client configuration examples. The server's
> stdio protocol and the smoke-test commands below were exercised with piped
> JSON-RPC lines and the repository's release CLI. The JSON and TOML blocks were
> parsed for syntax validity. The named client applications (OpenCode, Claude
> Desktop/Code, Cursor, Windsurf, Codex) were **not** launched against these
> configs, so compatibility with those clients is not claimed as tested. Verify
> the config in your own client.

## Prerequisites

- Node.js 18 or newer.
- An NREA CLI binary. Build it with `cargo build --release -p nrea-cli`, or set
  `NREA_BIN` to an existing executable or `.js`/`.mjs`/`.cjs` CLI script.
- Replace the placeholders in every example:
  - `/absolute/path/to/Nrea/integrations/mcp/nrea-mcp.mjs` — absolute path to
    the MCP server script.
  - `/absolute/path/to/allowed/root` — the only directory the agent may scan,
    verify, or read reports from through the MCP tools.
  - `/absolute/path/to/nrea` — optional `NREA_BIN`. Omit it when
    `target/release/nrea` or `target/debug/nrea` exists in the repository.
- In JSON strings, use escaped backslashes on Windows
  (`C:\\work\\Nrea\\...`) or forward slashes (`C:/work/Nrea/...`). In TOML basic
  strings, escape backslashes (`"C:\\work\\..."`) or use literal strings
  (`'C:\work\...'`).

No API keys or tokens are needed for the local stdio server. Client configs
contain machine-specific absolute paths; keep them in user/global config or a
git-ignored file, and do not commit them to the public repository.

## Generate configs with the helper script

`integrations/mcp/print-client-config.mjs` prints configuration for one client
using the current repository and Node executable paths. It prints to stdout and
writes no files.

```sh
node integrations/mcp/print-client-config.mjs --client opencode --root /path/to/project
node integrations/mcp/print-client-config.mjs --client claude --root /path/to/project --nrea-bin /path/to/nrea
node integrations/mcp/print-client-config.mjs --client cursor --root /path/to/project
node integrations/mcp/print-client-config.mjs --client windsurf --root /path/to/project
node integrations/mcp/print-client-config.mjs --client codex --root /path/to/project
```

Options:

| Option | Default | Meaning |
| --- | --- | --- |
| `--client <name>` | required | One of `opencode`, `claude`, `cursor`, `windsurf`, `codex`. |
| `--root <dir>` | current directory | Value written to `NREA_MCP_ROOT`. |
| `--nrea-bin <path>` | omitted | When given, written to `NREA_BIN` as an absolute path. |
| `--node <path>` | `node` | Node executable used by the client config. |
| `--repo <dir>` | repository containing the script | Repository root used to locate `integrations/mcp/nrea-mcp.mjs`. |

## OpenCode

Project config `opencode.json` or global config
`~/.config/opencode/opencode.json`. OpenCode's local MCP entries live under
`mcp.servers` with `type: "local"` and an argument array in `command`:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "nrea": {
        "type": "local",
        "command": [
          "node",
          "/absolute/path/to/Nrea/integrations/mcp/nrea-mcp.mjs"
        ],
        "environment": {
          "NREA_MCP_ROOT": "/absolute/path/to/allowed/root",
          "NREA_BIN": "/absolute/path/to/nrea"
        }
      }
    }
  }
}
```

Omit `NREA_BIN` from `environment` if the repository binary is already built.
Do not track `opencode.json` in git.

## Claude Desktop and Claude Code-style JSON

Claude Desktop uses `claude_desktop_config.json`; Claude Code-style project
config uses `.mcp.json` (or `claude mcp add`). Both use an `mcpServers` map:

```json
{
  "mcpServers": {
    "nrea": {
      "command": "node",
      "args": [
        "/absolute/path/to/Nrea/integrations/mcp/nrea-mcp.mjs"
      ],
      "env": {
        "NREA_MCP_ROOT": "/absolute/path/to/allowed/root",
        "NREA_BIN": "/absolute/path/to/nrea"
      }
    }
  }
}
```

Some Claude Code examples include `"type": "stdio"` on the server entry; add
it if your client requires an explicit transport. On Windows, GUI clients may
not inherit your shell `PATH`; passing an absolute `node` path (for example
`--node` in the helper script) can avoid command-not-found startup failures.

## Cursor and Windsurf-style JSON

Cursor uses `.cursor/mcp.json` (project) or `~/.cursor/mcp.json` (global).
Windsurf uses its `mcp_config.json` (commonly
`~/.codeium/windsurf/mcp_config.json` on macOS/Linux and
`%USERPROFILE%\.codeium\windsurf\mcp_config.json` on Windows). Both use the
same `mcpServers` shape:

```json
{
  "mcpServers": {
    "nrea": {
      "command": "node",
      "args": [
        "/absolute/path/to/Nrea/integrations/mcp/nrea-mcp.mjs"
      ],
      "env": {
        "NREA_MCP_ROOT": "/absolute/path/to/allowed/root"
      }
    }
  }
}
```

## Codex (`config.toml`)

Codex user config `~/.codex/config.toml`:

```toml
[mcp_servers.nrea]
command = "node"
args = ["/absolute/path/to/Nrea/integrations/mcp/nrea-mcp.mjs"]
env = { NREA_MCP_ROOT = "/absolute/path/to/allowed/root", NREA_BIN = "/absolute/path/to/nrea" }
```

Omit `NREA_BIN` from the inline `env` table if you rely on the repository's
built binary. On Windows the helper script emits escaped backslashes in both
JSON and TOML output.

## CLI smoke tests (piped JSON lines)

Run these from the repository root. The server reads one JSON-RPC message per
line on stdin and writes one response per line on stdout; diagnostics go to
stderr. Build the CLI first or set `NREA_BIN`.

### Initialize

```sh
export NREA_MCP_ROOT="$PWD"
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"nrea-smoke","version":"0.1.0"}}}' | node integrations/mcp/nrea-mcp.mjs
```

Expect one JSON line whose `result.serverInfo.name` is `nrea-mcp` and whose
`result.protocolVersion` is `2025-06-18`.

### `tools/list`

```sh
printf '%s\n' '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' | node integrations/mcp/nrea-mcp.mjs
```

Expect four tools: `nrea_scan`, `nrea_verify`, `nrea_plan`, and `nrea_doctor`.
Each carries read-only annotations.

### Handshake and `tools/call` (`nrea_doctor`)

```sh
{
  printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"nrea-smoke","version":"0.1.0"}}}'
  printf '%s\n' '{"jsonrpc":"2.0","method":"notifications/initialized"}'
  printf '%s\n' '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"nrea_doctor","arguments":{}}}'
} | node integrations/mcp/nrea-mcp.mjs
```

The notification produces no response line; expect two response lines (ids 1
and 2). `nrea_doctor` returns a bounded summary in `result.structuredContent`
and mirrored in `result.content[0].text`, with `isError: false`. The doctor
report can include local tool paths.

### `tools/call` (`nrea_scan`)

`path` is resolved against `NREA_MCP_ROOT`:

```sh
printf '%s\n' '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"nrea_scan","arguments":{"path":"integrations/mcp","profile":"standard","max_findings":5}}}' | node integrations/mcp/nrea-mcp.mjs
```

A policy-gate exit code 1 is a normal tool result (`isError: false` with
`gate_failed: true` in the summary), not a protocol error.

### `tools/call` (`nrea_verify`)

```sh
printf '%s\n' '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"nrea_verify","arguments":{"path":"integrations/mcp"}}}' | node integrations/mcp/nrea-mcp.mjs
```

A verification failure (exit code 1) is also a normal tool result
(`isError: false`); inspect `ok`, signature fields, and `gate_failed`.

### `tools/call` (`nrea_plan`)

Requires an existing scan report JSON file inside the allowed root:

```sh
printf '%s\n' '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"nrea_plan","arguments":{"scan_report_path":"scan-report.json","policy":"standard","platform":"auto"}}}' | node integrations/mcp/nrea-mcp.mjs
```

Create the report inside the root first with the CLI, for example
`target/release/nrea --no-config scan . --json scan-report.json`.

### Confinement check

Run with `NREA_MCP_ROOT` set to the repository root or a subdirectory, not a
filesystem root:

```sh
printf '%s\n' '{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"nrea_scan","arguments":{"path":"../"}}}' | node integrations/mcp/nrea-mcp.mjs
```

Expect a tool result with `isError: true` and an error summary saying the path
is outside the allowed root.

### Windows PowerShell equivalents

```powershell
$env:NREA_MCP_ROOT = (Get-Location).Path
'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"nrea-smoke","version":"0.1.0"}}}' | node integrations/mcp/nrea-mcp.mjs
```

```powershell
@(
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"nrea-smoke","version":"0.1.0"}}}',
  '{"jsonrpc":"2.0","method":"notifications/initialized"}',
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"nrea_doctor","arguments":{}}}'
) | node integrations/mcp/nrea-mcp.mjs
```

## Safety notes

- **`NREA_MCP_ROOT` confinement.** All tool paths (`path`, `public_key`, and
  `scan_report_path`) must stay inside the allowed root. Relative paths are
  resolved against the root; the server realpath-checks the root and each target
  and rejects traversal, symlink/junction escapes, NUL bytes, missing paths, and
  wrong target kinds. If `NREA_MCP_ROOT` is unset it defaults to the server
  process's current working directory, which a GUI client may set to a broad
  directory; set it explicitly to the one project directory you want exposed.
- **`NREA_BIN`.** Optional. When set, it must point to an existing executable or
  a `.js`/`.mjs`/`.cjs` CLI script (run with the current Node executable and
  `shell: false`). A relative `NREA_BIN` resolves from the server process's
  working directory, so prefer an absolute path in client configs. Without
  `NREA_BIN`, the server looks for `target/release/nrea` then
  `target/debug/nrea` under the repository root.
- **No write tools.** Only `nrea_scan`, `nrea_verify`, `nrea_plan`, and
  `nrea_doctor` are exposed. There are no protect, harden, init, keygen,
  attest, asset, report, compare, or benchmark tools. The server does not modify
  the scanned or verified directory; CLI reports go to a private temporary
  directory that is removed after each call. Use the NREA CLI directly for
  write workflows.
- **`--no-config` everywhere.** Every CLI invocation uses `--no-config`, so an
  auto-discovered `nrea.config.json` cannot silently change profiles, policy
  paths, or gates. Tool arguments are validated against fixed enums and ranges.
- **No shell, no network, bounded output.** The server uses Node standard
  library only, launches the CLI with `shell: false` and a fixed argument
  array, makes no network calls, and returns bounded JSON summaries rather than
  raw reports. `NREA_MCP_TIMEOUT_MS` defaults to `120000` ms and is clamped to
  `1000`-`600000` ms.
- **Confinement is not an OS sandbox.** The CLI runs with the invoking user's
  OS privileges and reads whatever the allowed target contains. Report content
  is not a general secret-redaction system; findings, paths, notes, and doctor
  tool paths can still contain sensitive local information. Treat
  `NREA_MCP_ROOT` and the NREA binary as trusted local inputs. The MCP surface
  is experimental and does not promise absolute protection.
