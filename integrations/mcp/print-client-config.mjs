#!/usr/bin/env node
// Print a ready-to-paste MCP client configuration for NREA's read-only stdio
// server (integrations/mcp/nrea-mcp.mjs). Node stdlib only; prints to stdout
// and never writes files.

import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const CLIENTS = ["opencode", "claude", "cursor", "windsurf", "codex"];

const USAGE = `Usage: node integrations/mcp/print-client-config.mjs --client <${CLIENTS.join("|")}> [options]

Print MCP client configuration for the local read-only NREA stdio server.

Options:
  --client <name>      Target client format (required): ${CLIENTS.join(", ")}.
  --root <dir>         Allowed root for NREA_MCP_ROOT (default: current directory).
  --nrea-bin <path>    Optional NREA_BIN executable or Node CLI script. Omit to use
                       the repository target/release or target/debug discovery.
  --node <path>        Node executable used by the client (default: node).
  --repo <dir>         NREA repository root (default: repository containing this script).
  -h, --help           Show this help.

Examples:
  node integrations/mcp/print-client-config.mjs --client opencode --root /path/to/project
  node integrations/mcp/print-client-config.mjs --client claude --root /path/to/project --nrea-bin /path/to/nrea
  node integrations/mcp/print-client-config.mjs --client codex --root /path/to/project
`;

function fail(message) {
  process.stderr.write(`print-client-config: ${message}\n`);
  process.exitCode = 2;
}

function parseArgs(argv) {
  const options = {};
  for (let index = 0; index < argv.length; index += 1) {
    const raw = argv[index];
    if (raw === "-h" || raw === "--help") {
      options.help = true;
      continue;
    }
    if (!raw.startsWith("--")) {
      throw new Error(`unexpected argument "${raw}"`);
    }
    let key = raw.slice(2);
    let value;
    const equals = key.indexOf("=");
    if (equals !== -1) {
      value = key.slice(equals + 1);
      key = key.slice(0, equals);
    } else {
      index += 1;
      if (index >= argv.length) {
        throw new Error(`missing value for --${key}`);
      }
      value = argv[index];
    }
    if (value === "") {
      throw new Error(`empty value for --${key}`);
    }
    const names = {
      client: "client",
      root: "root",
      "nrea-bin": "nreaBin",
      node: "node",
      repo: "repo"
    };
    const target = names[key];
    if (!target) {
      throw new Error(`unknown option --${key}`);
    }
    options[target] = value;
  }
  return options;
}

function tomlString(value) {
  // JSON basic-string escapes are valid TOML basic-string escapes for paths.
  return JSON.stringify(String(value));
}

function buildConfig(client, settings) {
  const { nodeCommand, serverScript, env } = settings;
  if (client === "opencode") {
    return JSON.stringify(
      {
        $schema: "https://opencode.ai/config.json",
        mcp: {
          servers: {
            nrea: {
              type: "local",
              command: [nodeCommand, serverScript],
              environment: env
            }
          }
        }
      },
      null,
      2
    );
  }
  if (client === "claude" || client === "cursor" || client === "windsurf") {
    return JSON.stringify(
      {
        mcpServers: {
          nrea: {
            command: nodeCommand,
            args: [serverScript],
            env
          }
        }
      },
      null,
      2
    );
  }
  if (client === "codex") {
    const envEntries = Object.entries(env)
      .map(([key, value]) => `${key} = ${tomlString(value)}`)
      .join(", ");
    return [
      "[mcp_servers.nrea]",
      `command = ${tomlString(nodeCommand)}`,
      `args = [${tomlString(serverScript)}]`,
      `env = { ${envEntries} }`
    ].join("\n");
  }
  throw new Error(`unsupported client "${client}"`);
}

function main() {
  let options;
  try {
    options = parseArgs(process.argv.slice(2));
  } catch (error) {
    fail(error instanceof Error ? error.message : "invalid arguments");
    process.stderr.write(USAGE);
    return;
  }
  if (options.help) {
    process.stdout.write(USAGE);
    return;
  }
  if (!options.client) {
    fail("--client is required");
    process.stderr.write(USAGE);
    return;
  }
  if (!CLIENTS.includes(options.client)) {
    fail(`unknown client "${options.client}" (expected one of ${CLIENTS.join(", ")})`);
    return;
  }

  const scriptDir = path.dirname(fileURLToPath(import.meta.url));
  const repo = path.resolve(options.repo ?? path.resolve(scriptDir, "..", ".."));
  const serverScript = path.join(repo, "integrations", "mcp", "nrea-mcp.mjs");
  if (!fs.existsSync(serverScript)) {
    fail(`server script not found at ${serverScript}`);
    return;
  }

  const root = path.resolve(options.root ?? process.cwd());
  let nodeCommand = options.node ?? "node";
  if (
    options.node &&
    (path.isAbsolute(options.node) ||
      options.node.includes("/") ||
      options.node.includes("\\"))
  ) {
    nodeCommand = path.resolve(options.node);
  }
  const env = { NREA_MCP_ROOT: root };
  if (options.nreaBin) {
    env.NREA_BIN = path.resolve(options.nreaBin);
  }

  process.stdout.write(`${buildConfig(options.client, { nodeCommand, serverScript, env })}\n`);
}

main();
