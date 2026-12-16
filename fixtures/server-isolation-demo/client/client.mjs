#!/usr/bin/env node
// Thin client for the NREA server-isolation demo.
//
// It contains no pricing constants, no plan/feature rank tables and no signing
// keys. It discovers the server's advertised endpoint paths from GET /health,
// forwards JSON requests, and prints the server's response.

const DEFAULT_BASE_URL = process.env.NREA_DEMO_URL || "http://127.0.0.1:8787";
const BOOLEAN_FLAGS = new Set(["annual"]);
const COMMANDS = new Set(["quote", "check", "features"]);

class UsageError extends Error {}

class ServerUnreachableError extends Error {}

function usage() {
  return [
    "Usage:",
    "  node client.mjs quote --base <url> --seats <n> --tier <tier> [--annual] [--loyalty-months <n>] [--token <token>]",
    "  node client.mjs check --base <url> --token <token> --feature <feature>",
    "  node client.mjs features --base <url> --token <token>",
  ].join("\n");
}

function parseArgs(argv) {
  const [command, ...rest] = argv;
  if (!command || command === "--help" || command === "help") {
    return { command: "help", flags: {} };
  }
  if (!COMMANDS.has(command)) {
    throw new UsageError(`unknown command: ${command}`);
  }
  const flags = {};
  for (let i = 0; i < rest.length; i += 1) {
    const arg = rest[i];
    if (!arg.startsWith("--")) {
      throw new UsageError(`unexpected argument: ${arg}`);
    }
    const key = arg.slice(2);
    if (BOOLEAN_FLAGS.has(key)) {
      flags[key] = true;
      continue;
    }
    const value = rest[i + 1];
    if (value === undefined || value.startsWith("--")) {
      throw new UsageError(`missing value for --${key}`);
    }
    flags[key] = value;
    i += 1;
  }
  return { command, flags };
}

function buildPayload(command, flags) {
  if (command === "features") {
    if (flags.token === undefined) {
      throw new UsageError("--token is required");
    }
    return null;
  }
  if (command === "quote") {
    if (flags.seats === undefined) {
      throw new UsageError("--seats is required");
    }
    if (flags.tier === undefined) {
      throw new UsageError("--tier is required");
    }
    const payload = {
      seats: Number(flags.seats),
      tier: flags.tier,
      annual: flags.annual === true,
      loyaltyMonths: flags["loyalty-months"] === undefined ? 0 : Number(flags["loyalty-months"]),
    };
    if (flags.token !== undefined) {
      payload.licenseToken = flags.token;
    }
    return payload;
  }
  if (flags.token === undefined) {
    throw new UsageError("--token is required");
  }
  if (flags.feature === undefined) {
    throw new UsageError("--feature is required");
  }
  return { licenseToken: flags.token, feature: flags.feature };
}

async function requestJson(url, options) {
  let response;
  try {
    response = await fetch(url, options);
  } catch (error) {
    const detail = error?.cause?.code || error?.message || "fetch failed";
    throw new ServerUnreachableError(detail);
  }
  const text = await response.text();
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    body = { raw: text };
  }
  return { ok: response.ok, status: response.status, body };
}

async function discoverEndpoints(baseUrl) {
  let health;
  try {
    health = await requestJson(new URL("/health", baseUrl), { method: "GET" });
  } catch (error) {
    if (error instanceof ServerUnreachableError) {
      throw error;
    }
    throw new UsageError(`health check failed: ${error.message}`);
  }
  if (!health.ok) {
    throw new UsageError(`health check returned HTTP ${health.status}`);
  }
  const endpoints = health.body && health.body.endpoints;
  if (
    !endpoints ||
    typeof endpoints.quote !== "string" ||
    typeof endpoints.access !== "string" ||
    typeof endpoints.features !== "string"
  ) {
    throw new UsageError("server did not advertise quote/access/features endpoints");
  }
  return endpoints;
}

async function main() {
  const { command, flags } = parseArgs(process.argv.slice(2));
  if (command === "help") {
    console.log(usage());
    return 0;
  }
  const baseUrl = flags.base || DEFAULT_BASE_URL;
  const payload = buildPayload(command, flags);
  const endpoints = await discoverEndpoints(baseUrl);
  let result;
  if (command === "features") {
    result = await requestJson(new URL(endpoints.features, baseUrl), {
      method: "GET",
      headers: { authorization: `Bearer ${flags.token}` },
    });
  } else {
    const endpointPath = command === "quote" ? endpoints.quote : endpoints.access;
    result = await requestJson(new URL(endpointPath, baseUrl), {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(payload),
    });
  }
  console.log(JSON.stringify(result.body, null, 2));
  return result.ok ? 0 : 2;
}

main()
  .then((code) => {
    process.exitCode = code;
  })
  .catch((error) => {
    if (error instanceof ServerUnreachableError) {
      console.error(JSON.stringify({ error: "server_unreachable", message: error.message }));
      process.exitCode = 3;
      return;
    }
    const message = error && error.message ? error.message : String(error);
    console.error(JSON.stringify({ error: "client_error", message }));
    process.exitCode = 2;
  });
