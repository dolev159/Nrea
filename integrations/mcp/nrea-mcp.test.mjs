// Tests for the local NREA stdio MCP server.
// Usage (from repo root): node --test integrations/mcp/nrea-mcp.test.mjs

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import process from "node:process";
import { PassThrough } from "node:stream";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  LIMITS,
  TOOLS,
  callTool,
  createMcpServer,
  handleMessage,
  parseTimeoutMs,
  resolveCli,
  startMcpServer,
  summarizeDoctorReport,
  summarizePlanReport,
  summarizeScanReport,
  summarizeVerifyReport,
  validatePath
} from "./nrea-mcp.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, "..", "..");
const SERVER_PATH = path.join(HERE, "nrea-mcp.mjs");
const REAL_BIN = path.join(
  REPO_ROOT,
  "target",
  "release",
  process.platform === "win32" ? "nrea.exe" : "nrea"
);
const FIXTURE_RELEASE = path.join(REPO_ROOT, "fixtures", "generic-release");

let BASE_DIR;
let ROOT;
let OUTSIDE;
let FAKE_CLI;
let SHARED_ENV;

const FAKE_CLI_SOURCE = `#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import process from "node:process";

const argv = process.argv.slice(2);
const commands = ["scan", "verify", "plan", "doctor"];
const commandIndex = argv.findIndex((item) => commands.includes(item));
const command = commandIndex >= 0 ? argv[commandIndex] : "";
const mode = process.env.NREA_FAKE_MODE || "default";

function option(name) {
  const index = argv.indexOf(name);
  return index >= 0 && index + 1 < argv.length ? argv[index + 1] : undefined;
}

const jsonPath = option("--json");
const provenancePath = option("--provenance-json");

if (process.env.NREA_FAKE_LOG) {
  fs.appendFileSync(
    process.env.NREA_FAKE_LOG,
    JSON.stringify({ command, argv, jsonPath, provenancePath }) + "\\n"
  );
}

if (mode === "crash") {
  process.stderr.write("fake cli crash\\n");
  process.exit(2);
}
if (mode === "crash-leak") {
  process.stderr.write(
    "fake cli crash at " +
      String(jsonPath) +
      " and " +
      String(provenancePath) +
      " json " +
      JSON.stringify({ path: jsonPath, provenance: provenancePath }) +
      "\\n"
  );
  process.exit(2);
}
if (mode === "sleep") {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5000);
  process.exit(0);
}
if (mode === "invalid-json") {
  if (jsonPath) {
    fs.mkdirSync(path.dirname(jsonPath), { recursive: true });
    fs.writeFileSync(jsonPath, "{not valid json");
  }
  process.exit(0);
}
if (mode === "duplicate-json") {
  if (jsonPath) {
    fs.mkdirSync(path.dirname(jsonPath), { recursive: true });
    fs.writeFileSync(
      jsonPath,
      '{"schema_version":"1.0","schema_version":"1.0","ok":true}\\n'
    );
  }
  process.exit(0);
}
if (mode === "bom-json") {
  if (jsonPath) {
    fs.mkdirSync(path.dirname(jsonPath), { recursive: true });
    fs.writeFileSync(jsonPath, "\\uFEFF" + JSON.stringify({ schema_version: "1.0" }) + "\\n");
  }
  process.exit(0);
}

function writeJson(target, value) {
  if (!target) {
    return;
  }
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, JSON.stringify(value, null, 2) + "\\n");
}

const leak = mode === "leak" ? " temp=" + String(jsonPath) + " prov=" + String(provenancePath) : "";

if (command === "scan") {
  const many = mode === "many";
  const count = many ? 230 : 3;
  const findings = [];
  const summary = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: count };
  const severities = ["critical", "high", "medium", "low", "info"];
  for (let i = 0; i < count; i += 1) {
    const severity = severities[i % severities.length];
    summary[severity] += 1;
    findings.push({
      id: "fake:" + i,
      rule_id: "NREA-FAKE-" + String(i).padStart(3, "0"),
      title: "Fake finding " + i + leak,
      severity,
      category: "fake-category",
      path: "dir/file-" + i + ".js",
      origin: "fake",
      evidence: "raw evidence must not be returned",
      remediation: "raw remediation must not be returned",
      message: "Fake message " + i + leak
    });
  }
  writeJson(jsonPath, {
    schema_version: "1.0",
    tool: { name: "nrea", version: "0.0.0-fake" },
    generated_utc: "2026-01-01T00:00:00Z",
    root_label: "fake-release",
    profile: option("--profile") || "standard",
    policy_name: "nrea-standard",
    policy_schema_version: "1.0",
    files_scanned: count + 2,
    directories_scanned: 4,
    total_bytes: 12345,
    findings,
    summary,
    assets: [{ path: "assets/private.bin", reason: "not returned" }],
    capabilities: [{ id: "fake", name: "Fake", status: "supported", detail: "not returned" }],
    completeness: {
      complete: false,
      skipped: [{ path: "skip/x", reason: "fake skip" }],
      notes: ["fake note" + leak]
    },
    limitations: ["fake limitation" + leak]
  });
  process.stdout.write("scanned fake release" + leak + "\\n");
  process.exit(mode === "scan-ok" ? 0 : 1);
}

if (command === "verify") {
  const many = mode === "many";
  const count = many ? 230 : 2;
  const issues = [];
  for (let i = 0; i < count; i += 1) {
    issues.push({
      kind: i % 2 === 0 ? "modified" : "missing",
      path: "file-" + i,
      detail: "verify detail " + i + leak
    });
  }
  writeJson(jsonPath, {
    schema_version: "1.0",
    tool: { name: "nrea", version: "0.0.0-fake" },
    generated_utc: "2026-01-01T00:00:00Z",
    root_label: "fake-release",
    manifest_present: true,
    manifest_ok: false,
    signature_present: true,
    signature_ok: false,
    signature_trusted: false,
    files_expected: 4,
    files_verified: 1,
    files_missing: 1,
    files_modified: 2,
    files_unexpected: 0,
    ok: false,
    issues,
    notes: ["verify note" + leak]
  });
  if (provenancePath) {
    writeJson(provenancePath, {
      present: true,
      valid: false,
      signature_valid: false,
      signature_trusted: false,
      subject_digest_matches_manifest: false,
      issues: ["provenance issue" + leak],
      notes: ["provenance note" + leak]
    });
  }
  process.stderr.write("verify failed" + leak + "\\n");
  process.exit(1);
}

if (command === "plan") {
  const actions = [];
  for (let i = 0; i < 70; i += 1) {
    actions.push({
      id: "A-" + i,
      priority: "P" + (i % 4),
      category: "harden",
      title: "Action " + i + leak,
      targets: Array.from({ length: 30 }, (_, j) => "target-" + j),
      rule_ids: Array.from({ length: 30 }, (_, j) => "R-" + j),
      rationale: "Rationale " + i + leak,
      command: "nrea verify .",
      snippet: "x".repeat(900),
      reversible: true,
      automated_by_nrea: false
    });
  }
  writeJson(jsonPath, {
    schema_version: "1.0",
    plan_id: "a".repeat(64),
    planner: { name: "nrea-plan", version: "0.0.0-fake" },
    source: {
      root_label: "fake-release",
      report_schema_version: "1.0",
      report_profile: "standard",
      report_generated_utc: "2026-01-01T00:00:00Z"
    },
    policy: { profile: option("--policy") || "standard", description: "fake policy" + leak },
    platform: {
      selected: option("--platform") || "auto",
      detected: "generic",
      source: "auto",
      signals: Array.from({ length: 30 }, (_, i) => "signal-" + i)
    },
    summary: {
      risk_level: "high",
      findings_total: 3,
      findings_by_severity: { critical: 1, high: 1, medium: 1, low: 0, info: 0, total: 3 },
      findings_by_rule: Array.from({ length: 70 }, (_, i) => ({ rule_id: "R-" + i, count: i })),
      actions_total: 70,
      actions_by_priority: { P0: 10, P1: 20, P2: 20, P3: 20 },
      actions_by_category: Array.from({ length: 60 }, (_, i) => ({ category: "cat-" + i, count: i })),
      automated_actions: 5
    },
    actions,
    capabilities: Array.from({ length: 60 }, (_, i) => ({
      id: "cap-" + i,
      name: "Capability " + i,
      status: "supported",
      detail: "capability detail " + i + leak
    })),
    limitations: Array.from({ length: 30 }, (_, i) => "limitation-" + i + leak),
    next_commands: Array.from({ length: 30 }, (_, i) => "cmd-" + i)
  });
  process.exit(0);
}

if (command === "doctor") {
  writeJson(jsonPath, {
    schema_version: "1.0",
    tool: { name: "nrea", version: "0.0.0-fake" },
    os: "fakeos",
    arch: "fakearch",
    tools: Array.from({ length: 12 }, (_, i) => ({
      name: "tool-" + i,
      found: i % 2 === 0,
      path: "/fake/bin/tool-" + i + leak,
      version: i % 2 === 0 ? "1." + i : null,
      detail: "tool detail " + i + leak
    })),
    notes: ["doctor note" + leak]
  });
  process.exit(0);
}

process.stderr.write("unknown fake command\\n");
process.exit(2);
`;

function makeTemp(t, prefix = "nrea-mcp-test-") {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => {
    try {
      fs.rmSync(dir, { recursive: true, force: true, maxRetries: 3, retryDelay: 25 });
    } catch {
      // Best effort test cleanup.
    }
  });
  return dir;
}

function envFor(extra = {}) {
  return {
    ...process.env,
    NREA_BIN: FAKE_CLI,
    NREA_MCP_ROOT: ROOT,
    NREA_FAKE_LOG: "",
    ...extra
  };
}

function readLog(logFile) {
  if (!fs.existsSync(logFile)) {
    return [];
  }
  return fs
    .readFileSync(logFile, "utf8")
    .split(/\r?\n/)
    .filter((line) => line.trim().length > 0)
    .map((line) => JSON.parse(line));
}

function parseResultText(result) {
  assert.equal(result.content.length, 1);
  assert.equal(result.content[0].type, "text");
  const parsed = JSON.parse(result.content[0].text);
  assert.deepEqual(parsed, result.structuredContent);
  return parsed;
}

function walkStrings(value, visitor) {
  if (typeof value === "string") {
    visitor(value);
  } else if (Array.isArray(value)) {
    for (const item of value) {
      walkStrings(item, visitor);
    }
  } else if (value && typeof value === "object") {
    for (const item of Object.values(value)) {
      walkStrings(item, visitor);
    }
  }
}

function assertNoTempLeak(result, label = "result") {
  const text = result.content[0].text;
  const tempRoot = os.tmpdir();
  assert.equal(typeof text, "string");
  JSON.parse(text);
  assert.equal(text.includes(tempRoot), false, `${label} leaked the OS temp root`);
  assert.equal(/nrea-mcp-[A-Za-z0-9]/.test(text), false, `${label} leaked a temp directory name`);
  walkStrings(result.structuredContent, (value) => {
    assert.equal(value.includes(tempRoot), false, `${label} leaked the OS temp root in structuredContent`);
    assert.equal(/nrea-mcp-[A-Za-z0-9]/.test(value), false, `${label} leaked a temp directory name in structuredContent`);
  });
}

function runStdioServer(env, inputLines, timeoutMs = 20000) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [SERVER_PATH], {
      env,
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true
    });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error("stdio MCP server test timed out"));
    }, timeoutMs);
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    child.on("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      resolve({
        code,
        signal,
        stdout,
        stderr,
        lines: stdout.split(/\r?\n/).filter((line) => line.length > 0)
      });
    });
    const payload = inputLines.length > 0 ? `${inputLines.join("\n")}\n` : "";
    child.stdin.end(payload);
  });
}

function collectLines(stream, count, timeoutMs = 10000) {
  return new Promise((resolve, reject) => {
    let buffer = "";
    const lines = [];
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error(`timed out waiting for ${count} lines (got ${lines.length})`));
    }, timeoutMs);
    const onData = (chunk) => {
      buffer += chunk.toString("utf8");
      let index = buffer.indexOf("\n");
      while (index >= 0) {
        lines.push(buffer.slice(0, index));
        buffer = buffer.slice(index + 1);
        index = buffer.indexOf("\n");
      }
      if (lines.length >= count) {
        cleanup();
        resolve(lines);
      }
    };
    const onError = (error) => {
      cleanup();
      reject(error);
    };
    const cleanup = () => {
      clearTimeout(timer);
      stream.off("data", onData);
      stream.off("error", onError);
    };
    stream.on("data", onData);
    stream.on("error", onError);
  });
}

function waitForExit(child, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error("stdio MCP server test timed out"));
    }, timeoutMs);
    child.stdout?.setEncoding("utf8");
    child.stderr?.setEncoding("utf8");
    child.stdout?.on("data", (chunk) => {
      stdout += chunk;
    });
    child.stderr?.on("data", (chunk) => {
      stderr += chunk;
    });
    child.on("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      resolve({ code, signal, stdout, stderr });
    });
  });
}

before(() => {
  BASE_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "nrea-mcp-suite-"));
  ROOT = path.join(BASE_DIR, "root");
  OUTSIDE = path.join(BASE_DIR, "outside");
  fs.mkdirSync(path.join(ROOT, "release"), { recursive: true });
  fs.mkdirSync(OUTSIDE, { recursive: true });
  fs.writeFileSync(path.join(ROOT, "release", "app.js"), "export const value = 1;\n");
  fs.writeFileSync(path.join(ROOT, "public-key.json"), '{"public_key":"placeholder"}\n');
  fs.writeFileSync(path.join(ROOT, "scan.json"), '{"schema_version":"1.0"}\n');
  fs.writeFileSync(path.join(OUTSIDE, "outside.txt"), "outside\n");
  fs.writeFileSync(path.join(OUTSIDE, "public-key.json"), '{"public_key":"placeholder"}\n');
  fs.writeFileSync(path.join(OUTSIDE, "outside-report.json"), '{"schema_version":"1.0"}\n');
  FAKE_CLI = path.join(BASE_DIR, "fake-nrea-cli.mjs");
  fs.writeFileSync(FAKE_CLI, FAKE_CLI_SOURCE);
  SHARED_ENV = envFor();
});

after(() => {
  if (BASE_DIR) {
    try {
      fs.rmSync(BASE_DIR, { recursive: true, force: true, maxRetries: 3, retryDelay: 25 });
    } catch {
      // Best effort test cleanup.
    }
  }
});

test("initialize, ping, tools/list, notifications, and protocol errors", async () => {
  const server = createMcpServer({ env: SHARED_ENV });

  const init = await server.handleMessage({
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: {
      protocolVersion: "2025-03-26",
      capabilities: {},
      clientInfo: { name: "test-client", version: "1.0" }
    }
  });
  assert.equal(init.jsonrpc, "2.0");
  assert.equal(init.id, 1);
  assert.equal(init.result.protocolVersion, "2025-03-26");
  assert.equal(init.result.serverInfo.name, "nrea-mcp");
  assert.equal(init.result.capabilities.tools.listChanged, false);
  assert.match(init.result.instructions, /NREA_MCP_ROOT/);

  const initFallback = await server.handleMessage({
    jsonrpc: "2.0",
    id: "init-2",
    method: "initialize",
    params: { protocolVersion: "1999-01-01" }
  });
  assert.equal(initFallback.result.protocolVersion, "2025-06-18");

  const ping = await server.handleMessage({ jsonrpc: "2.0", id: 2, method: "ping" });
  assert.deepEqual(ping.result, {});

  const list = await server.handleMessage({ jsonrpc: "2.0", id: 3, method: "tools/list" });
  assert.deepEqual(
    list.result.tools.map((tool) => tool.name),
    ["nrea_scan", "nrea_verify", "nrea_plan", "nrea_doctor"]
  );
  assert.equal(list.result.tools.length, TOOLS.length);
  for (const tool of list.result.tools) {
    assert.equal(tool.inputSchema.type, "object");
    assert.equal(tool.inputSchema.additionalProperties, false);
    assert.equal(tool.annotations.readOnlyHint, true);
    assert.equal(tool.annotations.destructiveHint, false);
  }
  const scanSchema = list.result.tools[0].inputSchema;
  assert.deepEqual(scanSchema.required, ["path"]);
  assert.equal(scanSchema.properties.max_findings.minimum, 1);
  assert.equal(scanSchema.properties.max_findings.maximum, 200);
  assert.deepEqual(scanSchema.properties.profile.enum, ["audit", "standard", "hardened"]);

  const notification = await server.handleMessage({
    jsonrpc: "2.0",
    method: "notifications/initialized"
  });
  assert.equal(notification, null);
  const unknownNotification = await server.handleMessage({
    jsonrpc: "2.0",
    method: "notifications/whatever"
  });
  assert.equal(unknownNotification, null);

  const unknownMethod = await server.handleMessage({
    jsonrpc: "2.0",
    id: 4,
    method: "resources/list"
  });
  assert.equal(unknownMethod.error.code, -32601);

  const unknownTool = await server.handleMessage({
    jsonrpc: "2.0",
    id: 5,
    method: "tools/call",
    params: { name: "nrea_protect", arguments: { path: "." } }
  });
  assert.equal(unknownTool.error.code, -32602);

  const invalidJsonRpc = await server.handleMessage({ jsonrpc: "1.0", id: 6, method: "ping" });
  assert.equal(invalidJsonRpc.error.code, -32600);
  const nonObject = await server.handleMessage(42);
  assert.equal(nonObject.error.code, -32600);
  const parseError = await server.handleLine("{not json");
  assert.equal(parseError.error.code, -32700);
  assert.equal(parseError.id, null);
  const batch = await server.handleLine("[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}]");
  assert.equal(batch.error.code, -32600);
  assert.equal(await server.handleLine("   "), null);
});

test("tools/call rejects invalid params with JSON-RPC -32602", async () => {
  const server = createMcpServer({ env: SHARED_ENV });
  const cases = [
    { name: "nrea_scan", arguments: {} },
    { name: "nrea_scan", arguments: { path: 5 } },
    { name: "nrea_scan", arguments: { path: ".", max_findings: 0 } },
    { name: "nrea_scan", arguments: { path: ".", max_findings: 201 } },
    { name: "nrea_scan", arguments: { path: ".", max_findings: 2.5 } },
    { name: "nrea_scan", arguments: { path: ".", max_findings: "5" } },
    { name: "nrea_scan", arguments: { path: ".", profile: "custom" } },
    { name: "nrea_scan", arguments: { path: ".", fail_on: "urgent" } },
    { name: "nrea_scan", arguments: { path: ".", extra: true } },
    { name: "nrea_verify", arguments: { path: ".", require_signature: "yes" } },
    { name: "nrea_verify", arguments: { path: ".", provenance: 1 } },
    { name: "nrea_verify", arguments: { path: ".", public_key: 7 } },
    { name: "nrea_plan", arguments: {} },
    { name: "nrea_plan", arguments: { scan_report_path: "scan.json", policy: "strict" } },
    { name: "nrea_plan", arguments: { scan_report_path: "scan.json", platform: "windows" } },
    { name: "nrea_doctor", arguments: { path: "." } }
  ];
  for (const params of cases) {
    const response = await server.handleMessage({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params
    });
    assert.equal(response.error?.code, -32602, JSON.stringify(params));
  }

  const nonObjectParams = await server.handleMessage({
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: []
  });
  assert.equal(nonObjectParams.error.code, -32602);

  const nonObjectArguments = await server.handleMessage({
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { name: "nrea_scan", arguments: [] }
  });
  assert.equal(nonObjectArguments.error.code, -32602);

  const missingName = await server.handleMessage({
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { arguments: {} }
  });
  assert.equal(missingName.error.code, -32602);
});

test("nrea_scan returns bounded summary and treats exit code 1 as a policy gate", async () => {
  const logFile = path.join(BASE_DIR, "scan-log.jsonl");
  const env = envFor({ NREA_FAKE_LOG: logFile });
  const result = await callTool(
    "nrea_scan",
    { path: "release", profile: "hardened", fail_on: "high", max_findings: 2 },
    { env }
  );
  assert.equal(result.isError, false);
  const summary = parseResultText(result);
  assert.equal(summary.profile, "hardened");
  assert.equal(summary.root_label, "fake-release");
  assert.equal(summary.files_scanned, 5);
  assert.equal(summary.total_bytes, 12345);
  assert.equal(summary.complete, false);
  assert.equal(summary.completeness.complete, false);
  assert.equal(summary.completeness.skipped.length, 1);
  assert.deepEqual(summary.findings_by_severity, {
    critical: 1,
    high: 1,
    medium: 1,
    low: 0,
    info: 0,
    total: 3
  });
  assert.equal(summary.findings_total, 3);
  assert.equal(summary.findings_returned, 2);
  assert.equal(summary.findings_truncated, true);
  assert.equal(summary.findings.length, 2);
  assert.equal(summary.findings[0].rule_id, "NREA-FAKE-000");
  assert.equal(summary.findings[0].severity, "critical");
  assert.equal(summary.findings[0].path, "dir/file-0.js");
  assert.equal(summary.findings[0].category, "fake-category");
  assert.equal(summary.findings[0].message, "Fake message 0");
  assert.equal(summary.findings[0].title, "Fake finding 0");
  assert.equal("evidence" in summary.findings[0], false);
  assert.equal("remediation" in summary.findings[0], false);
  assert.equal(summary.limitations.length, 1);
  assert.equal(summary.notes.length, 1);
  assert.equal(summary.gate_failed, true);

  const entries = readLog(logFile);
  assert.equal(entries.length, 1);
  assert.equal(entries[0].command, "scan");
  assert.equal(entries[0].argv[0], "--no-config");
  assert.equal(entries[0].argv[1], "scan");
  assert.ok(entries[0].argv.includes("--profile"));
  assert.ok(entries[0].argv.includes("hardened"));
  assert.ok(entries[0].argv.includes("--fail-on"));
  assert.ok(entries[0].argv.includes("high"));

  const exitZero = await callTool(
    "nrea_scan",
    { path: "release" },
    { env: envFor({ NREA_FAKE_MODE: "scan-ok" }) }
  );
  assert.equal(exitZero.isError, false);
  const exitZeroSummary = parseResultText(exitZero);
  assert.equal(exitZeroSummary.gate_failed, false);
  assert.equal(exitZeroSummary.findings_returned, 3);
  assert.equal(exitZeroSummary.findings_truncated, false);
});

test("nrea_verify returns verification failure (exit 1) as a normal result", async () => {
  const logFile = path.join(BASE_DIR, "verify-log.jsonl");
  const env = envFor({ NREA_FAKE_LOG: logFile });
  const result = await callTool(
    "nrea_verify",
    { path: "release", public_key: "public-key.json", require_signature: true, provenance: true },
    { env }
  );
  assert.equal(result.isError, false);
  const summary = parseResultText(result);
  assert.equal(summary.ok, false);
  assert.equal(summary.manifest_present, true);
  assert.equal(summary.manifest_ok, false);
  assert.equal(summary.signature_present, true);
  assert.equal(summary.signature_ok, false);
  assert.equal(summary.signature_trusted, false);
  assert.equal(summary.files_expected, 4);
  assert.equal(summary.files_verified, 1);
  assert.equal(summary.files_missing, 1);
  assert.equal(summary.files_modified, 2);
  assert.equal(summary.files_unexpected, 0);
  assert.equal(summary.issues_total, 2);
  assert.equal(summary.issues_returned, 2);
  assert.equal(summary.issues_truncated, false);
  assert.equal(summary.issues[0].kind, "modified");
  assert.equal(summary.issues[1].kind, "missing");
  assert.equal(summary.provenance_present, true);
  assert.equal(summary.provenance_valid, false);
  assert.equal(summary.provenance.present, true);
  assert.equal(summary.provenance.valid, false);
  assert.equal(summary.provenance.signature_valid, false);
  assert.equal(summary.provenance.signature_trusted, false);
  assert.equal(summary.provenance.subject_digest_matches_manifest, false);
  assert.equal(summary.provenance.issues.length, 1);
  assert.equal(summary.provenance.notes.length, 1);
  assert.equal(summary.gate_failed, true);

  const entries = readLog(logFile);
  assert.equal(entries.length, 1);
  assert.equal(entries[0].command, "verify");
  assert.equal(entries[0].argv[0], "--no-config");
  assert.equal(entries[0].argv[1], "verify");
  assert.ok(entries[0].argv.includes("--public-key"));
  assert.ok(entries[0].argv.includes(fs.realpathSync(path.join(ROOT, "public-key.json"))));
  assert.ok(entries[0].argv.includes("--require-signature"));
  assert.ok(entries[0].argv.includes("--provenance"));
  assert.ok(entries[0].argv.includes("--provenance-json"));
});

test("nrea_plan and nrea_doctor return bounded summaries", async () => {
  const planLog = path.join(BASE_DIR, "plan-log.jsonl");
  const planResult = await callTool(
    "nrea_plan",
    { scan_report_path: "scan.json", policy: "custom", platform: "web" },
    { env: envFor({ NREA_FAKE_LOG: planLog }) }
  );
  assert.equal(planResult.isError, false);
  const plan = parseResultText(planResult);
  assert.equal(plan.plan_id, "a".repeat(64));
  assert.equal(plan.policy.profile, "custom");
  assert.equal(plan.platform.selected, "web");
  assert.equal(plan.platform.signals.length, 20);
  assert.equal(plan.summary.risk_level, "high");
  assert.equal(plan.summary.findings_by_rule.length, 50);
  assert.equal(plan.summary.actions_by_category.length, 50);
  assert.equal(plan.summary.actions_total, 70);
  assert.equal(plan.actions_total, 70);
  assert.equal(plan.actions_returned, 50);
  assert.equal(plan.actions_truncated, true);
  assert.equal(plan.actions.length, 50);
  assert.equal(plan.actions[0].targets.length, 20);
  assert.equal(plan.actions[0].rule_ids.length, 20);
  assert.equal(plan.actions[0].snippet.length, LIMITS.MAX_STRING);
  assert.ok(plan.actions[0].snippet.endsWith("..."));
  assert.equal(plan.capabilities_total, 60);
  assert.equal(plan.capabilities_returned, 50);
  assert.equal(plan.capabilities_truncated, true);
  assert.equal(plan.limitations.length, 20);
  assert.equal(plan.next_commands.length, 20);

  const planEntries = readLog(planLog);
  assert.equal(planEntries[0].command, "plan");
  assert.equal(planEntries[0].argv[0], "--no-config");
  assert.ok(planEntries[0].argv.includes("--platform"));
  assert.ok(planEntries[0].argv.includes("web"));
  assert.ok(planEntries[0].argv.includes("--policy"));
  assert.ok(planEntries[0].argv.includes("custom"));

  const doctorResult = await callTool("nrea_doctor", {}, { env: envFor() });
  assert.equal(doctorResult.isError, false);
  const doctor = parseResultText(doctorResult);
  assert.equal(doctor.os, "fakeos");
  assert.equal(doctor.tools_total, 12);
  assert.equal(doctor.tools_found, 6);
  assert.equal(doctor.tools_returned, 12);
  assert.equal(doctor.tools_truncated, false);
  assert.equal(doctor.tools[0].name, "tool-0");
  assert.equal(doctor.tools[0].found, true);
  assert.equal(doctor.tools[0].version, "1.0");
  assert.equal(doctor.notes.length, 1);
});

test("output caps hold for large scan, verify, plan, and doctor reports", async () => {
  const manyScan = await callTool(
    "nrea_scan",
    { path: "release", max_findings: 200 },
    { env: envFor({ NREA_FAKE_MODE: "many" }) }
  );
  assert.equal(manyScan.isError, false);
  const scan = parseResultText(manyScan);
  assert.equal(scan.findings_total, 230);
  assert.equal(scan.findings_returned, 200);
  assert.equal(scan.findings.length, 200);
  assert.equal(scan.findings_truncated, true);

  const defaultScan = await callTool(
    "nrea_scan",
    { path: "release" },
    { env: envFor({ NREA_FAKE_MODE: "many" }) }
  );
  assert.equal(parseResultText(defaultScan).findings_returned, 50);

  const manyVerify = await callTool(
    "nrea_verify",
    { path: "release" },
    { env: envFor({ NREA_FAKE_MODE: "many" }) }
  );
  assert.equal(manyVerify.isError, false);
  const verify = parseResultText(manyVerify);
  assert.equal(verify.issues_total, 230);
  assert.equal(verify.issues_returned, 200);
  assert.equal(verify.issues.length, 200);
  assert.equal(verify.issues_truncated, true);

  const longText = "z".repeat(5000);
  const syntheticScan = summarizeScanReport(
    {
      schema_version: "1.0",
      files_scanned: 1,
      total_bytes: 1,
      findings: Array.from({ length: 250 }, (_, i) => ({
        rule_id: "R-" + i,
        severity: "high",
        path: "p/" + "a".repeat(1000),
        category: "cat",
        message: longText
      })),
      summary: { critical: 0, high: 250, medium: 0, low: 0, info: 0, total: 250 },
      completeness: {
        complete: true,
        skipped: [],
        notes: [longText, ...Array.from({ length: 30 }, (_, i) => "note-" + i)]
      },
      limitations: [longText, ...Array.from({ length: 30 }, (_, i) => "limit-" + i)]
    },
    { maxFindings: 999 }
  );
  assert.equal(syntheticScan.findings.length, 200);
  assert.ok(syntheticScan.findings[0].path.length <= LIMITS.MAX_PATH);
  assert.ok(syntheticScan.findings[0].message.length <= LIMITS.MAX_STRING);
  assert.equal(syntheticScan.limitations.length, 20);
  assert.ok(syntheticScan.limitations[0].length <= LIMITS.MAX_STRING);
  assert.equal(syntheticScan.notes.length, 20);

  const syntheticVerify = summarizeVerifyReport({
    ok: false,
    issues: Array.from({ length: 260 }, (_, i) => ({
      kind: "modified",
      path: "p/" + i,
      detail: longText
    })),
    notes: Array.from({ length: 30 }, () => longText)
  });
  assert.equal(syntheticVerify.issues.length, 200);
  assert.equal(syntheticVerify.issues_truncated, true);
  assert.ok(syntheticVerify.issues[0].detail.length <= LIMITS.MAX_DETAIL);
  assert.equal(syntheticVerify.notes.length, 20);

  const syntheticPlan = summarizePlanReport({
    actions: Array.from({ length: 80 }, (_, i) => ({
      id: "A-" + i,
      title: longText,
      targets: Array.from({ length: 80 }, () => longText),
      rule_ids: Array.from({ length: 80 }, () => longText),
      rationale: longText,
      command: longText,
      snippet: longText
    })),
    capabilities: Array.from({ length: 80 }, (_, i) => ({
      id: "C-" + i,
      name: longText,
      detail: longText
    })),
    limitations: Array.from({ length: 80 }, () => longText),
    next_commands: Array.from({ length: 80 }, () => longText)
  });
  assert.equal(syntheticPlan.actions.length, 50);
  assert.equal(syntheticPlan.actions_truncated, true);
  assert.equal(syntheticPlan.actions[0].targets.length, 20);
  assert.equal(syntheticPlan.actions[0].rule_ids.length, 20);
  assert.ok(syntheticPlan.actions[0].title.length <= LIMITS.MAX_TITLE);
  assert.ok(syntheticPlan.actions[0].rationale.length <= LIMITS.MAX_STRING);
  assert.ok(syntheticPlan.actions[0].snippet.length <= LIMITS.MAX_STRING);
  assert.equal(syntheticPlan.capabilities.length, 50);
  assert.equal(syntheticPlan.limitations.length, 20);
  assert.equal(syntheticPlan.next_commands.length, 20);

  const syntheticDoctor = summarizeDoctorReport({
    tools: Array.from({ length: 80 }, (_, i) => ({
      name: "t-" + i,
      found: true,
      path: longText,
      version: longText,
      detail: longText
    })),
    notes: Array.from({ length: 80 }, () => longText)
  });
  assert.equal(syntheticDoctor.tools.length, 50);
  assert.equal(syntheticDoctor.tools_truncated, true);
  assert.equal(syntheticDoctor.tools_total, 80);
  assert.equal(syntheticDoctor.tools_found, 80);
  assert.ok(syntheticDoctor.tools[0].path.length <= LIMITS.MAX_PATH);
  assert.equal(syntheticDoctor.notes.length, 20);
});

test("path confinement rejects traversal, absolute escapes, NUL, missing paths, and symlink escapes", async (t) => {
  assert.equal(validatePath(".", { root: ROOT }), fs.realpathSync(ROOT));
  assert.equal(
    validatePath("public-key.json", { root: ROOT, kind: "file" }),
    fs.realpathSync(path.join(ROOT, "public-key.json"))
  );
  assert.throws(() => validatePath("../outside", { root: ROOT }), /outside the allowed root/);
  assert.throws(() => validatePath(OUTSIDE, { root: ROOT }), /outside the allowed root/);
  assert.throws(() => validatePath("bad\0name", { root: ROOT }), /NUL/);
  assert.throws(() => validatePath("does-not-exist", { root: ROOT }), /does not exist/);
  assert.throws(() => validatePath("public-key.json", { root: ROOT, kind: "directory" }), /directory/);
  assert.throws(() => validatePath(".", { root: ROOT, kind: "file" }), /regular file/);

  const env = envFor();
  const traversal = await callTool("nrea_scan", { path: "../outside" }, { env });
  assert.equal(traversal.isError, true);
  assert.match(parseResultText(traversal).error, /outside the allowed root/);

  const absolute = await callTool("nrea_scan", { path: OUTSIDE }, { env });
  assert.equal(absolute.isError, true);
  assert.match(parseResultText(absolute).error, /outside the allowed root/);

  const nul = await callTool("nrea_scan", { path: "release\0evil" }, { env });
  assert.equal(nul.isError, true);
  assert.match(parseResultText(nul).error, /NUL/);

  const missing = await callTool("nrea_scan", { path: "missing-directory" }, { env });
  assert.equal(missing.isError, true);
  assert.match(parseResultText(missing).error, /does not exist/);

  const fileAsScanDir = await callTool("nrea_scan", { path: "public-key.json" }, { env });
  assert.equal(fileAsScanDir.isError, true);
  assert.match(parseResultText(fileAsScanDir).error, /directory/);

  const outsideKey = await callTool(
    "nrea_verify",
    { path: "release", public_key: "../outside/public-key.json" },
    { env }
  );
  assert.equal(outsideKey.isError, true);
  assert.match(parseResultText(outsideKey).error, /outside the allowed root/);

  const outsideReport = await callTool(
    "nrea_plan",
    { scan_report_path: "../outside/outside-report.json" },
    { env }
  );
  assert.equal(outsideReport.isError, true);
  assert.match(parseResultText(outsideReport).error, /outside the allowed root/);

  // Symlink/junction escape: a link inside the allowed root pointing outside it.
  const linkRoot = makeTemp(t, "nrea-mcp-link-");
  const linkInside = path.join(linkRoot, "inside");
  fs.mkdirSync(linkInside, { recursive: true });
  const linkPath = path.join(linkInside, "escape");
  let linked = false;
  try {
    fs.symlinkSync(OUTSIDE, linkPath, process.platform === "win32" ? "junction" : "dir");
    linked = true;
  } catch (error) {
    t.diagnostic(`symlink creation unavailable: ${error.code || error.message}`);
  }
  t.after(() => {
    try {
      if (linked) {
        fs.rmdirSync(linkPath);
      }
    } catch {
      // Ignore; the directory cleanup below is best effort.
    }
  });
  if (linked) {
    assert.throws(
      () => validatePath("escape", { root: linkInside }),
      /outside the allowed root/
    );
    const linkedScan = await callTool(
      "nrea_scan",
      { path: "escape" },
      { env: envFor({ NREA_MCP_ROOT: linkInside }) }
    );
    assert.equal(linkedScan.isError, true);
    assert.match(parseResultText(linkedScan).error, /outside the allowed root/);
  }
});

test("symlink/junction escapes are rejected for public_key and scan_report_path", async (t) => {
  const linkRoot = makeTemp(t, "nrea-mcp-file-link-");
  const allowed = path.join(linkRoot, "allowed");
  fs.mkdirSync(path.join(allowed, "release"), { recursive: true });
  const escapeDir = path.join(allowed, "escape-dir");
  let kind = null;
  try {
    fs.symlinkSync(OUTSIDE, escapeDir, process.platform === "win32" ? "junction" : "dir");
    kind = "junction";
  } catch (error) {
    t.diagnostic(`junction creation unavailable: ${error.code || error.message}`);
  }

  let keyRef = "escape-dir/public-key.json";
  let reportRef = "escape-dir/outside-report.json";
  if (!kind) {
    const keyLink = path.join(allowed, "key-link.json");
    const reportLink = path.join(allowed, "report-link.json");
    try {
      fs.symlinkSync(path.join(OUTSIDE, "public-key.json"), keyLink, "file");
      fs.symlinkSync(path.join(OUTSIDE, "outside-report.json"), reportLink, "file");
      kind = "file-symlink";
      keyRef = "key-link.json";
      reportRef = "report-link.json";
    } catch (error) {
      t.diagnostic(`file symlink creation unavailable: ${error.code || error.message}`);
    }
  }
  t.after(() => {
    try {
      if (kind === "junction") {
        fs.rmdirSync(escapeDir);
      }
    } catch {
      // Best effort cleanup before the temp directory removal.
    }
  });
  if (!kind) {
    t.skip("symlink/junction creation not permitted here");
    return;
  }

  assert.throws(
    () => validatePath(keyRef, { root: allowed, kind: "file" }),
    /outside the allowed root/
  );
  assert.throws(
    () => validatePath(reportRef, { root: allowed, kind: "file" }),
    /outside the allowed root/
  );

  const logFile = path.join(BASE_DIR, "link-escape-log.jsonl");
  const env = envFor({ NREA_MCP_ROOT: allowed, NREA_FAKE_LOG: logFile });
  const verifyResult = await callTool(
    "nrea_verify",
    { path: "release", public_key: keyRef },
    { env }
  );
  assert.equal(verifyResult.isError, true);
  assert.match(parseResultText(verifyResult).error, /outside the allowed root/);
  const planResult = await callTool(
    "nrea_plan",
    { scan_report_path: reportRef },
    { env }
  );
  assert.equal(planResult.isError, true);
  assert.match(parseResultText(planResult).error, /outside the allowed root/);
  // Validation must reject the escape before the CLI is ever spawned.
  assert.equal(readLog(logFile).length, 0);
});

test("CLI failures, crashes, timeouts, and invalid JSON become tool errors", async () => {
  const crash = await callTool(
    "nrea_scan",
    { path: "release" },
    { env: envFor({ NREA_FAKE_MODE: "crash" }) }
  );
  assert.equal(crash.isError, true);
  const crashSummary = parseResultText(crash);
  assert.match(crashSummary.error, /exit code 2/);
  assert.match(crashSummary.details, /fake cli crash/);

  const crashLog = path.join(BASE_DIR, "crash-leak-log.jsonl");
  const crashLeak = await callTool(
    "nrea_scan",
    { path: "release" },
    { env: envFor({ NREA_FAKE_MODE: "crash-leak", NREA_FAKE_LOG: crashLog }) }
  );
  assert.equal(crashLeak.isError, true);
  const crashLeakSummary = parseResultText(crashLeak);
  assert.match(crashLeakSummary.error, /exit code 2/);
  assert.match(crashLeakSummary.details, /<temp>/);
  assertNoTempLeak(crashLeak, "crash error");
  const crashEntries = readLog(crashLog);
  assert.equal(crashEntries.length, 1);
  assert.equal(fs.existsSync(path.dirname(crashEntries[0].jsonPath)), false);

  const invalidJsonLog = path.join(BASE_DIR, "invalid-json-log.jsonl");
  const invalidJson = await callTool(
    "nrea_scan",
    { path: "release" },
    { env: envFor({ NREA_FAKE_MODE: "invalid-json", NREA_FAKE_LOG: invalidJsonLog }) }
  );
  assert.equal(invalidJson.isError, true);
  const invalidJsonSummary = parseResultText(invalidJson);
  assert.match(invalidJsonSummary.error, /invalid scan report/);
  assert.equal(invalidJson.content[0].text.includes("{not valid json"), false);
  const invalidEntries = readLog(invalidJsonLog);
  assert.equal(fs.existsSync(path.dirname(invalidEntries[0].jsonPath)), false);

  assert.equal(parseTimeoutMs(undefined), 120000);
  assert.equal(parseTimeoutMs("not-a-number"), 120000);
  assert.equal(parseTimeoutMs("50"), 1000);
  assert.equal(parseTimeoutMs("999999999"), 600000);
  assert.equal(parseTimeoutMs("5000"), 5000);

  const started = Date.now();
  const timeoutLog = path.join(BASE_DIR, "timeout-log.jsonl");
  const timeout = await callTool(
    "nrea_scan",
    { path: "release" },
    {
      env: envFor({
        NREA_FAKE_MODE: "sleep",
        NREA_MCP_TIMEOUT_MS: "1000",
        NREA_FAKE_LOG: timeoutLog
      })
    }
  );
  const elapsed = Date.now() - started;
  assert.equal(timeout.isError, true);
  assert.match(parseResultText(timeout).error, /timed out after 1000 ms/);
  assert.ok(elapsed >= 800, `expected timeout wait, elapsed=${elapsed}`);
  assert.ok(elapsed < 10000, `timeout took too long, elapsed=${elapsed}`);
  assertNoTempLeak(timeout, "timeout error");
  const timeoutEntries = readLog(timeoutLog);
  assert.equal(timeoutEntries.length, 1);
  assert.equal(fs.existsSync(path.dirname(timeoutEntries[0].jsonPath)), false);

  // Duplicate keys and UTF-8 BOM in CLI reports are rejected strictly.
  for (const [mode, toolName, toolArgs, expectedError] of [
    ["duplicate-json", "nrea_scan", { path: "release" }, /invalid scan report/],
    ["bom-json", "nrea_plan", { scan_report_path: "scan.json" }, /invalid plan report/]
  ]) {
    const strictLog = path.join(BASE_DIR, `${mode}-log.jsonl`);
    const strictResult = await callTool(toolName, toolArgs, {
      env: envFor({ NREA_FAKE_MODE: mode, NREA_FAKE_LOG: strictLog })
    });
    assert.equal(strictResult.isError, true, mode);
    const strictSummary = parseResultText(strictResult);
    assert.match(strictSummary.error, expectedError, mode);
    assertNoTempLeak(strictResult, mode);
    const strictEntries = readLog(strictLog);
    assert.equal(strictEntries.length, 1, mode);
    assert.equal(
      fs.existsSync(path.dirname(strictEntries[0].jsonPath)),
      false,
      `${mode} temp dir should be removed`
    );
  }

  const cliResolved = resolveCli({ NREA_BIN: FAKE_CLI });
  assert.equal(cliResolved.kind, "node-script");
  assert.equal(cliResolved.command, process.execPath);
  assert.throws(
    () => resolveCli({ NREA_BIN: path.join(BASE_DIR, "missing-nrea-cli") }),
    /NREA_BIN/
  );

  const missingCli = await callTool(
    "nrea_scan",
    { path: "release" },
    { env: envFor({ NREA_BIN: path.join(BASE_DIR, "missing-nrea-cli") }) }
  );
  assert.equal(missingCli.isError, true);
  assert.match(parseResultText(missingCli).error, /NREA_BIN/);

  const missingRoot = await callTool(
    "nrea_scan",
    { path: "." },
    { env: envFor({ NREA_MCP_ROOT: path.join(BASE_DIR, "missing-root") }) }
  );
  assert.equal(missingRoot.isError, true);
  assert.match(parseResultText(missingRoot).error, /Allowed root/);
});

test("temporary report directories are cleaned up and never leaked in responses", async () => {
  const logFile = path.join(BASE_DIR, "leak-log.jsonl");
  const env = envFor({ NREA_FAKE_MODE: "leak", NREA_FAKE_LOG: logFile });

  const calls = [
    ["nrea_scan", { path: "release", max_findings: 3 }],
    ["nrea_verify", { path: "release", provenance: true }],
    ["nrea_plan", { scan_report_path: "scan.json", policy: "standard" }],
    ["nrea_doctor", {}]
  ];

  for (const [name, args] of calls) {
    const beforeCount = readLog(logFile).length;
    const result = await callTool(name, args, { env });
    assert.equal(result.isError, false, `${name} should succeed`);
    assertNoTempLeak(result, name);
    assert.match(result.content[0].text, /<temp>/, `${name} should redact temp paths`);
    const entries = readLog(logFile);
    assert.equal(entries.length, beforeCount + 1);
    const entry = entries[entries.length - 1];
    assert.equal(entry.command, name.replace("nrea_", ""));
    const tempDir = path.dirname(entry.jsonPath);
    assert.match(path.basename(tempDir), /^nrea-mcp-/);
    assert.equal(fs.existsSync(tempDir), false, `${name} temp dir should be removed`);
    if (entry.provenancePath) {
      assert.equal(path.dirname(entry.provenancePath), tempDir);
    }
  }
});

test("stdio server handles newline-delimited JSON-RPC, EOF, and broken stdin", async () => {
  const env = envFor();
  const input = [
    "{not json",
    JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "stdio-test", version: "1" } }
    }),
    JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
    JSON.stringify({ jsonrpc: "2.0", id: 2, method: "ping" }),
    JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/list" }),
    JSON.stringify({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "nrea_scan", arguments: { path: "release", max_findings: 1 } }
    }),
    JSON.stringify({ jsonrpc: "2.0", id: 5, method: "nope" })
  ];

  const run = await runStdioServer(env, input);
  assert.equal(run.code, 0, `server stderr: ${run.stderr}`);
  assert.equal(run.lines.length, 6, `unexpected stdout lines: ${run.stdout}`);
  const messages = run.lines.map((line) => JSON.parse(line));
  assert.equal(messages[0].id, null);
  assert.equal(messages[0].error.code, -32700);
  assert.equal(messages[1].id, 1);
  assert.equal(messages[1].result.serverInfo.name, "nrea-mcp");
  assert.equal(messages[2].id, 2);
  assert.deepEqual(messages[2].result, {});
  assert.equal(messages[3].id, 3);
  assert.equal(messages[3].result.tools.length, 4);
  assert.equal(messages[4].id, 4);
  assert.equal(messages[4].result.isError, false);
  const scanSummary = JSON.parse(messages[4].result.content[0].text);
  assert.equal(scanSummary.findings_returned, 1);
  assert.equal(messages[5].id, 5);
  assert.equal(messages[5].error.code, -32601);

  const emptyEof = await runStdioServer(env, []);
  assert.equal(emptyEof.code, 0);
  assert.equal(emptyEof.stdout, "");
});

test("broken stdin and stream error paths exit cleanly without crashing", async (t) => {
  const previousExitCode = process.exitCode;
  t.after(() => {
    process.exitCode = previousExitCode;
  });

  // Input stream error while a request is queued: close readline cleanly, exit 0.
  {
    const input = new PassThrough();
    const output = new PassThrough();
    startMcpServer({ env: SHARED_ENV, input, output });
    const responsePromise = collectLines(output, 1);
    input.write(`${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" })}\n`);
    const [line] = await responsePromise;
    assert.equal(JSON.parse(line).id, 1);
    input.emit("error", Object.assign(new Error("broken stdin"), { code: "EPIPE" }));
    await new Promise((resolve) => setImmediate(resolve));
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(process.exitCode, 0);
  }

  // Output stream EPIPE: mark output broken, stop processing further lines.
  {
    const input = new PassThrough();
    const output = new PassThrough();
    startMcpServer({ env: SHARED_ENV, input, output });
    const responsePromise = collectLines(output, 1);
    input.write(`${JSON.stringify({ jsonrpc: "2.0", id: 2, method: "ping" })}\n`);
    const [line] = await responsePromise;
    assert.equal(JSON.parse(line).id, 2);
    let extraOutput = "";
    output.on("data", (chunk) => {
      extraOutput += chunk.toString("utf8");
    });
    output.emit("error", Object.assign(new Error("broken pipe"), { code: "EPIPE" }));
    input.write(`${JSON.stringify({ jsonrpc: "2.0", id: 3, method: "ping" })}\n`);
    await new Promise((resolve) => setImmediate(resolve));
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(extraOutput, "");
    assert.equal(process.exitCode, 0);
  }

  // Real child process with stdin destroyed mid-line must exit 0 with no stack trace.
  {
    const child = spawn(process.execPath, [SERVER_PATH], {
      env: envFor(),
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true
    });
    child.stdin.on("error", () => {});
    const exited = waitForExit(child);
    child.stdin.write('{"jsonrpc":"2.0","id":1,"method":"pi');
    child.stdin.destroy();
    const run = await exited;
    assert.equal(run.code, 0, `server stderr: ${run.stderr}`);
    const parsedLines = run.stdout
      .split(/\r?\n/)
      .filter((line) => line.length > 0)
      .map((line) => JSON.parse(line));
    assert.ok(parsedLines.length <= 1);
    if (parsedLines.length === 1) {
      assert.equal(parsedLines[0].error.code, -32700);
    }
    assert.equal(/Unhandled|TypeError|ReferenceError|SyntaxError/.test(run.stderr), false);

    const emptyChild = spawn(process.execPath, [SERVER_PATH], {
      env: envFor(),
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true
    });
    emptyChild.stdin.on("error", () => {});
    const emptyExited = waitForExit(emptyChild);
    emptyChild.stdin.destroy();
    const emptyRun = await emptyExited;
    assert.equal(emptyRun.code, 0, `server stderr: ${emptyRun.stderr}`);
    assert.equal(emptyRun.stdout, "");
  }
});

test("startMcpServer preserves order for oversized lines and bounds the input queue", async (t) => {
  const previousExitCode = process.exitCode;
  t.after(() => {
    process.exitCode = previousExitCode;
  });

  const maxChars = 1024 * 1024;
  const server = createMcpServer({ env: SHARED_ENV });
  const base = JSON.stringify({ jsonrpc: "2.0", id: 11, method: "ping" });
  const exact = base + " ".repeat(maxChars - base.length);
  assert.equal(exact.length, maxChars);
  const accepted = await server.handleLine(exact);
  assert.equal(accepted.id, 11);
  assert.deepEqual(accepted.result, {});
  const tooLarge = await server.handleLine(`${exact} `);
  assert.equal(tooLarge.error.code, -32600);
  assert.match(tooLarge.error.message, /too large/);

  // Oversized lines are queued in order with normal requests.
  {
    const input = new PassThrough();
    const output = new PassThrough();
    startMcpServer({ env: SHARED_ENV, input, output });
    const responsesPromise = collectLines(output, 3);
    const oversized = "x".repeat(maxChars + 1);
    input.write(
      [
        JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
        oversized,
        JSON.stringify({ jsonrpc: "2.0", id: 2, method: "ping" })
      ].join("\n") + "\n"
    );
    const lines = (await responsesPromise).map((line) => JSON.parse(line));
    assert.equal(lines[0].id, 1);
    assert.equal(lines[1].id, null);
    assert.equal(lines[1].error.code, -32600);
    assert.match(lines[1].error.message, /too large/);
    assert.equal(lines[2].id, 2);
    input.end();
    await new Promise((resolve) => setImmediate(resolve));
  }

  // Flooding more lines than the queue bound pauses input and resumes it after drain.
  {
    const input = new PassThrough();
    const output = new PassThrough();
    let pauseCalls = 0;
    let resumeCalls = 0;
    const originalPause = input.pause.bind(input);
    const originalResume = input.resume.bind(input);
    input.pause = () => {
      pauseCalls += 1;
      return originalPause();
    };
    input.resume = () => {
      resumeCalls += 1;
      return originalResume();
    };
    startMcpServer({ env: SHARED_ENV, input, output });
    const count = 100;
    const responsesPromise = collectLines(output, count);
    const payload = Array.from({ length: count }, (_, index) =>
      JSON.stringify({ jsonrpc: "2.0", id: index + 1, method: "ping" })
    ).join("\n");
    input.write(`${payload}\n`);
    const lines = (await responsesPromise).map((line) => JSON.parse(line));
    assert.equal(lines.length, count);
    assert.deepEqual(
      lines.map((line) => line.id),
      Array.from({ length: count }, (_, index) => index + 1)
    );
    assert.ok(pauseCalls >= 1, `expected input.pause() calls, got ${pauseCalls}`);
    assert.ok(resumeCalls >= 1, `expected input.resume() calls, got ${resumeCalls}`);
    input.end();
    await new Promise((resolve) => setImmediate(resolve));
  }
});

test("real NREA release binary integration (skipped when target/release/nrea.exe is absent)", { skip: !fs.existsSync(REAL_BIN) }, async (t) => {
  const realEnv = { ...process.env, NREA_BIN: REAL_BIN, NREA_MCP_ROOT: FIXTURE_RELEASE };

  const scanResult = await callTool("nrea_scan", { path: ".", max_findings: 2 }, { env: realEnv });
  assert.equal(scanResult.isError, false);
  const scan = parseResultText(scanResult);
  assert.ok(scan.files_scanned > 0);
  assert.ok(scan.findings_total >= scan.findings_returned);
  assert.ok(scan.findings.length <= 2);
  assert.equal(scan.root_label, "generic-release");
  assert.equal(scan.tool.name, "nrea");
  assertNoTempLeak(scanResult, "real scan");

  const verifyResult = await callTool("nrea_verify", { path: "." }, { env: realEnv });
  assert.equal(verifyResult.isError, false);
  const verify = parseResultText(verifyResult);
  assert.equal(typeof verify.ok, "boolean");
  assert.equal(Array.isArray(verify.issues), true);
  assert.equal(typeof verify.gate_failed, "boolean");
  assertNoTempLeak(verifyResult, "real verify");

  // Real plan: copy the small fixture to a temp allowed root, create a scan
  // report with the real CLI, then call nrea_plan through the MCP server.
  const planRoot = makeTemp(t, "nrea-real-plan-");
  fs.cpSync(FIXTURE_RELEASE, planRoot, { recursive: true });
  const reportPath = path.join(planRoot, "scan-report.json");
  const cliScan = spawnSync(
    REAL_BIN,
    ["--no-config", "scan", planRoot, "--json", reportPath],
    { timeout: 60000, windowsHide: true, encoding: "utf8" }
  );
  assert.ok(cliScan.status === 0 || cliScan.status === 1, `real scan status ${cliScan.status}`);
  assert.equal(fs.existsSync(reportPath), true);

  const planResult = await callTool(
    "nrea_plan",
    { scan_report_path: "scan-report.json", policy: "standard", platform: "auto" },
    { env: { ...process.env, NREA_BIN: REAL_BIN, NREA_MCP_ROOT: planRoot } }
  );
  assert.equal(planResult.isError, false);
  const plan = parseResultText(planResult);
  assert.equal(plan.planner.name, "nrea-plan");
  assert.ok(plan.plan_id.length > 0);
  assert.ok(plan.summary.actions_total >= 0);
  assert.ok(Array.isArray(plan.actions));
  assertNoTempLeak(planResult, "real plan");
});

test("protocol rejects id-bearing notifications, duplicate keys, BOM, and oversized lines", async () => {
  const server = createMcpServer({ env: SHARED_ENV });
  const notificationWithId = await server.handleMessage({
    jsonrpc: "2.0",
    id: 9,
    method: "notifications/initialized"
  });
  assert.equal(notificationWithId.id, 9);
  assert.equal(notificationWithId.error.code, -32601);

  const duplicateKeys = await server.handleLine(
    '{"jsonrpc":"2.0","id":1,"method":"ping","method":"ping"}'
  );
  assert.equal(duplicateKeys.error.code, -32700);

  const bom = await server.handleLine('\ufeff{"jsonrpc":"2.0","id":1,"method":"ping"}');
  assert.equal(bom.error.code, -32700);

  const oversized = await server.handleLine("x".repeat(1024 * 1024 + 1));
  assert.equal(oversized.error.code, -32600);

  const ping = await server.handleMessage({ jsonrpc: "2.0", id: 10, method: "ping" });
  assert.equal(ping.id, 10);
  assert.deepEqual(ping.result, {});

  const protoArgs = await server.handleLine(
    '{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"nrea_doctor","arguments":{"__proto__":{"extra":true}}}}'
  );
  assert.equal(protoArgs.id, 11);
  assert.equal(protoArgs.error.code, -32602);
  assert.match(protoArgs.error.message, /unknown argument/);
});
