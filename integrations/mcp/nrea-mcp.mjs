#!/usr/bin/env node
// Local stdio MCP server for NREA (Node stdlib only).
//
// This server exposes a small, read-only subset of the NREA CLI to coding
// agents: scan, verify, plan, and doctor. It never runs a shell, confines all
// input paths to NREA_MCP_ROOT (realpath-checked), writes CLI JSON reports to a
// private temporary directory, returns bounded summaries, and removes the
// temporary directory in a finally block.
//
// Protocol: newline-delimited JSON-RPC 2.0 on stdin/stdout. stdout is reserved
// for protocol messages; diagnostics go to stderr only.

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import process from "node:process";
import { StringDecoder } from "node:string_decoder";
import { JsonNumber, parseJsonStrict } from "../pq/nrea-pq.mjs";
const MAX_MESSAGE_CHARS = 1024 * 1024;
import { fileURLToPath } from "node:url";

export const SERVER_NAME = "nrea-mcp";
export const SERVER_VERSION = "0.1.0";
export const PROTOCOL_VERSIONS = Object.freeze([
  "2025-06-18",
  "2025-03-26",
  "2024-11-05"
]);
export const DEFAULT_PROTOCOL_VERSION = PROTOCOL_VERSIONS[0];

export const LIMITS = Object.freeze({
  MAX_FINDINGS: 200,
  DEFAULT_FINDINGS: 50,
  MAX_ISSUES: 200,
  MAX_STRING: 500,
  MAX_PATH: 400,
  MAX_TITLE: 300,
  MAX_DETAIL: 500,
  MAX_ARRAY: 50,
  MAX_LIST: 20,
  MAX_TOOLS: 50,
  MAX_ACTIONS: 50,
  MAX_CAPABILITIES: 50,
  MAX_ERROR: 600,
  MAX_STDERR: 800,
  MAX_REPORT_BYTES: 64 * 1024 * 1024,
  MAX_BUFFER: 16 * 1024 * 1024,
  DEFAULT_TIMEOUT_MS: 120000,
  MIN_TIMEOUT_MS: 1000,
  MAX_TIMEOUT_MS: 600000
});

export const SCAN_PROFILES = Object.freeze(["audit", "standard", "hardened"]);
export const FAIL_ON_VALUES = Object.freeze([
  "info",
  "low",
  "medium",
  "high",
  "critical"
]);
export const PLAN_POLICIES = Object.freeze([
  "audit",
  "standard",
  "hardened",
  "custom"
]);
export const PLAN_PLATFORMS = Object.freeze([
  "auto",
  "js",
  "electron",
  "tauri",
  "dotnet",
  "unity",
  "unreal",
  "godot",
  "android",
  "ios",
  "python",
  "web",
  "java",
  "native",
  "generic"
]);

const READ_ONLY_ANNOTATIONS = Object.freeze({
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false
});

export const TOOLS = Object.freeze([
  Object.freeze({
    name: "nrea_scan",
    description:
      "Run the local NREA CLI scan (with --no-config) on a directory inside the allowed root. " +
      "Returns a bounded JSON summary of exposure findings, severity counts, completeness, " +
      "limitations, and notes. A policy-gate exit code 1 is a normal result, not a tool error.",
    inputSchema: Object.freeze({
      type: "object",
      properties: Object.freeze({
        path: Object.freeze({
          type: "string",
          description:
            "Directory to scan, relative to the allowed root or an absolute path inside it."
        }),
        profile: Object.freeze({
          type: "string",
          enum: SCAN_PROFILES,
          description: "NREA scan profile (optional; CLI default is standard)."
        }),
        fail_on: Object.freeze({
          type: "string",
          enum: FAIL_ON_VALUES,
          description: "Severity threshold for the policy gate (optional)."
        }),
        max_findings: Object.freeze({
          type: "integer",
          minimum: 1,
          maximum: LIMITS.MAX_FINDINGS,
          default: LIMITS.DEFAULT_FINDINGS,
          description: "Maximum findings returned (1-200; default 50)."
        })
      }),
      required: Object.freeze(["path"]),
      additionalProperties: false
    }),
    annotations: READ_ONLY_ANNOTATIONS
  }),
  Object.freeze({
    name: "nrea_verify",
    description:
      "Run the local NREA CLI verify (with --no-config) on a directory inside the allowed root. " +
      "Returns a bounded JSON summary of manifest, file-integrity, signature, trust, and " +
      "provenance checks. A verification failure (exit code 1) is a normal result, not a tool error.",
    inputSchema: Object.freeze({
      type: "object",
      properties: Object.freeze({
        path: Object.freeze({
          type: "string",
          description:
            "Directory to verify, relative to the allowed root or an absolute path inside it."
        }),
        public_key: Object.freeze({
          type: "string",
          description:
            "Optional public-key file inside the allowed root, passed to NREA --public-key."
        }),
        require_signature: Object.freeze({
          type: "boolean",
          description: "Require a valid signature (--require-signature)."
        }),
        provenance: Object.freeze({
          type: "boolean",
          description:
            "Require valid nrea-provenance.json (--provenance). Provenance details are returned when present."
        })
      }),
      required: Object.freeze(["path"]),
      additionalProperties: false
    }),
    annotations: READ_ONLY_ANNOTATIONS
  }),
  Object.freeze({
    name: "nrea_plan",
    description:
      "Run the local NREA CLI plan (with --no-config) from an existing scan report inside the " +
      "allowed root. Returns a bounded JSON summary of risk, actions, capabilities, limitations, " +
      "and next commands.",
    inputSchema: Object.freeze({
      type: "object",
      properties: Object.freeze({
        scan_report_path: Object.freeze({
          type: "string",
          description:
            "Existing NREA scan report JSON inside the allowed root, relative or absolute."
        }),
        policy: Object.freeze({
          type: "string",
          enum: PLAN_POLICIES,
          description: "Planning policy profile (optional; CLI default is standard)."
        }),
        platform: Object.freeze({
          type: "string",
          enum: PLAN_PLATFORMS,
          description: "Platform hint (optional; CLI default is auto)."
        })
      }),
      required: Object.freeze(["scan_report_path"]),
      additionalProperties: false
    }),
    annotations: READ_ONLY_ANNOTATIONS
  }),
  Object.freeze({
    name: "nrea_doctor",
    description:
      "Run the local NREA CLI doctor (with --no-config). Returns a bounded JSON summary of the " +
      "environment and optional external tool availability. No arguments are accepted.",
    inputSchema: Object.freeze({
      type: "object",
      properties: Object.freeze({}),
      additionalProperties: false
    }),
    annotations: READ_ONLY_ANNOTATIONS
  })
]);

const TOOLS_BY_NAME = new Map(TOOLS.map((tool) => [tool.name, tool]));

export class InvalidParamsError extends Error {
  constructor(message) {
    super(message);
    this.name = "InvalidParamsError";
    this.code = -32602;
  }
}

class ToolExecutionError extends Error {
  constructor(message, details) {
    super(message);
    this.name = "ToolExecutionError";
    this.details = details;
  }
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function normalizeStrictJson(value) {
  if (value instanceof JsonNumber) {
    const number = Number(value.raw);
    if (!Number.isFinite(number)) throw new Error("non-finite JSON number");
    return number;
  }
  if (Array.isArray(value)) return value.map((item) => normalizeStrictJson(item));
  if (value !== null && typeof value === "object") {
    const out = {};
    for (const [key, item] of Object.entries(value)) {
      Object.defineProperty(out, key, {
        value: normalizeStrictJson(item),
        enumerable: true,
        writable: true,
        configurable: true
      });
    }
    return out;
  }
  return value;
}

function parseJsonStrictNormalized(text) {
  return normalizeStrictJson(parseJsonStrict(Buffer.from(text, "utf8")));
}

function hasOwn(object, key) {
  return Object.prototype.hasOwnProperty.call(object, key);
}

function realpathSync(target) {
  if (typeof fs.realpathSync.native === "function") {
    return fs.realpathSync.native(target);
  }
  return fs.realpathSync(target);
}

function isExistingFile(target) {
  try {
    return fs.statSync(target).isFile();
  } catch {
    return false;
  }
}

function clampTimeout(value) {
  const numeric = Number(value);
  if (!Number.isFinite(numeric)) {
    return LIMITS.DEFAULT_TIMEOUT_MS;
  }
  return Math.min(
    LIMITS.MAX_TIMEOUT_MS,
    Math.max(LIMITS.MIN_TIMEOUT_MS, Math.trunc(numeric))
  );
}

export function parseTimeoutMs(raw, fallback = LIMITS.DEFAULT_TIMEOUT_MS) {
  if (raw === undefined || raw === null || String(raw).trim() === "") {
    return clampTimeout(fallback);
  }
  const numeric = Number(String(raw).trim());
  if (!Number.isFinite(numeric)) {
    return clampTimeout(fallback);
  }
  return clampTimeout(numeric);
}

function diagnostic(message) {
  try {
    process.stderr.write(`nrea-mcp: ${String(message).replace(/\s+/g, " ").slice(0, 500)}\n`);
  } catch {
    // Diagnostics must never affect protocol handling.
  }
}

function repoRootFromScript() {
  return path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
}

// ---------------------------------------------------------------------------
// Path confinement and CLI resolution
// ---------------------------------------------------------------------------

export function resolveAllowedRoot(options = {}) {
  const env = options.env ?? process.env;
  const configured =
    options.root !== undefined && options.root !== null
      ? options.root
      : env.NREA_MCP_ROOT !== undefined && env.NREA_MCP_ROOT !== ""
        ? env.NREA_MCP_ROOT
        : process.cwd();
  if (
    typeof configured !== "string" ||
    configured.length === 0 ||
    configured.includes("\0")
  ) {
    throw new ToolExecutionError("Allowed root is invalid.");
  }
  let rootReal;
  try {
    rootReal = realpathSync(configured);
  } catch {
    throw new ToolExecutionError(
      "Allowed root does not exist or is not accessible. Check NREA_MCP_ROOT."
    );
  }
  let stat;
  try {
    stat = fs.statSync(rootReal);
  } catch {
    throw new ToolExecutionError("Allowed root is not accessible.");
  }
  if (!stat.isDirectory()) {
    throw new ToolExecutionError("Allowed root is not a directory.");
  }
  return rootReal;
}

export function isPathInsideRoot(rootReal, candidateReal) {
  const relative = path.relative(rootReal, candidateReal);
  return (
    relative === "" ||
    (relative !== ".." &&
      !relative.startsWith(`..${path.sep}`) &&
      !path.isAbsolute(relative))
  );
}

/**
 * Resolve and realpath-check a path against the allowed root.
 * Returns the real absolute path. Throws ToolExecutionError for missing paths,
 * NUL bytes, paths outside the root, and symlink/junction escapes.
 */
export function validatePath(inputPath, options = {}) {
  if (typeof inputPath !== "string") {
    throw new ToolExecutionError("Path must be a string.");
  }
  if (inputPath.includes("\0")) {
    throw new ToolExecutionError("Path must not contain NUL bytes.");
  }
  if (inputPath.trim().length === 0) {
    throw new ToolExecutionError("Path must not be empty.");
  }
  if (inputPath.length > 4096) {
    throw new ToolExecutionError("Path is too long.");
  }

  const rootReal = options.rootReal ?? resolveAllowedRoot(options);
  const resolved = path.resolve(rootReal, inputPath);

  let targetReal;
  try {
    targetReal = realpathSync(resolved);
  } catch {
    throw new ToolExecutionError("Path does not exist or is not accessible.");
  }
  if (!isPathInsideRoot(rootReal, targetReal)) {
    throw new ToolExecutionError("Path is outside the allowed root.");
  }

  const kind = options.kind ?? "any";
  if (kind !== "any") {
    let stat;
    try {
      stat = fs.statSync(targetReal);
    } catch {
      throw new ToolExecutionError("Path is not accessible.");
    }
    if (kind === "directory" && !stat.isDirectory()) {
      throw new ToolExecutionError("Path must be a directory.");
    }
    if (kind === "file" && !stat.isFile()) {
      throw new ToolExecutionError("Path must be a regular file.");
    }
  }
  return targetReal;
}

/**
 * Resolve the NREA CLI. Order: NREA_BIN, target/release/nrea(.exe),
 * target/debug/nrea(.exe) relative to the repository root.
 * Node scripts (.js/.mjs/.cjs) are run with process.execPath (still shell:false).
 */
export function resolveCli(env = process.env) {
  let candidate;
  const configured = env.NREA_BIN;
  if (configured !== undefined && configured !== null && String(configured) !== "") {
    if (typeof configured !== "string" || configured.includes("\0")) {
      throw new ToolExecutionError("NREA_BIN is invalid.");
    }
    candidate = path.resolve(configured);
    if (
      !isExistingFile(candidate) &&
      process.platform === "win32" &&
      path.extname(candidate) === ""
    ) {
      candidate = `${candidate}.exe`;
    }
    if (!isExistingFile(candidate)) {
      throw new ToolExecutionError(
        "Configured NREA_BIN was not found or is not a file. Set NREA_BIN to the nrea executable or a Node CLI script."
      );
    }
  } else {
    const root = repoRootFromScript();
    const candidates =
      process.platform === "win32"
        ? [
            path.join(root, "target", "release", "nrea.exe"),
            path.join(root, "target", "release", "nrea"),
            path.join(root, "target", "debug", "nrea.exe"),
            path.join(root, "target", "debug", "nrea")
          ]
        : [
            path.join(root, "target", "release", "nrea"),
            path.join(root, "target", "release", "nrea.exe"),
            path.join(root, "target", "debug", "nrea"),
            path.join(root, "target", "debug", "nrea.exe")
          ];
    candidate = candidates.find(isExistingFile);
    if (!candidate) {
      throw new ToolExecutionError(
        "NREA CLI was not found in target/release or target/debug. Build it with \"cargo build --release -p nrea-cli\" or set NREA_BIN."
      );
    }
  }

  let binPath = candidate;
  try {
    binPath = realpathSync(candidate);
  } catch {
    binPath = candidate;
  }
  const extension = (path.extname(candidate) || path.extname(binPath)).toLowerCase();
  if (extension === ".js" || extension === ".mjs" || extension === ".cjs") {
    return {
      command: process.execPath,
      argsPrefix: [binPath],
      binPath,
      kind: "node-script"
    };
  }
  return { command: binPath, argsPrefix: [], binPath, kind: "native" };
}

// ---------------------------------------------------------------------------
// Bounded output helpers
// ---------------------------------------------------------------------------

function buildRedactions(tempDir, extraPaths = []) {
  const candidates = new Set();
  const add = (value) => {
    if (typeof value !== "string" || value.length === 0) {
      return;
    }
    // Never replace a filesystem root such as "/" or "C:\".
    if (value === path.parse(value).root) {
      return;
    }
    candidates.add(value);
    try {
      const resolved = realpathSync(value);
      if (resolved !== path.parse(resolved).root) {
        candidates.add(resolved);
      }
    } catch {
      // Path may not exist yet; the raw value is still redacted.
    }
  };
  add(tempDir);
  if (typeof tempDir === "string" && tempDir.length > 0) {
    const base = path.basename(tempDir);
    if (base && base !== "." && base !== path.sep) {
      candidates.add(base);
    }
  }
  for (const extra of extraPaths) {
    add(extra);
  }
  add(os.tmpdir());

  const variants = new Set();
  for (const value of candidates) {
    variants.add(value);
    if (process.platform === "win32") {
      variants.add(value.replaceAll("\\", "/"));
      variants.add(value.replaceAll("/", "\\"));
      // Raw stderr sometimes contains JSON-escaped paths (doubled backslashes).
      variants.add(value.replaceAll("\\", "\\\\"));
    }
  }
  return [...variants].filter(Boolean).sort((a, b) => b.length - a.length);
}

function redactString(value, redactions) {
  let text = String(value);
  for (const secret of redactions ?? []) {
    if (!secret) {
      continue;
    }
    if (text.includes(secret)) {
      text = text.split(secret).join("<temp>");
    }
  }
  return text;
}

function capString(value, maxLength = LIMITS.MAX_STRING, redactions = []) {
  if (value === undefined || value === null) {
    return "";
  }
  const text = redactString(
    typeof value === "string" ? value : String(value),
    redactions
  );
  if (maxLength <= 0) {
    return "";
  }
  if (text.length <= maxLength) {
    return text;
  }
  if (maxLength <= 3) {
    return text.slice(0, maxLength);
  }
  return `${text.slice(0, maxLength - 3)}...`;
}

function optionalString(value, maxLength, redactions) {
  if (value === undefined || value === null) {
    return undefined;
  }
  if (typeof value !== "string" && typeof value !== "number" && typeof value !== "boolean") {
    return undefined;
  }
  return capString(value, maxLength, redactions);
}

function stringArray(value, maxItems, maxString, redactions) {
  if (!Array.isArray(value)) {
    return [];
  }
  const result = [];
  for (const item of value) {
    if (result.length >= maxItems) {
      break;
    }
    if (typeof item === "string" || typeof item === "number" || typeof item === "boolean") {
      result.push(capString(item, maxString, redactions));
    }
  }
  return result;
}

function safeCount(value) {
  return typeof value === "number" && Number.isFinite(value) && value >= 0
    ? Math.trunc(value)
    : 0;
}

function optionalBoolean(value) {
  return typeof value === "boolean" ? value : null;
}

function summarizeToolInfo(tool, redactions) {
  const source = isPlainObject(tool) ? tool : {};
  return {
    name: capString(source.name ?? "", 80, redactions),
    version: capString(source.version ?? "", 80, redactions)
  };
}

function normalizeRedactions(options) {
  if (Array.isArray(options.redactions)) {
    return options.redactions.filter((item) => typeof item === "string" && item.length > 0);
  }
  return [];
}

function severityCountsFromReport(summary, findings) {
  const source = isPlainObject(summary) ? summary : {};
  const counts = {
    critical: safeCount(source.critical),
    high: safeCount(source.high),
    medium: safeCount(source.medium),
    low: safeCount(source.low),
    info: safeCount(source.info),
    total: 0
  };
  if (typeof source.total === "number" && Number.isFinite(source.total) && source.total >= 0) {
    counts.total = Math.trunc(source.total);
  } else {
    const computed = findings.filter(
      (finding) => isPlainObject(finding) && typeof finding.severity === "string"
    );
    const derived = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0
    };
    for (const finding of computed) {
      const severity = finding.severity.toLowerCase();
      if (hasOwn(derived, severity)) {
        derived[severity] += 1;
      }
    }
    if (
      counts.critical === 0 &&
      counts.high === 0 &&
      counts.medium === 0 &&
      counts.low === 0 &&
      counts.info === 0
    ) {
      Object.assign(counts, derived);
    }
    counts.total = counts.critical + counts.high + counts.medium + counts.low + counts.info;
  }
  return counts;
}

// ---------------------------------------------------------------------------
// Report summarizers (exported for tests and reuse)
// ---------------------------------------------------------------------------

export function summarizeScanReport(report, options = {}) {
  if (!isPlainObject(report)) {
    throw new TypeError("scan report must be a JSON object");
  }
  if (typeof options === "number") {
    options = { maxFindings: options };
  } else if (!isPlainObject(options)) {
    options = {};
  }
  const redactions = normalizeRedactions(options);
  const requestedMax = Number.isInteger(options.maxFindings)
    ? options.maxFindings
    : Number.isInteger(options.max_findings)
      ? options.max_findings
      : LIMITS.DEFAULT_FINDINGS;
  const maxFindings = Math.min(
    LIMITS.MAX_FINDINGS,
    Math.max(1, Math.trunc(requestedMax))
  );

  const rawFindings = Array.isArray(report.findings) ? report.findings : [];
  const severity = severityCountsFromReport(report.summary, rawFindings);
  const findings = [];
  for (const raw of rawFindings) {
    if (findings.length >= maxFindings) {
      break;
    }
    if (!isPlainObject(raw)) {
      continue;
    }
    const item = {
      rule_id: capString(raw.rule_id ?? raw.ruleId ?? "", 160, redactions),
      severity: capString(raw.severity ?? "", 32, redactions),
      path: capString(raw.path ?? "", LIMITS.MAX_PATH, redactions),
      category: capString(raw.category ?? "", 160, redactions)
    };
    const title = optionalString(raw.title, LIMITS.MAX_TITLE, redactions);
    if (title !== undefined) {
      item.title = title;
    }
    const messageSource = raw.message !== undefined ? raw.message : raw.title;
    const message = optionalString(messageSource, LIMITS.MAX_STRING, redactions);
    if (message !== undefined) {
      item.message = message;
    }
    findings.push(item);
  }

  const completenessRaw = isPlainObject(report.completeness) ? report.completeness : {};
  const complete =
    typeof completenessRaw.complete === "boolean"
      ? completenessRaw.complete
      : typeof report.complete === "boolean"
        ? report.complete
        : false;

  const skippedRaw = Array.isArray(completenessRaw.skipped)
    ? completenessRaw.skipped
    : [];
  const skipped = [];
  for (const raw of skippedRaw) {
    if (skipped.length >= LIMITS.MAX_LIST) {
      break;
    }
    if (!isPlainObject(raw)) {
      continue;
    }
    skipped.push({
      path: capString(raw.path ?? "", LIMITS.MAX_PATH, redactions),
      reason: capString(raw.reason ?? "", LIMITS.MAX_DETAIL, redactions)
    });
  }

  const notes = stringArray(
    completenessRaw.notes ?? report.notes,
    LIMITS.MAX_LIST,
    LIMITS.MAX_STRING,
    redactions
  );
  const limitations = stringArray(
    report.limitations,
    LIMITS.MAX_LIST,
    LIMITS.MAX_STRING,
    redactions
  );

  const findingsTruncated =
    findings.length < rawFindings.length || severity.total > findings.length;

  return {
    schema_version: capString(report.schema_version ?? "", 80, redactions),
    tool: summarizeToolInfo(report.tool, redactions),
    root_label: capString(report.root_label ?? "", LIMITS.MAX_TITLE, redactions),
    profile: capString(report.profile ?? "", 80, redactions),
    policy_name: capString(report.policy_name ?? "", 160, redactions),
    files_scanned: safeCount(report.files_scanned),
    directories_scanned: safeCount(report.directories_scanned),
    total_bytes: safeCount(report.total_bytes),
    complete,
    completeness: {
      complete,
      skipped,
      notes
    },
    findings_by_severity: severity,
    findings_total: severity.total,
    findings_returned: findings.length,
    findings_truncated: findingsTruncated,
    findings,
    limitations,
    notes,
    gate_failed: options.gateFailed === true
  };
}

export function summarizeVerifyReport(report, provenance = null, options = {}) {
  if (!isPlainObject(report)) {
    throw new TypeError("verification report must be a JSON object");
  }
  const redactions = normalizeRedactions(options);
  const rawIssues = Array.isArray(report.issues) ? report.issues : [];
  const issues = [];
  for (const raw of rawIssues) {
    if (issues.length >= LIMITS.MAX_ISSUES) {
      break;
    }
    if (!isPlainObject(raw)) {
      continue;
    }
    issues.push({
      kind: capString(raw.kind ?? "", 80, redactions),
      path: capString(raw.path ?? "", LIMITS.MAX_PATH, redactions),
      detail: capString(raw.detail ?? "", LIMITS.MAX_DETAIL, redactions)
    });
  }

  const summary = {
    schema_version: capString(report.schema_version ?? "", 80, redactions),
    tool: summarizeToolInfo(report.tool, redactions),
    root_label: capString(report.root_label ?? "", LIMITS.MAX_TITLE, redactions),
    ok: report.ok === true,
    manifest_present: report.manifest_present === true,
    manifest_ok: report.manifest_ok === true,
    signature_present: report.signature_present === true,
    signature_ok: optionalBoolean(report.signature_ok),
    signature_trusted: optionalBoolean(report.signature_trusted),
    files_expected: safeCount(report.files_expected),
    files_verified: safeCount(report.files_verified),
    files_missing: safeCount(report.files_missing),
    files_modified: safeCount(report.files_modified),
    files_unexpected: safeCount(report.files_unexpected),
    issues_total: rawIssues.length,
    issues_returned: issues.length,
    issues_truncated: rawIssues.length > issues.length,
    issues,
    notes: stringArray(report.notes, LIMITS.MAX_LIST, LIMITS.MAX_STRING, redactions),
    gate_failed: options.gateFailed === true
  };

  if (isPlainObject(provenance)) {
    const provenanceSummary = {
      present: provenance.present === true,
      valid: provenance.valid === true,
      signature_valid: optionalBoolean(provenance.signature_valid),
      signature_trusted: optionalBoolean(provenance.signature_trusted),
      subject_digest_matches_manifest:
        provenance.subject_digest_matches_manifest === true,
      issues: stringArray(
        provenance.issues,
        LIMITS.MAX_LIST,
        LIMITS.MAX_STRING,
        redactions
      ),
      notes: stringArray(
        provenance.notes,
        LIMITS.MAX_LIST,
        LIMITS.MAX_STRING,
        redactions
      )
    };
    summary.provenance = provenanceSummary;
    summary.provenance_present = provenanceSummary.present;
    summary.provenance_valid = provenanceSummary.valid;
  }

  return summary;
}

export function summarizePlanReport(report, options = {}) {
  if (!isPlainObject(report)) {
    throw new TypeError("plan report must be a JSON object");
  }
  const redactions = normalizeRedactions(options);
  const summaryRaw = isPlainObject(report.summary) ? report.summary : {};
  const sourceRaw = isPlainObject(report.source) ? report.source : {};
  const policyRaw = isPlainObject(report.policy) ? report.policy : {};
  const platformRaw = isPlainObject(report.platform) ? report.platform : {};
  const severityRaw = isPlainObject(summaryRaw.findings_by_severity)
    ? summaryRaw.findings_by_severity
    : {};
  const priorityRaw = isPlainObject(summaryRaw.actions_by_priority)
    ? summaryRaw.actions_by_priority
    : {};

  const findingsByRule = [];
  if (Array.isArray(summaryRaw.findings_by_rule)) {
    for (const raw of summaryRaw.findings_by_rule) {
      if (findingsByRule.length >= LIMITS.MAX_ARRAY) {
        break;
      }
      if (!isPlainObject(raw)) {
        continue;
      }
      findingsByRule.push({
        rule_id: capString(raw.rule_id ?? "", 160, redactions),
        count: safeCount(raw.count)
      });
    }
  }

  const actionsByCategory = [];
  if (Array.isArray(summaryRaw.actions_by_category)) {
    for (const raw of summaryRaw.actions_by_category) {
      if (actionsByCategory.length >= LIMITS.MAX_ARRAY) {
        break;
      }
      if (!isPlainObject(raw)) {
        continue;
      }
      actionsByCategory.push({
        category: capString(raw.category ?? "", 120, redactions),
        count: safeCount(raw.count)
      });
    }
  }

  const rawActions = Array.isArray(report.actions) ? report.actions : [];
  const actions = [];
  for (const raw of rawActions) {
    if (actions.length >= LIMITS.MAX_ACTIONS) {
      break;
    }
    if (!isPlainObject(raw)) {
      continue;
    }
    const action = {
      id: capString(raw.id ?? "", 160, redactions),
      priority: capString(raw.priority ?? "", 16, redactions),
      category: capString(raw.category ?? "", 120, redactions),
      title: capString(raw.title ?? "", LIMITS.MAX_TITLE, redactions),
      targets: stringArray(raw.targets, LIMITS.MAX_LIST, LIMITS.MAX_PATH, redactions),
      rule_ids: stringArray(raw.rule_ids, LIMITS.MAX_LIST, 160, redactions),
      rationale: capString(raw.rationale ?? "", LIMITS.MAX_STRING, redactions),
      reversible: raw.reversible === true,
      automated_by_nrea: raw.automated_by_nrea === true
    };
    const command = optionalString(raw.command, LIMITS.MAX_STRING, redactions);
    if (command !== undefined) {
      action.command = command;
    }
    const snippet = optionalString(raw.snippet, LIMITS.MAX_STRING, redactions);
    if (snippet !== undefined) {
      action.snippet = snippet;
    }
    actions.push(action);
  }

  const rawCapabilities = Array.isArray(report.capabilities) ? report.capabilities : [];
  const capabilities = [];
  for (const raw of rawCapabilities) {
    if (capabilities.length >= LIMITS.MAX_CAPABILITIES) {
      break;
    }
    if (!isPlainObject(raw)) {
      continue;
    }
    capabilities.push({
      id: capString(raw.id ?? "", 160, redactions),
      name: capString(raw.name ?? "", LIMITS.MAX_TITLE, redactions),
      status: capString(raw.status ?? "", 80, redactions),
      detail: capString(raw.detail ?? "", LIMITS.MAX_DETAIL, redactions)
    });
  }

  return {
    schema_version: capString(report.schema_version ?? "", 80, redactions),
    plan_id: capString(report.plan_id ?? "", 128, redactions),
    planner: summarizeToolInfo(report.planner, redactions),
    source: {
      root_label: capString(sourceRaw.root_label ?? "", LIMITS.MAX_TITLE, redactions),
      report_schema_version: capString(
        sourceRaw.report_schema_version ?? "",
        80,
        redactions
      ),
      report_profile: capString(sourceRaw.report_profile ?? "", 80, redactions),
      report_generated_utc: capString(
        sourceRaw.report_generated_utc ?? "",
        80,
        redactions
      )
    },
    policy: {
      profile: capString(policyRaw.profile ?? "", 80, redactions),
      description: capString(policyRaw.description ?? "", LIMITS.MAX_STRING, redactions)
    },
    platform: {
      selected: capString(platformRaw.selected ?? "", 80, redactions),
      detected: capString(platformRaw.detected ?? "", 80, redactions),
      source: capString(platformRaw.source ?? "", 40, redactions),
      signals: stringArray(
        platformRaw.signals,
        LIMITS.MAX_LIST,
        LIMITS.MAX_STRING,
        redactions
      )
    },
    summary: {
      risk_level: capString(summaryRaw.risk_level ?? "", 40, redactions),
      findings_total: safeCount(summaryRaw.findings_total),
      findings_by_severity: {
        critical: safeCount(severityRaw.critical),
        high: safeCount(severityRaw.high),
        medium: safeCount(severityRaw.medium),
        low: safeCount(severityRaw.low),
        info: safeCount(severityRaw.info),
        total: safeCount(severityRaw.total)
      },
      findings_by_rule: findingsByRule,
      actions_total: safeCount(summaryRaw.actions_total),
      actions_by_priority: {
        P0: safeCount(priorityRaw.P0),
        P1: safeCount(priorityRaw.P1),
        P2: safeCount(priorityRaw.P2),
        P3: safeCount(priorityRaw.P3)
      },
      actions_by_category: actionsByCategory,
      automated_actions: safeCount(summaryRaw.automated_actions)
    },
    actions_total: rawActions.length,
    actions_returned: actions.length,
    actions_truncated: rawActions.length > actions.length,
    actions,
    capabilities_total: rawCapabilities.length,
    capabilities_returned: capabilities.length,
    capabilities_truncated: rawCapabilities.length > capabilities.length,
    capabilities,
    limitations: stringArray(
      report.limitations,
      LIMITS.MAX_LIST,
      LIMITS.MAX_STRING,
      redactions
    ),
    next_commands: stringArray(
      report.next_commands,
      LIMITS.MAX_LIST,
      LIMITS.MAX_STRING,
      redactions
    )
  };
}

export function summarizeDoctorReport(report, options = {}) {
  if (!isPlainObject(report)) {
    throw new TypeError("doctor report must be a JSON object");
  }
  const redactions = normalizeRedactions(options);
  const rawTools = Array.isArray(report.tools) ? report.tools : [];
  const tools = [];
  let toolsFound = 0;
  for (const raw of rawTools) {
    if (!isPlainObject(raw)) {
      continue;
    }
    if (raw.found === true) {
      toolsFound += 1;
    }
    if (tools.length >= LIMITS.MAX_TOOLS) {
      continue;
    }
    const item = {
      name: capString(raw.name ?? "", 80, redactions),
      found: raw.found === true,
      detail: capString(raw.detail ?? "", LIMITS.MAX_DETAIL, redactions)
    };
    const version = optionalString(raw.version, 160, redactions);
    if (version !== undefined && version.length > 0) {
      item.version = version;
    }
    const toolPath = optionalString(raw.path, LIMITS.MAX_PATH, redactions);
    if (toolPath !== undefined && toolPath.length > 0) {
      item.path = toolPath;
    }
    tools.push(item);
  }

  return {
    schema_version: capString(report.schema_version ?? "", 80, redactions),
    tool: summarizeToolInfo(report.tool, redactions),
    os: capString(report.os ?? "", 40, redactions),
    arch: capString(report.arch ?? "", 40, redactions),
    tools_total: rawTools.length,
    tools_found: toolsFound,
    tools_returned: tools.length,
    tools_truncated: rawTools.length > tools.length,
    tools,
    notes: stringArray(report.notes, LIMITS.MAX_LIST, LIMITS.MAX_STRING, redactions)
  };
}

// ---------------------------------------------------------------------------
// Tool execution
// ---------------------------------------------------------------------------

function validateEnum(value, allowed, label) {
  if (typeof value !== "string" || !allowed.includes(value)) {
    throw new InvalidParamsError(
      `Invalid params: ${label} must be one of ${allowed.join(", ")}.`
    );
  }
  return value;
}

function requirePathArgument(args, key) {
  if (!hasOwn(args, key)) {
    throw new InvalidParamsError(`Invalid params: ${key} is required.`);
  }
  if (typeof args[key] !== "string") {
    throw new InvalidParamsError(`Invalid params: ${key} must be a string.`);
  }
  return args[key];
}

function optionalBooleanArgument(args, key) {
  if (!hasOwn(args, key) || args[key] === undefined) {
    return undefined;
  }
  if (typeof args[key] !== "boolean") {
    throw new InvalidParamsError(`Invalid params: ${key} must be a boolean.`);
  }
  return args[key];
}

function assertAllowedKeys(args, allowedKeys) {
  for (const key of Object.keys(args)) {
    if (!allowedKeys.includes(key)) {
      throw new InvalidParamsError(`Invalid params: unknown argument "${capString(key, 80)}".`);
    }
  }
}

function validateToolArguments(name, rawArgs) {
  if (rawArgs === undefined) {
    rawArgs = {};
  }
  if (!isPlainObject(rawArgs)) {
    throw new InvalidParamsError("Invalid params: arguments must be an object.");
  }
  const args = rawArgs;

  if (name === "nrea_scan") {
    assertAllowedKeys(args, ["path", "profile", "fail_on", "max_findings"]);
    const result = { path: requirePathArgument(args, "path") };
    if (hasOwn(args, "profile") && args.profile !== undefined) {
      result.profile = validateEnum(args.profile, SCAN_PROFILES, "profile");
    }
    if (hasOwn(args, "fail_on") && args.fail_on !== undefined) {
      result.fail_on = validateEnum(args.fail_on, FAIL_ON_VALUES, "fail_on");
    }
    if (hasOwn(args, "max_findings") && args.max_findings !== undefined) {
      const value = args.max_findings;
      if (
        typeof value !== "number" ||
        !Number.isInteger(value) ||
        value < 1 ||
        value > LIMITS.MAX_FINDINGS
      ) {
        throw new InvalidParamsError(
          `Invalid params: max_findings must be an integer from 1 to ${LIMITS.MAX_FINDINGS}.`
        );
      }
      result.max_findings = value;
    } else {
      result.max_findings = LIMITS.DEFAULT_FINDINGS;
    }
    return result;
  }

  if (name === "nrea_verify") {
    assertAllowedKeys(args, ["path", "public_key", "require_signature", "provenance"]);
    const result = { path: requirePathArgument(args, "path") };
    if (hasOwn(args, "public_key") && args.public_key !== undefined) {
      if (typeof args.public_key !== "string") {
        throw new InvalidParamsError("Invalid params: public_key must be a string.");
      }
      result.public_key = args.public_key;
    }
    const requireSignature = optionalBooleanArgument(args, "require_signature");
    if (requireSignature !== undefined) {
      result.require_signature = requireSignature;
    }
    const provenance = optionalBooleanArgument(args, "provenance");
    if (provenance !== undefined) {
      result.provenance = provenance;
    }
    return result;
  }

  if (name === "nrea_plan") {
    assertAllowedKeys(args, ["scan_report_path", "policy", "platform"]);
    const result = {
      scan_report_path: requirePathArgument(args, "scan_report_path")
    };
    if (hasOwn(args, "policy") && args.policy !== undefined) {
      result.policy = validateEnum(args.policy, PLAN_POLICIES, "policy");
    }
    if (hasOwn(args, "platform") && args.platform !== undefined) {
      result.platform = validateEnum(args.platform, PLAN_PLATFORMS, "platform");
    } else {
      result.platform = "auto";
    }
    return result;
  }

  if (name === "nrea_doctor") {
    assertAllowedKeys(args, []);
    return {};
  }

  throw new InvalidParamsError(`Unknown tool: ${capString(name, 80)}`);
}

function createTempDir() {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "nrea-mcp-"));
  try {
    fs.chmodSync(tempDir, 0o700);
  } catch {
    // Best effort; Windows does not use POSIX mode bits.
  }
  return tempDir;
}

function cleanupTempDir(tempDir) {
  if (!tempDir) {
    return;
  }
  try {
    fs.rmSync(tempDir, { recursive: true, force: true, maxRetries: 3, retryDelay: 25 });
  } catch {
    // Best effort cleanup; never leak the path in a response.
  }
}

function readJsonFile(filePath, redactions, label, optional = false) {
  let stat;
  try {
    stat = fs.statSync(filePath);
  } catch {
    if (optional) {
      return null;
    }
    throw new ToolExecutionError(`NREA CLI did not produce a ${label} report.`);
  }
  if (!stat.isFile()) {
    throw new ToolExecutionError(`NREA CLI ${label} report is not a regular file.`);
  }
  if (stat.size > LIMITS.MAX_REPORT_BYTES) {
    throw new ToolExecutionError(`NREA CLI ${label} report exceeded the size limit.`);
  }
  let text;
  try {
    text = fs.readFileSync(filePath, "utf8");
  } catch {
    throw new ToolExecutionError(`NREA CLI ${label} report could not be read.`);
  }
  let parsed;
  try {
    parsed = parseJsonStrictNormalized(text);
  } catch {
    throw new ToolExecutionError(`NREA CLI produced an invalid ${label} report.`);
  }
  if (!isPlainObject(parsed)) {
    throw new ToolExecutionError(`NREA CLI produced an invalid ${label} report.`);
  }
  return parsed;
}

function sanitizeCliDetail(text, redactions) {
  if (typeof text !== "string") {
    return "";
  }
  return capString(
    redactString(text, redactions).replace(/\s+/g, " ").trim(),
    LIMITS.MAX_STDERR,
    []
  );
}

function runNreaCli(cli, cliArgs, runtime, redactions) {
  const result = spawnSync(cli.command, [...cli.argsPrefix, ...cliArgs], {
    shell: false,
    cwd: runtime.rootReal,
    env: runtime.env,
    timeout: runtime.timeoutMs,
    maxBuffer: LIMITS.MAX_BUFFER,
    windowsHide: true,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"]
  });

  if (result.error) {
    const code = result.error.code;
    if (code === "ETIMEDOUT") {
      throw new ToolExecutionError(
        `NREA CLI timed out after ${runtime.timeoutMs} ms.`
      );
    }
    if (code === "ENOBUFS") {
      throw new ToolExecutionError(
        "NREA CLI output exceeded the 16 MiB buffer limit."
      );
    }
    throw new ToolExecutionError("Failed to start the NREA CLI.", sanitizeCliDetail(result.error.message, redactions));
  }

  if (result.status === null) {
    const details = sanitizeCliDetail(result.stderr, redactions);
    const suffix = result.signal ? ` (signal ${String(result.signal).slice(0, 40)})` : "";
    throw new ToolExecutionError(`NREA CLI terminated unexpectedly${suffix}.`, details || undefined);
  }

  return result;
}

function ensureSuccessOrGate(result, allowGate, redactions) {
  if (result.status === 0) {
    return;
  }
  if (result.status === 1 && allowGate) {
    return;
  }
  const details = sanitizeCliDetail(result.stderr, redactions);
  throw new ToolExecutionError(
    `NREA CLI failed with exit code ${result.status}.`,
    details || undefined
  );
}

function getRuntime(options = {}) {
  const env = options.env ?? process.env;
  const rootReal = resolveAllowedRoot({
    root: options.root,
    env
  });
  const timeoutMs =
    options.timeoutMs !== undefined
      ? clampTimeout(options.timeoutMs)
      : parseTimeoutMs(env.NREA_MCP_TIMEOUT_MS);
  let cli;
  if (options.cli && typeof options.cli === "object" && options.cli.command) {
    cli = options.cli;
  } else if (typeof options.bin === "string" && options.bin.length > 0) {
    cli = resolveCli({ ...env, NREA_BIN: options.bin });
  } else {
    cli = resolveCli(env);
  }
  return { env, rootReal, timeoutMs, cli };
}

async function executeTool(name, args, options = {}) {
  let redactions = buildRedactions(null);
  let tempDir = null;
  try {
    const runtime = getRuntime(options);

    if (name === "nrea_scan") {
      const targetReal = validatePath(args.path, {
        rootReal: runtime.rootReal,
        kind: "directory"
      });
      tempDir = createTempDir();
      const reportPath = path.join(tempDir, "scan-report.json");
      redactions = buildRedactions(tempDir, [reportPath]);
      const cliArgs = ["--no-config", "scan", targetReal, "--json", reportPath];
      if (args.profile !== undefined) {
        cliArgs.push("--profile", args.profile);
      }
      if (args.fail_on !== undefined) {
        cliArgs.push("--fail-on", args.fail_on);
      }
      const result = runNreaCli(runtime.cli, cliArgs, runtime, redactions);
      ensureSuccessOrGate(result, true, redactions);
      const report = readJsonFile(reportPath, redactions, "scan");
      const summary = summarizeScanReport(report, {
        maxFindings: args.max_findings,
        redactions,
        gateFailed: result.status === 1
      });
      return { summary, isError: false };
    }

    if (name === "nrea_verify") {
      const targetReal = validatePath(args.path, {
        rootReal: runtime.rootReal,
        kind: "directory"
      });
      let publicKeyReal;
      if (args.public_key !== undefined) {
        publicKeyReal = validatePath(args.public_key, {
          rootReal: runtime.rootReal,
          kind: "file"
        });
      }
      tempDir = createTempDir();
      const reportPath = path.join(tempDir, "verify-report.json");
      const provenancePath = path.join(tempDir, "provenance-report.json");
      redactions = buildRedactions(tempDir, [reportPath, provenancePath]);
      const cliArgs = [
        "--no-config",
        "verify",
        targetReal,
        "--json",
        reportPath,
        "--provenance-json",
        provenancePath
      ];
      if (publicKeyReal !== undefined) {
        cliArgs.push("--public-key", publicKeyReal);
      }
      if (args.require_signature === true) {
        cliArgs.push("--require-signature");
      }
      if (args.provenance === true) {
        cliArgs.push("--provenance");
      }
      const result = runNreaCli(runtime.cli, cliArgs, runtime, redactions);
      ensureSuccessOrGate(result, true, redactions);
      const report = readJsonFile(reportPath, redactions, "verification");
      const provenance = readJsonFile(provenancePath, redactions, "provenance", true);
      const summary = summarizeVerifyReport(report, provenance, {
        redactions,
        gateFailed: result.status === 1
      });
      return { summary, isError: false };
    }

    if (name === "nrea_plan") {
      const reportReal = validatePath(args.scan_report_path, {
        rootReal: runtime.rootReal,
        kind: "file"
      });
      tempDir = createTempDir();
      const planPath = path.join(tempDir, "plan-report.json");
      redactions = buildRedactions(tempDir, [planPath]);
      const cliArgs = [
        "--no-config",
        "plan",
        reportReal,
        "--platform",
        args.platform ?? "auto",
        "--json",
        planPath
      ];
      if (args.policy !== undefined) {
        cliArgs.push("--policy", args.policy);
      }
      const result = runNreaCli(runtime.cli, cliArgs, runtime, redactions);
      ensureSuccessOrGate(result, false, redactions);
      const report = readJsonFile(planPath, redactions, "plan");
      const summary = summarizePlanReport(report, { redactions });
      return { summary, isError: false };
    }

    if (name === "nrea_doctor") {
      tempDir = createTempDir();
      const reportPath = path.join(tempDir, "doctor-report.json");
      redactions = buildRedactions(tempDir, [reportPath]);
      const cliArgs = ["--no-config", "doctor", "--json", reportPath];
      const result = runNreaCli(runtime.cli, cliArgs, runtime, redactions);
      ensureSuccessOrGate(result, false, redactions);
      const report = readJsonFile(reportPath, redactions, "doctor");
      const summary = summarizeDoctorReport(report, { redactions });
      return { summary, isError: false };
    }

    throw new ToolExecutionError("Unknown tool.");
  } catch (error) {
    const message =
      error instanceof Error && error.message
        ? capString(redactString(error.message, redactions), LIMITS.MAX_ERROR, [])
        : "NREA tool failed.";
    const summary = { error: message };
    if (
      error instanceof ToolExecutionError &&
      typeof error.details === "string" &&
      error.details.length > 0
    ) {
      summary.details = capString(
        redactString(error.details, redactions),
        LIMITS.MAX_STDERR,
        []
      );
    }
    return { summary, isError: true };
  } finally {
    cleanupTempDir(tempDir);
  }
}

function makeToolResult(summary, isError) {
  return {
    content: [{ type: "text", text: JSON.stringify(summary) }],
    structuredContent: summary,
    isError: Boolean(isError)
  };
}

/**
 * Call an NREA tool. Accepts either (name, args, options) or an MCP-style
 * ({ name, arguments }, options). Argument/schema errors throw
 * InvalidParamsError (JSON-RPC -32602); execution errors return isError:true.
 */
export async function callTool(nameOrCall, args, options = {}) {
  let name;
  let rawArgs;
  let toolOptions;
  if (isPlainObject(nameOrCall)) {
    name = nameOrCall.name;
    rawArgs = nameOrCall.arguments;
    // Object form: callTool({ name, arguments }, options).
    if (args === undefined) {
      toolOptions = isPlainObject(options) ? options : {};
    } else if (isPlainObject(args)) {
      toolOptions = args;
    } else {
      throw new InvalidParamsError("Invalid params: options must be an object.");
    }
  } else {
    name = nameOrCall;
    rawArgs = args === undefined ? {} : args;
    toolOptions = isPlainObject(options) ? options : {};
  }
  if (typeof name !== "string" || name.length === 0) {
    throw new InvalidParamsError("Invalid params: tool name must be a non-empty string.");
  }
  if (!TOOLS_BY_NAME.has(name)) {
    throw new InvalidParamsError(`Unknown tool: ${capString(name, 80)}`);
  }
  const normalizedArgs = validateToolArguments(name, rawArgs);
  const execution = await executeTool(name, normalizedArgs, toolOptions);
  return makeToolResult(execution.summary, execution.isError);
}

// ---------------------------------------------------------------------------
// JSON-RPC 2.0 / MCP protocol
// ---------------------------------------------------------------------------

function errorResponse(id, code, message, data) {
  const error = {
    code,
    message: capString(message ?? "Error", LIMITS.MAX_ERROR, [])
  };
  if (data !== undefined) {
    error.data = data;
  }
  return { jsonrpc: "2.0", id, error };
}

function resultResponse(id, result) {
  return { jsonrpc: "2.0", id, result };
}

function validRequestId(id) {
  return typeof id === "string" || typeof id === "number" || id === null;
}

export function createMcpServer(options = {}) {
  const serverOptions = { ...options };

  async function handleMessage(message) {
    if (!isPlainObject(message)) {
      return errorResponse(null, -32600, "Invalid Request");
    }

    const hasId = hasOwn(message, "id");
    const rawId = hasId ? message.id : null;
    if (hasId && !validRequestId(rawId)) {
      return errorResponse(null, -32600, "Invalid Request");
    }
    const responseId = hasId ? rawId : null;
    const isNotification = !hasId;

    if (message.jsonrpc !== "2.0") {
      return errorResponse(isNotification ? null : responseId, -32600, "Invalid Request");
    }
    if (typeof message.method !== "string" || message.method.length === 0) {
      return errorResponse(isNotification ? null : responseId, -32600, "Invalid Request");
    }

    const method = message.method;
    const params = message.params;

    // JSON-RPC notifications (including notifications/initialized) never get a reply.
    if (isNotification) {
      return null;
    }
    if (method.startsWith("notifications/")) {
      return errorResponse(responseId, -32601, `Method not found: ${capString(method, 80)}`);
    }

    if (method === "initialize") {
      if (params !== undefined && !isPlainObject(params)) {
        return errorResponse(responseId, -32602, "Invalid params: params must be an object.");
      }
      const requested =
        isPlainObject(params) && typeof params.protocolVersion === "string"
          ? params.protocolVersion
          : undefined;
      const protocolVersion = PROTOCOL_VERSIONS.includes(requested)
        ? requested
        : DEFAULT_PROTOCOL_VERSION;
      return resultResponse(responseId, {
        protocolVersion,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: SERVER_NAME, version: SERVER_VERSION },
        instructions:
          "Local read-only NREA tools: scan, verify, plan, and doctor. Paths are confined to NREA_MCP_ROOT. " +
          "No protect/write tools are exposed. NREA does not promise absolute protection."
      });
    }

    if (method === "ping") {
      if (params !== undefined && !isPlainObject(params)) {
        return errorResponse(responseId, -32602, "Invalid params: params must be an object.");
      }
      return resultResponse(responseId, {});
    }

    if (method === "tools/list") {
      if (params !== undefined && !isPlainObject(params)) {
        return errorResponse(responseId, -32602, "Invalid params: params must be an object.");
      }
      return resultResponse(responseId, { tools: TOOLS });
    }

    if (method === "tools/call") {
      if (!isPlainObject(params)) {
        return errorResponse(responseId, -32602, "Invalid params: params must be an object.");
      }
      if (typeof params.name !== "string" || params.name.length === 0) {
        return errorResponse(
          responseId,
          -32602,
          "Invalid params: params.name must be a non-empty string."
        );
      }
      if (params.arguments !== undefined && !isPlainObject(params.arguments)) {
        return errorResponse(
          responseId,
          -32602,
          "Invalid params: params.arguments must be an object."
        );
      }
      try {
        const result = await callTool(
          { name: params.name, arguments: params.arguments ?? {} },
          serverOptions
        );
        return resultResponse(responseId, result);
      } catch (error) {
        if (error instanceof InvalidParamsError || error?.code === -32602) {
          return errorResponse(responseId, -32602, error.message);
        }
        diagnostic("internal tool error");
        return errorResponse(responseId, -32603, "Internal error");
      }
    }

    return errorResponse(responseId, -32601, `Method not found: ${capString(method, 80)}`);
  }

  async function handleLine(line) {
    if (typeof line !== "string") {
      return null;
    }
    if (line.length > MAX_MESSAGE_CHARS) {
      return errorResponse(null, -32600, "Invalid Request: message too large");
    }
    if (line.charCodeAt(0) === 0xfeff) {
      return errorResponse(null, -32700, "Parse error");
    }
    const trimmed = line.trim();
    if (trimmed.length === 0) {
      return null;
    }
    let parsed;
    try {
      parsed = parseJsonStrictNormalized(trimmed);
    } catch {
      return errorResponse(null, -32700, "Parse error");
    }
    if (Array.isArray(parsed)) {
      return errorResponse(null, -32600, "Invalid Request");
    }
    return handleMessage(parsed);
  }

  return {
    handleMessage,
    handleLine,
    callTool: (nameOrCall, args, callOptions = {}) => {
      const merged = { ...serverOptions, ...callOptions };
      if (isPlainObject(nameOrCall)) {
        return callTool(
          { name: nameOrCall.name, arguments: nameOrCall.arguments },
          merged
        );
      }
      return callTool(nameOrCall, args, merged);
    },
    options: serverOptions
  };
}

export async function handleMessage(message, options = {}) {
  return createMcpServer(options).handleMessage(message);
}

export function startMcpServer(options = {}) {
  const server = createMcpServer(options);
  const input = options.input ?? process.stdin;
  const output = options.output ?? process.stdout;
  const decoder = new StringDecoder("utf8");

  let chain = Promise.resolve();
  let outputBroken = false;
  let queued = 0;
  let pausedInput = false;
  let buffer = "";
  let discardingOversize = false;
  let finished = false;
  const maxQueued = 64;

  const writeResponse = (response) => {
    if (!response || outputBroken) {
      return;
    }
    try {
      output.write(`${JSON.stringify(response)}\n`);
    } catch (error) {
      if (error?.code === "EPIPE") {
        outputBroken = true;
      } else {
        diagnostic("failed to write response");
      }
    }
  };

  const enqueue = (task) => {
    if (queued >= maxQueued && !pausedInput && typeof input.pause === "function") {
      input.pause();
      pausedInput = true;
    }
    queued += 1;
    chain = chain
      .then(async () => {
        if (outputBroken) {
          return;
        }
        try {
          const response = await task();
          writeResponse(response);
        } catch {
          diagnostic("failed to handle protocol message");
          writeResponse(errorResponse(null, -32603, "Internal error"));
        }
      })
      .catch(() => {
        // Keep the protocol loop alive.
      })
      .finally(() => {
        queued = Math.max(0, queued - 1);
        if (pausedInput && queued < maxQueued && typeof input.resume === "function") {
          pausedInput = false;
          input.resume();
        }
      });
  };

  const enqueueLine = (line) => {
    enqueue(() => {
      if (typeof line === "string" && line.length > MAX_MESSAGE_CHARS) {
        return errorResponse(null, -32600, "Invalid Request: message too large");
      }
      return server.handleLine(line);
    });
  };

  const processSegment = (segment) => {
    let line = segment;
    if (line.endsWith("\r")) line = line.slice(0, -1);
    enqueueLine(line);
  };

  const consumeText = (text) => {
    if (!text) return;
    let start = 0;
    for (;;) {
      const newline = text.indexOf("\n", start);
      if (newline < 0) break;
      const piece = text.slice(start, newline);
      if (discardingOversize) {
        discardingOversize = false;
      } else if (buffer.length + piece.length > MAX_MESSAGE_CHARS) {
        enqueue(() => errorResponse(null, -32600, "Invalid Request: message too large"));
      } else {
        processSegment(buffer + piece);
      }
      buffer = "";
      start = newline + 1;
    }
    if (start >= text.length || discardingOversize) return;
    const rest = text.slice(start);
    if (buffer.length + rest.length > MAX_MESSAGE_CHARS) {
      buffer = "";
      discardingOversize = true;
      enqueue(() => errorResponse(null, -32600, "Invalid Request: message too large"));
      return;
    }
    buffer += rest;
  };

  const finish = () => {
    if (finished) return;
    finished = true;
    chain.finally(() => {
      process.exitCode = 0;
    });
  };

  input.on("data", (chunk) => {
    consumeText(typeof chunk === "string" ? chunk : decoder.write(chunk));
  });
  input.on("end", () => {
    consumeText(decoder.end());
    if (!discardingOversize && buffer.length > 0) {
      processSegment(buffer);
      buffer = "";
    }
    finish();
  });
  input.on("close", finish);
  input.on("error", () => {
    // Broken stdin: stop reading and exit cleanly.
    buffer = "";
    finish();
  });

  output.on("error", (error) => {
    if (error?.code === "EPIPE") {
      outputBroken = true;
      finish();
    } else {
      diagnostic("stdout error");
    }
  });

  return server;
}

function isMainModule() {
  if (!process.argv[1]) {
    return false;
  }
  try {
    const scriptPath = realpathSync(fileURLToPath(import.meta.url));
    const entryPath = realpathSync(path.resolve(process.argv[1]));
    return scriptPath === entryPath;
  } catch {
    return path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
  }
}

if (isMainModule()) {
  try {
    startMcpServer();
  } catch {
    diagnostic("failed to start");
    process.exitCode = 1;
  }
}
