// Tests for the optional NREA Secure Architecture static-assessment adapter.
// Usage (from repo root): node --test integrations/architecture/scan-architecture.test.mjs

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import process from "node:process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  DEFAULT_LIMITS,
  classifyCodeShape,
  classifyRole,
  countAtOrAbove,
  detectLanguage,
  isConfigLikeEntry,
  isSourceEntry,
  normalizeEntry,
  scanArchitecture,
  summarizeFindings
} from "./scan-architecture.mjs";
import {
  SYNTHETIC_ADMIN_PASSWORD,
  SYNTHETIC_API_KEY,
  SYNTHETIC_SIGNING_KEY,
  ensureFixtureArchitecture
} from "../../fixtures/architecture-demo/build-fixture.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, "..", "..");
const INSECURE_FIXTURE = path.join(REPO_ROOT, "fixtures", "architecture-demo", "insecure");
const SECURE_FIXTURE = path.join(REPO_ROOT, "fixtures", "architecture-demo", "secure");
const SCAN_SCRIPT = path.join(HERE, "scan-architecture.mjs");

ensureFixtureArchitecture();

const TEMP_DIRS = [];

function makeTemp(t, prefix = "nrea-architecture-test-") {
  const dir = mkdtempSync(path.join(tmpdir(), prefix));
  TEMP_DIRS.push(dir);
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function writeFiles(root, files) {
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(root, ...rel.split("/"));
    mkdirSync(path.dirname(abs), { recursive: true });
    writeFileSync(abs, content);
  }
}

function byRule(report, rule) {
  return report.findings.filter((finding) => finding.rule_id === rule).map((finding) => finding.path);
}

function runCli(args) {
  return spawnSync(process.execPath, [SCAN_SCRIPT, ...args], {
    encoding: "utf8",
    windowsHide: true
  });
}

function assertNoLocalPaths(text, tempRoot) {
  assert.equal(/C:[\\/]+Users/i.test(text), false);
  assert.equal(/(?<![A-Za-z0-9_])[A-Za-z]:[\\/]/.test(text), false);
  if (tempRoot) {
    assert.equal(text.includes(tempRoot), false);
    assert.equal(text.includes(tempRoot.replace(/\\/g, "\\\\")), false);
  }
  assert.equal(text.includes(REPO_ROOT), false);
  assert.equal(text.includes(REPO_ROOT.replace(/\\/g, "\\\\")), false);
}

test("classifiers, path normalization, code shape and summary helpers behave deterministically", () => {
  assert.equal(detectLanguage("client/app.js"), "javascript");
  assert.equal(detectLanguage("client/app.tsx"), "typescript");
  assert.equal(detectLanguage("client/pricing.py"), "python");
  assert.equal(detectLanguage("client/Licensing.java"), "java");
  assert.equal(detectLanguage("client/FeatureGate.kt"), "kotlin");
  assert.equal(detectLanguage("client/Billing.cs"), "csharp");
  assert.equal(detectLanguage("client/Entitlement.swift"), "swift");
  assert.equal(detectLanguage("client/main.go"), "go");
  assert.equal(detectLanguage("client/lib.rs"), "rust");
  assert.equal(detectLanguage("client/native.cpp"), "cpp");
  assert.equal(detectLanguage("client/readme.md"), null);

  assert.equal(isSourceEntry("client/app.js"), true);
  assert.equal(isSourceEntry("client/config.json"), false);
  assert.equal(isConfigLikeEntry("client/config.json"), true);
  assert.equal(isConfigLikeEntry("client/.env"), true);
  assert.equal(isConfigLikeEntry("client/prod.env"), true);
  assert.equal(isConfigLikeEntry("client/app.js"), false);

  assert.equal(classifyRole("client/pricing.js"), "client");
  assert.equal(classifyRole("src/pricing.js"), "client");
  assert.equal(classifyRole("pricing.js"), "client");
  assert.equal(classifyRole("server/quote-server.js"), "server");
  assert.equal(classifyRole("api/quote.js"), "server");
  assert.equal(classifyRole("backend/routes.js"), "server");
  assert.equal(classifyRole("client/api/client.js"), "client");

  assert.equal(normalizeEntry("..\\..\\src\\..\\pricing.ts"), "src/pricing.ts");
  assert.equal(normalizeEntry("C:" + "\\Users\\attacker\\config\\dev.json"), "Users/attacker/config/dev.json");
  const hostile = normalizeEntry("/etc/evil\x00\x1f:notes.js");
  assert.equal(hostile, "etc/evil??_notes.js");
  for (const value of [normalizeEntry("..\\..\\src\\..\\pricing.ts"), hostile]) {
    assert.equal(value.includes(".."), false);
    assert.equal(value.includes("\\"), false);
    assert.equal(/[A-Za-z]:/.test(value), false);
    assert.equal(/[\x00-\x1f\x7f]/.test(value), false);
  }

  assert.equal(classifyCodeShape("", 0).classification, "empty");
  assert.equal(classifyCodeShape("const a = 1;\nconst b = 2;\n", 28).classification, "readable");
  const minified = classifyCodeShape(`var _0x1a2b=1;${"a".repeat(600)}\n`, 620);
  assert.equal(minified.classification, "minified-or-obfuscated");
  assert.ok(minified.max_line_length >= 500);
  assert.ok(minified.hex_identifier_count >= 1);

  const findings = [{ severity: "high" }, { severity: "low" }, { severity: "info" }];
  assert.deepEqual(summarizeFindings(findings), { critical: 0, high: 1, medium: 0, low: 1, info: 1, total: 3 });
  assert.equal(countAtOrAbove(findings, "high"), 1);
  assert.equal(countAtOrAbove(findings, "low"), 2);
  assert.equal(countAtOrAbove(findings, "none"), 0);
});

test("insecure fixture reports pricing, licensing, feature-gating and secret findings", async () => {
  const report = await scanArchitecture(INSECURE_FIXTURE);
  assert.equal(report.schema_version, "1.0");
  assert.equal(report.experimental, true);
  assert.equal(report.tool.name, "nrea-architecture-adapter");
  assert.equal(report.root_label, "insecure");
  assert.equal(report.target_kind, "source-directory");
  assert.equal(report.files.files_found, 4);
  assert.equal(report.files.files_scanned, 4);
  assert.equal(report.files.source_files_found, 4);
  assert.equal(report.files.source_files_scanned, 4);
  assert.equal(report.files.client_source_files, 4);
  assert.equal(report.files.server_source_files, 0);
  assert.equal(report.files.text.files_scanned, 4);
  assert.ok(report.files.text.bytes_scanned > 0);
  assert.equal(report.architecture.server_authority_evidence, false);
  assert.equal(report.architecture.client_only_sensitive_logic, true);
  assert.equal(report.architecture.thin_client, false);

  assert.equal(report.summary.total, 4);
  assert.equal(report.summary.critical, 0);
  assert.equal(report.summary.high, 4);
  assert.equal(report.summary.medium, 0);
  assert.equal(report.summary.low, 0);
  assert.equal(report.summary.info, 0);

  assert.deepEqual(byRule(report, "NREA-ARCHA-001"), ["client/pricing.js"]);
  assert.deepEqual(byRule(report, "NREA-ARCHA-002"), ["client/licensing.js"]);
  assert.deepEqual(byRule(report, "NREA-ARCHA-003"), ["client/config.js"]);
  assert.deepEqual(byRule(report, "NREA-ARCHA-004"), ["client/feature-gate.js"]);
  for (const rule of ["NREA-ARCHA-001", "NREA-ARCHA-002", "NREA-ARCHA-003", "NREA-ARCHA-004"]) {
    assert.equal(report.findings.find((finding) => finding.rule_id === rule).severity, "high");
  }
  const pricing = report.findings.find((finding) => finding.rule_id === "NREA-ARCHA-001");
  assert.match(pricing.evidence, /pricing_calculation_function/);
  assert.match(pricing.evidence, /pricing_numeric_constant/);
  assert.match(pricing.evidence, /not semantic proof/);
  const licensing = report.findings.find((finding) => finding.rule_id === "NREA-ARCHA-002");
  assert.match(licensing.evidence, /license_or_entitlement_function/);
  assert.match(licensing.evidence, /license_key_validation_logic/);
  const gating = report.findings.find((finding) => finding.rule_id === "NREA-ARCHA-004");
  assert.match(gating.evidence, /role_or_admin_check/);
  assert.match(gating.evidence, /feature_gate_function/);
  const secret = report.findings.find((finding) => finding.rule_id === "NREA-ARCHA-003");
  assert.match(secret.evidence, /values redacted/);
  assert.match(secret.evidence, /hardcoded API-key assignment/);
  assert.ok(report.notes.some((note) => note.includes("no server/ or api/ source components")));
});

test("secure fixture is a thin client with server authority: zero high findings and positive note", async () => {
  const report = await scanArchitecture(SECURE_FIXTURE);
  assert.equal(report.root_label, "secure");
  assert.equal(report.files.files_found, 2);
  assert.equal(report.files.files_scanned, 2);
  assert.equal(report.files.source_files_scanned, 2);
  assert.equal(report.files.client_source_files, 1);
  assert.equal(report.files.server_source_files, 1);
  assert.equal(report.files.text.files_scanned, 2);
  assert.deepEqual(report.architecture.server_components, ["server/quote-server.js"]);
  assert.equal(report.architecture.server_authority_evidence, true);
  assert.equal(report.architecture.client_only_sensitive_logic, false);
  assert.equal(report.architecture.thin_client, true);
  assert.ok(report.architecture.client_api_call_markers >= 1);

  assert.equal(report.summary.critical, 0);
  assert.equal(report.summary.high, 0);
  assert.equal(report.summary.medium, 0);
  assert.equal(report.summary.low, 0);
  assert.equal(report.summary.info, 1);
  assert.equal(report.summary.total, 1);
  assert.deepEqual(byRule(report, "NREA-ARCHA-006"), ["server/quote-server.js"]);
  const positive = report.findings[0];
  assert.equal(positive.rule_id, "NREA-ARCHA-006");
  assert.equal(positive.severity, "info");
  assert.match(positive.evidence, /Paired server-side source component/);
  assert.ok(report.notes.some((note) => note.includes("paired server-side component(s) detected")));
  assert.ok(report.notes.some((note) => note.includes("thin client delegates to API endpoints")));
  for (const rule of ["NREA-ARCHA-001", "NREA-ARCHA-002", "NREA-ARCHA-003", "NREA-ARCHA-004", "NREA-ARCHA-005"]) {
    assert.deepEqual(byRule(report, rule), []);
  }
});

test("secret-like values are redacted from JSON reports and CLI stdout", async (t) => {
  const report = await scanArchitecture(INSECURE_FIXTURE);
  const reportJson = JSON.stringify(report, null, 2);
  const secretFinding = report.findings.find((finding) => finding.rule_id === "NREA-ARCHA-003");
  for (const value of [SYNTHETIC_API_KEY, SYNTHETIC_ADMIN_PASSWORD, SYNTHETIC_SIGNING_KEY]) {
    assert.equal(reportJson.includes(value), false, "secret value leaked into JSON report");
    assert.equal(JSON.stringify(secretFinding).includes(value), false, "secret value leaked into finding");
  }
  assert.match(secretFinding.evidence, /hardcoded admin\/backdoor credential assignment/);
  assert.match(secretFinding.evidence, /hardcoded signing\/encryption key assignment/);

  const dir = makeTemp(t);
  const outPath = path.join(dir, "report.json");
  const cli = runCli([INSECURE_FIXTURE, "--json", outPath, "--fail-on", "high"]);
  assert.equal(cli.status, 1, cli.stderr);
  const combined = cli.stdout + cli.stderr + readFileSync(outPath, "utf8");
  for (const value of [SYNTHETIC_API_KEY, SYNTHETIC_ADMIN_PASSWORD, SYNTHETIC_SIGNING_KEY]) {
    assert.equal(combined.includes(value), false, "secret value leaked into CLI output or report file");
  }
  const written = JSON.parse(readFileSync(outPath, "utf8"));
  assert.equal(written.summary.high, 4);
  assertNoLocalPaths(reportJson, dir);
});

test("multi-language heuristics cover Python, Java, Kotlin, C# and Swift client sources", async (t) => {
  const dir = makeTemp(t);
  writeFiles(dir, {
    "client/pricing.py": [
      "TAX_RATE = 0.0825",
      "PRICE_PER_SEAT_CENTS = 4900",
      "",
      "def compute_quote(seats):",
      "    subtotal_cents = seats * PRICE_PER_SEAT_CENTS",
      "    tax_cents = round(subtotal_cents * TAX_RATE)",
      "    return subtotal_cents + tax_cents",
      ""
    ].join("\n"),
    "client/Licensing.java": [
      "public class Licensing {",
      '  static final String[] LICENSE_TIERS = {"free", "pro", "enterprise"};',
      "  public boolean validateLicense(String licenseKey) {",
      '    return licenseKey != null && licenseKey.startsWith("DEMO-PRO-");',
      "  }",
      "  public boolean isEntitled(String plan, int seats) {",
      '    return plan == "pro" && seats <= 250;',
      "  }",
      "}",
      ""
    ].join("\n"),
    "client/FeatureGate.kt": [
      "object FeatureGate {",
      '    val FEATURE_MATRIX = mapOf("free" to listOf("view"), "pro" to listOf("view", "export"))',
      "    fun hasFeature(plan: String, feature: String): Boolean {",
      "        return (FEATURE_MATRIX[plan] ?: emptyList()).contains(feature)",
      "    }",
      '    fun isAdmin(user: User): Boolean = user.role == "admin"',
      "}",
      ""
    ].join("\n"),
    "client/Billing.cs": [
      "public class BillingConfig {",
      `    public const string BillingApiKey = "${SYNTHETIC_API_KEY}";`,
      `    public const string AdminPassword = "${SYNTHETIC_ADMIN_PASSWORD}";`,
      "    public bool IsEntitled(string plan, int seats) {",
      '        return plan == "pro" && seats <= 5;',
      "    }",
      "}",
      ""
    ].join("\n"),
    "client/Entitlement.swift": [
      "import Foundation",
      "let taxRate: Double = 0.0825",
      "let pricePerSeatCents = 4900",
      "func computeQuote(seats: Int) -> Int {",
      "    let subtotal = seats * pricePerSeatCents",
      "    let tax = Int(Double(subtotal) * taxRate)",
      "    return subtotal + tax",
      "}",
      "func isEntitled(plan: String, seats: Int) -> Bool {",
      '    if plan == "pro" { return seats <= 5 }',
      "    return false",
      "}",
      "func hasFeature(plan: String, feature: String) -> Bool {",
      '    return plan == "pro" && feature == "export"',
      "}",
      ""
    ].join("\n")
  });

  const report = await scanArchitecture(dir);
  assert.equal(report.files.source_files_scanned, 5);
  assert.equal(report.files.client_source_files, 5);
  assert.deepEqual(Object.keys(report.languages).sort(), ["csharp", "java", "kotlin", "python", "swift"]);
  for (const language of Object.keys(report.languages)) {
    assert.equal(report.languages[language].files_scanned, 1, language);
    assert.ok(report.languages[language].bytes_scanned > 0, language);
  }

  assert.deepEqual(byRule(report, "NREA-ARCHA-001"), ["client/Entitlement.swift", "client/pricing.py"]);
  assert.deepEqual(byRule(report, "NREA-ARCHA-002"), ["client/Billing.cs", "client/Entitlement.swift", "client/Licensing.java"]);
  assert.deepEqual(byRule(report, "NREA-ARCHA-003"), ["client/Billing.cs"]);
  assert.deepEqual(byRule(report, "NREA-ARCHA-004"), ["client/Entitlement.swift", "client/FeatureGate.kt"]);
  const secret = report.findings.find((finding) => finding.rule_id === "NREA-ARCHA-003");
  assert.equal(secret.severity, "high");
  const reportJson = JSON.stringify(report);
  assert.equal(reportJson.includes(SYNTHETIC_API_KEY), false);
  assert.equal(reportJson.includes(SYNTHETIC_ADMIN_PASSWORD), false);
  const swiftGating = report.findings.find((finding) => finding.rule_id === "NREA-ARCHA-004" && finding.path === "client/Entitlement.swift");
  assert.equal(swiftGating.severity, "medium");
  const kotlinGating = report.findings.find((finding) => finding.rule_id === "NREA-ARCHA-004" && finding.path === "client/FeatureGate.kt");
  assert.equal(kotlinGating.severity, "high");
});

test("clean thin client with field mapping and env lookups produces no false positives", async (t) => {
  const dir = makeTemp(t);
  writeFiles(dir, {
    "client/app.js": [
      "// Display-only mapping; plan words in comments: free pro enterprise.",
      "const priceCents = quote.priceCents;",
      "const totalCents = quote.totalCents;",
      'const billingApiKey = process.env.BILLING_API_KEY;',
      'const password = readSecretFromEnv("PASSWORD");',
      "async function loadQuote(seats) {",
      '  const response = await fetch("/api/quote?seats=" + encodeURIComponent(seats));',
      "  return response.json();",
      "}",
      "function renderQuote(quote) {",
      "  return { priceCents: quote.priceCents, totalCents: quote.totalCents };",
      "}",
      ""
    ].join("\n")
  });
  const report = await scanArchitecture(dir);
  assert.equal(report.summary.total, 0);
  assert.equal(report.summary.high, 0);
  assert.equal(report.architecture.thin_client, true);
  assert.equal(report.architecture.server_authority_evidence, false);
  assert.ok(report.architecture.client_api_call_markers >= 1);

  const cli = runCli([dir, "--fail-on", "low"]);
  assert.equal(cli.status, 0, cli.stderr);
  assert.match(cli.stdout, /0 finding\(s\)/);
});

test("minified or obfuscated client JavaScript emits a bounded advisory note", async (t) => {
  const dir = makeTemp(t);
  const chunk = "var _0x1a2b=1;";
  writeFiles(dir, {
    "client/bundle.js": `${chunk.repeat(40)}\n`
  });
  const report = await scanArchitecture(dir);
  assert.deepEqual(byRule(report, "NREA-ARCHA-005"), ["client/bundle.js"]);
  const note = report.findings.find((finding) => finding.rule_id === "NREA-ARCHA-005");
  assert.equal(note.severity, "low");
  assert.match(note.evidence, /hex_identifier_count=/);
  assert.match(note.evidence, /obfuscation is not secrecy/);
  assert.equal(report.summary.low, 1);
  assert.equal(report.summary.high, 0);
});

test("binary, oversized, budget-limited and truncated targets are handled gracefully", async (t) => {
  const dir = makeTemp(t);
  writeFiles(dir, {
    "client/good.js": "const greeting = 'hello';\n",
    "client/binary.js": Buffer.from([0x00, 0x01, 0x02, 0x03]),
    "client/huge.js": "a".repeat(300)
  });

  const bounded = await scanArchitecture(dir, { limits: { maxTextBytes: 100 } });
  assert.equal(bounded.files.files_found, 3);
  assert.equal(bounded.files.files_scanned, 3);
  assert.equal(bounded.files.text.files_scanned, 1);
  assert.equal(bounded.files.text.skipped_binary, 1);
  assert.equal(bounded.files.text.skipped_size_limit, 1);
  assert.equal(bounded.files.text.skipped_file_budget, 0);
  assert.equal(bounded.summary.total, 0);
  assert.ok(bounded.notes.some((note) => note.includes("text extraction bounds skipped 2")));

  const fileBudget = await scanArchitecture(dir, { limits: { maxTextFiles: 1, maxTextBytes: 400 } });
  assert.equal(fileBudget.files.text.files_scanned, 1);
  assert.equal(fileBudget.files.text.skipped_file_budget, 1);
  assert.equal(fileBudget.files.text.skipped_binary, 1);

  const byteBudget = await scanArchitecture(dir, { limits: { maxTextBytes: 400, maxTotalTextBytes: 10 } });
  assert.equal(byteBudget.files.text.files_scanned, 0);
  assert.equal(byteBudget.files.text.skipped_binary, 1);
  assert.equal(byteBudget.files.text.skipped_byte_budget, 2);

  const truncated = await scanArchitecture(dir, { limits: { maxDirFiles: 1, maxTextBytes: 400 } });
  assert.equal(truncated.files.files_truncated, true);
  assert.equal(truncated.files.files_scanned, 1);
  assert.ok(truncated.notes.some((note) => note.includes("directory file limit reached")));
  assertNoLocalPaths(JSON.stringify(truncated), dir);
});

test("CLI flags, exit codes and error handling match the adapter contract", async (t) => {
  const help = runCli(["--help"]);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /Usage: node scan-architecture\.mjs/);

  const missing = runCli([]);
  assert.equal(missing.status, 2);
  assert.match(missing.stderr, /missing <source-dir>/);

  const unknown = runCli([INSECURE_FIXTURE, "--bogus"]);
  assert.equal(unknown.status, 2);
  assert.match(unknown.stderr, /unknown option/);

  const badLevel = runCli([INSECURE_FIXTURE, "--fail-on", "severe"]);
  assert.equal(badLevel.status, 2);
  assert.match(badLevel.stderr, /unknown --fail-on/);

  const badLimit = runCli([INSECURE_FIXTURE, "--max-dir-files", "0"]);
  assert.equal(badLimit.status, 2);
  assert.match(badLimit.stderr, /positive integer/);

  const highGate = runCli([INSECURE_FIXTURE, "--fail-on", "high"]);
  assert.equal(highGate.status, 1, highGate.stderr);
  assert.match(highGate.stdout, /architecture-adapter \(experimental\): 4 file\(s\)/);
  assert.match(highGate.stdout, /NREA-ARCHA-001/);
  assert.match(highGate.stderr, /at or above severity "high"/);
  for (const value of [SYNTHETIC_API_KEY, SYNTHETIC_ADMIN_PASSWORD, SYNTHETIC_SIGNING_KEY]) {
    assert.equal((highGate.stdout + highGate.stderr).includes(value), false);
  }

  const criticalGate = runCli([INSECURE_FIXTURE, "--fail-on", "critical"]);
  assert.equal(criticalGate.status, 0, criticalGate.stderr);

  const noneGate = runCli([INSECURE_FIXTURE, "--fail-on", "none"]);
  assert.equal(noneGate.status, 0, noneGate.stderr);

  const secureGate = runCli([SECURE_FIXTURE, "--fail-on", "low"]);
  assert.equal(secureGate.status, 0, secureGate.stderr);
  assert.match(secureGate.stdout, /1 finding\(s\) \[critical=0 high=0 medium=0 low=0 info=1\]/);

  const dir = makeTemp(t);
  const fileTarget = path.join(dir, "single.js");
  writeFileSync(fileTarget, "const x = 1;\n", "utf8");
  const fileRun = runCli([fileTarget]);
  assert.equal(fileRun.status, 2);
  assert.match(fileRun.stderr, /target must be a source directory/);

  const outPath = path.join(dir, "out", "report.json");
  const jsonRun = runCli([SECURE_FIXTURE, "--json", outPath, "--fail-on", "high"]);
  assert.equal(jsonRun.status, 0, jsonRun.stderr);
  const written = JSON.parse(readFileSync(outPath, "utf8"));
  assert.equal(written.root_label, "secure");
  assert.equal(written.summary.info, 1);
  assert.match(jsonRun.stdout, /report: /);
});

test("reports are deterministic, relative-path only and echo exact limits", async (t) => {
  const dir = makeTemp(t);
  writeFiles(dir, {
    "client/deep/nested/pricing.js": [
      "const TAX_RATE = 0.0825;",
      "function computeQuote(subtotalCents) {",
      "  const totalCents = subtotalCents + subtotalCents * TAX_RATE;",
      "  return totalCents;",
      "}",
      ""
    ].join("\n"),
    "client/notes.js": "// harmless file\n"
  });
  const first = await scanArchitecture(dir);
  const second = await scanArchitecture(dir);
  assert.equal(first.root_label, path.basename(dir));
  assert.deepEqual(first.limits, { ...DEFAULT_LIMITS });
  assert.match(first.generated_utc, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
  assert.deepEqual(
    first.findings.map((finding) => [finding.path, finding.rule_id, finding.severity]),
    second.findings.map((finding) => [finding.path, finding.rule_id, finding.severity])
  );
  assert.deepEqual(first.findings.map((finding) => finding.path), ["client/deep/nested/pricing.js"]);
  assert.equal(first.findings[0].path.includes("\\"), false);
  assert.equal(first.findings[0].path.startsWith("/"), false);
  const json = JSON.stringify(first, null, 2);
  assertNoLocalPaths(json, dir);
  assert.equal(json.includes("\u0000"), false);
  assert.equal(json.includes("\u001f"), false);

  await assert.rejects(() => scanArchitecture(dir, { limits: { maxDirFiles: 0 } }), /positive integer/);
  await assert.rejects(() => scanArchitecture(dir, { limits: { maxSearchDepth: -1 } }), /non-negative integer/);
  await assert.rejects(() => scanArchitecture(path.join(dir, "missing")), /target not found/);
});

test("paired server and api directories are positive architecture evidence, not client findings", async (t) => {
  const dir = makeTemp(t);
  writeFiles(dir, {
    "client/app.js": [
      "const TAX_RATE = 0.0825;",
      "function computeQuote(subtotalCents) {",
      "  return subtotalCents + subtotalCents * TAX_RATE;",
      "}",
      ""
    ].join("\n"),
    "api/quote.js": [
      "const TAX_RATE = 0.0825;",
      "function computeQuote(subtotalCents) {",
      "  return subtotalCents + subtotalCents * TAX_RATE;",
      "}",
      "module.exports = { computeQuote };",
      ""
    ].join("\n"),
    "root-client.js": "async function load() { return fetch('/api/quote'); }\n"
  });
  const report = await scanArchitecture(dir);
  assert.equal(report.files.client_source_files, 2);
  assert.equal(report.files.server_source_files, 1);
  assert.deepEqual(report.architecture.server_components, ["api/quote.js"]);
  assert.equal(report.architecture.server_authority_evidence, true);
  assert.equal(report.architecture.client_only_sensitive_logic, false);
  assert.deepEqual(byRule(report, "NREA-ARCHA-001"), ["client/app.js"]);
  assert.deepEqual(byRule(report, "NREA-ARCHA-006"), ["api/quote.js"]);
  assert.equal(report.findings.find((finding) => finding.rule_id === "NREA-ARCHA-006").severity, "info");
  assert.ok(report.notes.some((note) => note.includes("server components present, but client source still contains sensitive logic")));
});

test("credential patterns and config assignments are detected with critical/high labels and redaction", async (t) => {
  const dir = makeTemp(t);
  const pem = ["-----BEGIN", "RSA PRIVATE KEY-----"].join(" ");
  const aws = ["AKIA", "0123456789ABCDEF"].join("");
  const github = ["ghp_", "a".repeat(30)].join("");
  const jwt = ["eyJ", "a".repeat(12), ".", "eyJ", "b".repeat(12), ".", "c".repeat(12)].join("");
  const bearer = ["Bearer", "s".repeat(30)].join(" ");
  const configValue = "SYNTHETIC_CONFIG_KEY_VALUE_0001";
  writeFiles(dir, {
    "client/provider-markers.js": [
      `const samplePem = "${pem}";`,
      `const sampleAws = "${aws}";`,
      `const sampleGithub = "${github}";`,
      `const sampleJwt = "${jwt}";`,
      `const sampleBearer = "${bearer}";`,
      ""
    ].join("\n"),
    "client/config.json": JSON.stringify({ billingApiKey: configValue }, null, 2) + "\n"
  });
  const report = await scanArchitecture(dir);
  assert.deepEqual(byRule(report, "NREA-ARCHA-003"), ["client/config.json", "client/provider-markers.js"]);
  const markerFinding = report.findings.find((finding) => finding.path === "client/provider-markers.js");
  assert.equal(markerFinding.severity, "critical");
  assert.match(markerFinding.evidence, /PEM private-key header/);
  assert.match(markerFinding.evidence, /cloud access-key pattern/);
  assert.match(markerFinding.evidence, /GitHub token pattern/);
  assert.match(markerFinding.evidence, /embedded JWT-like token pattern/);
  assert.match(markerFinding.evidence, /hardcoded Bearer token pattern/);
  const configFinding = report.findings.find((finding) => finding.path === "client/config.json");
  assert.equal(configFinding.severity, "high");
  assert.match(configFinding.evidence, /hardcoded API-key assignment/);

  const json = JSON.stringify(report);
  for (const value of [pem, aws, github, jwt, bearer, configValue]) {
    assert.equal(json.includes(value), false, "credential value leaked into report");
  }
});

test("all temporary test directories were removed", () => {
  assert.ok(TEMP_DIRS.length >= 5);
  for (const dir of TEMP_DIRS) {
    assert.equal(existsSync(dir), false, `temp directory was not removed: ${path.basename(dir)}`);
  }
});
