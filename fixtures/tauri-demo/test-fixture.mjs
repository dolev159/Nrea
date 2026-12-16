// Fixture self-test for the NREA synthetic Tauri v2 release-auditing fixture.
// Verifies fixture files, expected adapter findings, clean paths and redaction.
// Run: node --test fixtures/tauri-demo/test-fixture.mjs

import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { DEFAULT_LIMITS, scanTauri } from "../../integrations/tauri/scan-tauri.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const INSECURE = path.join(HERE, "insecure");
const HARDENED = path.join(HERE, "hardened");
const SECRET_MARKERS = [
  "DEMO_ONLY_NOT_A_REAL_SECRET_0001",
  "DEMO_ONLY_NOT_A_REAL_KEY_0001",
  "demo-only-placeholder-private-key",
  "DEMO_ONLY_PUBLIC_KEY_PLACEHOLDER_NOT_SECRET_0001"
];

function listFiles(root) {
  const out = [];
  const stack = [root];
  while (stack.length > 0) {
    const dir = stack.pop();
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const abs = path.join(dir, entry.name);
      if (entry.isDirectory()) stack.push(abs);
      else if (entry.isFile()) out.push(abs);
    }
  }
  return out.sort();
}

test("fixture files exist and stay small", () => {
  const required = [
    "insecure/src-tauri/tauri.conf.json",
    "insecure/src-tauri/tauri.windows.conf.json",
    "insecure/src-tauri/capabilities/default.json",
    "insecure/src-tauri/Cargo.toml",
    "insecure/src-tauri/Cargo.lock",
    "insecure/src-tauri/src/main.rs",
    "insecure/src-tauri/keys/updater-signing-key.placeholder",
    "insecure/src-tauri/local.env",
    "insecure/frontend/index.html",
    "insecure/frontend/assets/app.js",
    "insecure/frontend/assets/app.js.map",
    "insecure/frontend/assets/app.ts",
    "insecure/frontend/config/dev.json",
    "insecure/frontend/docs/dev-notes.md",
    "insecure/frontend/internal/roadmap-internal.md",
    "insecure/frontend/debug/app.pdb",
    "hardened/src-tauri/tauri.conf.json",
    "hardened/src-tauri/capabilities/main.json",
    "hardened/frontend/index.html",
    "hardened/frontend/assets/app.js",
    "hardened/frontend/assets/app.css"
  ];
  for (const rel of required) {
    const abs = path.join(HERE, ...rel.split("/"));
    assert.equal(existsSync(abs), true, `missing fixture file: ${rel}`);
    assert.ok(statSync(abs).size < 8192, `fixture file unexpectedly large: ${rel}`);
  }
});

test("fixture contains no public-repo secret-scanner hazards", () => {
  const files = [...listFiles(INSECURE), ...listFiles(HARDENED)];
  const blockedName = /(^|\/)\.env(\..*)?$|\.(pem|key|p12|pfx|keystore|jks)$/i;
  const uppercasePemHeader = /-----BEGIN [A-Z ]*PRIVATE KEY-----/;
  for (const abs of files) {
    const rel = path.relative(HERE, abs).split(path.sep).join("/");
    assert.equal(blockedName.test(rel), false, `blocked fixture path: ${rel}`);
    const text = readFileSync(abs, "utf8");
    assert.equal(uppercasePemHeader.test(text), false, `literal uppercase PEM header in fixture: ${rel}`);
    assert.equal(/C:[\\/]+Users[\\/]+/i.test(text), false, `local user path in fixture: ${rel}`);
  }
});

test("insecure fixture produces expected findings", async () => {
  const report = await scanTauri(INSECURE);
  assert.deepEqual(report.summary, { critical: 1, high: 16, medium: 8, low: 6, info: 4, total: 35 });
  const ruleIds = [...new Set(report.findings.map((finding) => finding.rule_id))].sort();
  assert.deepEqual(ruleIds, [
    "NREA-TAURI-001",
    "NREA-TAURI-002",
    "NREA-TAURI-006",
    "NREA-TAURI-007",
    "NREA-TAURI-008",
    "NREA-TAURI-009",
    "NREA-TAURI-010",
    "NREA-TAURI-011",
    "NREA-TAURI-012",
    "NREA-TAURI-013",
    "NREA-TAURI-014",
    "NREA-TAURI-015",
    "NREA-TAURI-030",
    "NREA-TAURI-031",
    "NREA-TAURI-032",
    "NREA-TAURI-033",
    "NREA-TAURI-034",
    "NREA-TAURI-035",
    "NREA-TAURI-040",
    "NREA-TAURI-041",
    "NREA-TAURI-042",
    "NREA-TAURI-043",
    "NREA-TAURI-044",
    "NREA-TAURI-045",
    "NREA-TAURI-046",
    "NREA-TAURI-047",
    "NREA-TAURI-049",
    "NREA-TAURI-050",
    "NREA-TAURI-060"
  ]);
  assert.equal(report.target_kind, "tauri-project");
  assert.equal(report.layout, "src-tauri");
  assert.equal(report.configs_found, 2);
  assert.equal(report.configs_parsed, 2);
  assert.equal(report.capabilities_found, 1);
  assert.equal(report.capabilities_parsed, 1);
  const byRule = (id) => report.findings.filter((finding) => finding.rule_id === id);
  assert.equal(byRule("NREA-TAURI-001")[0].path, "src-tauri/tauri.conf.json");
  assert.equal(byRule("NREA-TAURI-040")[0].severity, "high");
  assert.match(byRule("NREA-TAURI-040")[0].evidence, /sourcesContent/);
  assert.equal(byRule("NREA-TAURI-047")[0].severity, "critical");
  assert.match(byRule("NREA-TAURI-047")[0].evidence, /value redacted/);
  assert.equal(byRule("NREA-TAURI-049")[0].path, "src-tauri/local.env");
  assert.match(byRule("NREA-TAURI-049")[0].evidence, /value redacted/);
  assert.equal(byRule("NREA-TAURI-050")[0].path, "src-tauri/keys/updater-signing-key.placeholder");
  assert.equal(byRule("NREA-TAURI-007")[0].path, "src-tauri/tauri.conf.json");
});

test("hardened fixture is clean", async () => {
  const report = await scanTauri(HARDENED);
  assert.deepEqual(report.summary, { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 });
  assert.deepEqual(report.findings, []);
  assert.equal(report.target_kind, "tauri-project");
  assert.equal(report.configs_parsed, 1);
  assert.equal(report.capabilities_parsed, 1);
  assert.equal(report.configs[0].with_global_tauri, false);
  assert.equal(report.configs[0].csp_present, true);
  assert.equal(report.configs[0].updater_has_pubkey, true);
  assert.equal(report.configs[0].asset_protocol_enabled, true);
  assert.equal(report.text.files_scanned, 5);
});

test("fixture reports are path-clean and secret-redacted", async () => {
  for (const [dir, label] of [
    [INSECURE, "insecure"],
    [HARDENED, "hardened"]
  ]) {
    const report = await scanTauri(dir);
    const serialized = JSON.stringify(report);
    assert.equal(report.root_label, label);
    assert.equal(report.experimental, true);
    assert.equal(/(?<![A-Za-z0-9+.-])[A-Za-z]:[\\/]/.test(serialized), false, "drive path leaked into report");
    assert.equal(/C:[\\/]+Users/i.test(serialized), false, "user path leaked into report");
    assert.equal(serialized.includes(HERE), false, "repo absolute path leaked into report");
    for (const marker of SECRET_MARKERS) {
      assert.equal(serialized.includes(marker), false, `secret placeholder value leaked: ${marker}`);
    }
    for (const finding of report.findings) {
      assert.equal(path.isAbsolute(finding.path), false);
      assert.equal(finding.path.includes(".."), false);
      assert.equal(finding.path.includes("\\"), false);
    }
    assert.ok(report.text.files_scanned <= DEFAULT_LIMITS.maxTextFiles);
    assert.ok(report.text.bytes_scanned <= DEFAULT_LIMITS.maxTotalTextBytes);
  }
});

test("fixture scans are deterministic apart from generated_utc", async () => {
  const a = await scanTauri(INSECURE);
  const b = await scanTauri(INSECURE);
  assert.deepEqual(a.findings, b.findings);
  assert.deepEqual(a.summary, b.summary);
  assert.deepEqual(a.configs, b.configs);
  assert.equal(a.files_audited, b.files_audited);
  assert.equal(a.bytes_audited, b.bytes_audited);
});
