// Tests for the NREA experimental Tauri v2 release-auditing adapter.
// Run: node --test integrations/tauri/scan-tauri.test.mjs

import assert from "node:assert/strict";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync
} from "node:fs";
import os from "node:os";
import path from "node:path";
import test, { after } from "node:test";
import { fileURLToPath } from "node:url";
import {
  DEFAULT_LIMITS,
  countAtOrAbove,
  normalizeEntry,
  runCli,
  scanTauri,
  summarizeFindings
} from "./scan-tauri.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "..", "..");
const INSECURE_FIXTURE = path.join(REPO, "fixtures", "tauri-demo", "insecure");
const HARDENED_FIXTURE = path.join(REPO, "fixtures", "tauri-demo", "hardened");
const TEMP_ROOT = mkdtempSync(path.join(os.tmpdir(), "nrea-tauri-test-"));
let caseCounter = 0;

after(() => {
  rmSync(TEMP_ROOT, { recursive: true, force: true });
});

function makeCaseDir() {
  caseCounter += 1;
  const dir = path.join(TEMP_ROOT, `case-${caseCounter}`);
  mkdirSync(dir, { recursive: true });
  return dir;
}

function writeFiles(root, files) {
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(root, ...rel.split("/"));
    mkdirSync(path.dirname(abs), { recursive: true });
    writeFileSync(abs, content);
  }
  return root;
}

function makeProject(config, extraFiles = {}) {
  const dir = makeCaseDir();
  const configText = typeof config === "string" ? config : `${JSON.stringify(config, null, 2)}\n`;
  writeFiles(dir, { "src-tauri/tauri.conf.json": configText, ...extraFiles });
  return dir;
}

function rulesOf(report) {
  return new Set(report.findings.map((finding) => finding.rule_id));
}

function byRule(report, ruleId) {
  return report.findings.filter((finding) => finding.rule_id === ruleId);
}

function captureIo() {
  const out = { stdout: "", stderr: "" };
  return {
    out,
    io: {
      stdout: { write: (chunk) => { out.stdout += String(chunk); } },
      stderr: { write: (chunk) => { out.stderr += String(chunk); } }
    }
  };
}

const PEM_HEADER = ["-----BEGIN ", "RSA PRIVATE KEY-----"].join("");
const PEM_HEADER_EC = ["-----BEGIN ", "EC PRIVATE KEY-----"].join("");
const FAKE_KEY_BODY = ["MIIE", "DEMO", "NOTREAL", "KEYBODY"].join("");
const FAKE_CLOUD_KEY = "AKIA" + "DEMO0000NOTREAL00".slice(0, 16).replace(/[^0-9A-Z]/g, "0");
const FAKE_PASSWORD_VALUE = ["demo", "secret", "value", "123456"].join("-");

test("insecure fixture flags expected security and exposure rules", async () => {
  const report = await scanTauri(INSECURE_FIXTURE);
  assert.equal(report.summary.total, 35);
  assert.equal(report.summary.critical, 1);
  assert.equal(report.summary.high, 16);
  assert.ok(countAtOrAbove(report.findings, "high") > 0);
  const rules = rulesOf(report);
  for (const expected of [
    "NREA-TAURI-001", "NREA-TAURI-002", "NREA-TAURI-006", "NREA-TAURI-007",
    "NREA-TAURI-008", "NREA-TAURI-009", "NREA-TAURI-010", "NREA-TAURI-011",
    "NREA-TAURI-030", "NREA-TAURI-031", "NREA-TAURI-032", "NREA-TAURI-040",
    "NREA-TAURI-041", "NREA-TAURI-042", "NREA-TAURI-043", "NREA-TAURI-044",
    "NREA-TAURI-045", "NREA-TAURI-046", "NREA-TAURI-047", "NREA-TAURI-049",
    "NREA-TAURI-050", "NREA-TAURI-060"
  ]) {
    assert.equal(rules.has(expected), true, `missing expected rule ${expected}`);
  }
  assert.equal(byRule(report, "NREA-TAURI-040")[0].severity, "high");
  assert.equal(byRule(report, "NREA-TAURI-047")[0].severity, "critical");
  assert.equal(byRule(report, "NREA-TAURI-050")[0].severity, "high");
});

test("hardened fixture has zero findings at every severity", async () => {
  const report = await scanTauri(HARDENED_FIXTURE);
  assert.deepEqual(report.summary, { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 });
  assert.equal(report.findings.length, 0);
  assert.equal(countAtOrAbove(report.findings, "info"), 0);
  assert.equal(report.configs_parsed, 1);
  assert.equal(report.capabilities_parsed, 1);
  assert.equal(report.configs[0].with_global_tauri, false);
  assert.equal(report.configs[0].csp_present, true);
  assert.equal(report.configs[0].updater_has_pubkey, true);
});

test("CSP variants are detected for string and object policies", async () => {
  const objectDir = makeProject({
    identifier: "com.example.csp-object",
    app: {
      security: {
        freezePrototype: true,
        csp: {
          "default-src": "'self'",
          "script-src": ["'self'", "'unsafe-eval'", "'unsafe-inline'", "https://*"]
        }
      }
    }
  });
  const objectReport = await scanTauri(objectDir);
  const objectRules = rulesOf(objectReport);
  assert.equal(objectRules.has("NREA-TAURI-003"), true);
  assert.equal(byRule(objectReport, "NREA-TAURI-003")[0].severity, "high");
  assert.equal(byRule(objectReport, "NREA-TAURI-004")[0].severity, "medium");
  assert.equal(byRule(objectReport, "NREA-TAURI-005")[0].severity, "medium");
  assert.equal(objectRules.has("NREA-TAURI-002"), false);

  const stringDir = makeProject({
    identifier: "com.example.csp-string",
    app: {
      security: {
        freezePrototype: true,
        csp: "default-src *; script-src 'unsafe-eval'; style-src 'self' 'unsafe-inline'"
      }
    }
  });
  const stringReport = await scanTauri(stringDir);
  const stringRules = rulesOf(stringReport);
  assert.equal(stringRules.has("NREA-TAURI-003"), true);
  assert.equal(stringRules.has("NREA-TAURI-004"), true);
  assert.equal(stringRules.has("NREA-TAURI-005"), true);

  const strictDir = makeProject({
    identifier: "com.example.csp-strict",
    app: {
      security: {
        freezePrototype: true,
        csp: {
          "default-src": "'self'",
          "script-src": "'self'",
          "style-src": "'self'",
          "connect-src": "ipc: http://ipc.localhost"
        }
      }
    }
  });
  const strictReport = await scanTauri(strictDir);
  for (const id of ["NREA-TAURI-002", "NREA-TAURI-003", "NREA-TAURI-004", "NREA-TAURI-005"]) {
    assert.equal(rulesOf(strictReport).has(id), false, `strict CSP should not trigger ${id}`);
  }
});

test("config parsing fails closed on malformed, oversized, unsupported and missing config", async () => {
  const malformedDir = makeProject("{ this is not valid json");
  const malformed = await scanTauri(malformedDir);
  assert.equal(byRule(malformed, "NREA-TAURI-016")[0].severity, "high");
  assert.equal(malformed.configs_parsed, 0);
  assert.ok(malformed.notes.some((note) => /fail-closed/i.test(note)));

  const json5Dir = makeProject("{ identifier: 'com.example.json5', app: { withGlobalTauri: true } }", {
    "src-tauri/tauri.conf.json5": "{ identifier: 'com.example.json5' }\n"
  });
  rmSync(path.join(json5Dir, "src-tauri", "tauri.conf.json"));
  const json5 = await scanTauri(json5Dir);
  assert.equal(byRule(json5, "NREA-TAURI-017")[0].severity, "medium");
  assert.equal(json5.configs_parsed, 0);
  assert.ok(json5.notes.some((note) => /not parsed|uninspected/i.test(note)));

  const oversizedDir = makeProject({
    identifier: "com.example.oversized",
    app: { security: { csp: "'self'", freezePrototype: true } },
    padding: "x".repeat(2048)
  });
  const oversized = await scanTauri(oversizedDir, { limits: { maxConfigBytes: 128 } });
  assert.equal(byRule(oversized, "NREA-TAURI-016")[0].severity, "high");
  assert.match(byRule(oversized, "NREA-TAURI-016")[0].evidence, /exceeds limit/);

  const emptyDir = makeCaseDir();
  writeFiles(emptyDir, { "README.txt": "No Tauri config here.\n" });
  const empty = await scanTauri(emptyDir);
  assert.equal(empty.findings.length, 0);
  assert.ok(empty.notes.some((note) => /no Tauri configuration file found/i.test(note)));
  assert.equal(empty.target_kind, "directory");

  const badCapDir = makeProject(
    { identifier: "com.example.badcap", app: { security: { csp: "'self'", freezePrototype: true } } },
    { "src-tauri/capabilities/broken.json": "{ not json", "src-tauri/capabilities/legacy.toml": "identifier = 'x'\n" }
  );
  const badCap = await scanTauri(badCapDir);
  assert.equal(byRule(badCap, "NREA-TAURI-037")[0].severity, "high");
  assert.equal(byRule(badCap, "NREA-TAURI-036")[0].severity, "medium");
});

test("secret values are redacted from JSON reports and CLI output", async () => {
  const secretFile = [
    PEM_HEADER,
    FAKE_KEY_BODY,
    PEM_HEADER_EC,
    FAKE_KEY_BODY,
    "-----END RSA PRIVATE KEY-----"
  ].join("\n");
  const envLine = `${["pass", "word"].join("")} = "${FAKE_PASSWORD_VALUE}"`;
  const dir = makeProject(
    { identifier: "com.example.secrets", app: { security: { csp: "'self'", freezePrototype: true } } },
    {
      "src-tauri/keys/server-signing-key.placeholder": secretFile,
      "src-tauri/config/local.env": `${envLine}\n`,
      "frontend/cloud-notes.txt": `aws = ${FAKE_CLOUD_KEY}\n`
    }
  );
  const report = await scanTauri(dir);
  assert.equal(byRule(report, "NREA-TAURI-047").length, 1);
  assert.equal(byRule(report, "NREA-TAURI-047")[0].severity, "critical");
  assert.equal(byRule(report, "NREA-TAURI-048").length, 1);
  assert.equal(byRule(report, "NREA-TAURI-048")[0].severity, "critical");
  assert.equal(byRule(report, "NREA-TAURI-049").length, 1);
  assert.match(byRule(report, "NREA-TAURI-047")[0].evidence, /value redacted/);
  const serialized = JSON.stringify(report);
  for (const value of [PEM_HEADER, PEM_HEADER_EC, FAKE_KEY_BODY, FAKE_PASSWORD_VALUE, FAKE_CLOUD_KEY]) {
    assert.equal(serialized.includes(value), false, "secret value leaked into JSON report");
  }

  const outPath = path.join(TEMP_ROOT, "redaction-report.json");
  const { out, io } = captureIo();
  const code = await runCli([dir, "--json", outPath, "--fail-on", "critical"], io);
  assert.equal(code, 1);
  const written = readFileSync(outPath, "utf8");
  const combined = `${written}\n${out.stdout}\n${out.stderr}`;
  for (const value of [PEM_HEADER, PEM_HEADER_EC, FAKE_KEY_BODY, FAKE_PASSWORD_VALUE, FAKE_CLOUD_KEY]) {
    assert.equal(combined.includes(value), false, "secret value leaked into CLI output/report file");
  }
  assert.equal(out.stdout.includes(outPath), false, "absolute output path leaked into stdout");
});

test("key material filenames and synthetic marker are reported without values", async () => {
  const marker = "DEMO_ONLY_NOT_A_REAL_SECRET_0001";
  const dir = makeProject(
    { identifier: "com.example.keys", app: { security: { csp: "'self'", freezePrototype: true } } },
    {
      "src-tauri/keys/updater.key": "placeholder only, not a real key\n",
      "src-tauri/keys/server.pem": "placeholder only, not a real certificate\n",
      "src-tauri/keys/id_rsa": "placeholder only, not a real key\n",
      "frontend/notes.txt": `marker=${marker}\n`
    }
  );
  const report = await scanTauri(dir);
  const keyFindings = byRule(report, "NREA-TAURI-050");
  assert.equal(keyFindings.length, 3);
  assert.deepEqual(
    keyFindings.map((finding) => finding.path).sort(),
    ["src-tauri/keys/id_rsa", "src-tauri/keys/server.pem", "src-tauri/keys/updater.key"]
  );
  const markerFindings = byRule(report, "NREA-TAURI-060");
  assert.equal(markerFindings.length, 1);
  assert.equal(markerFindings[0].severity, "info");
  assert.equal(JSON.stringify(report).includes(marker), false);
});

test("capability checks cover shell, filesystem, remote, defaults, wildcard targets and inline", async () => {
  const dir = makeProject(
    { identifier: "com.example.caps", app: { security: { csp: "'self'", freezePrototype: true } } },
    {
      "src-tauri/capabilities/wide.json": JSON.stringify({
        identifier: "wide",
        windows: ["*"],
        permissions: [
          "core:default",
          "shell:allow-execute",
          "http:default",
          { identifier: "fs:allow-read-file", allow: [{ path: "**" }] }
        ],
        remote: { urls: ["https://*", "http://example.invalid"] }
      })
    }
  );
  const report = await scanTauri(dir);
  assert.equal(byRule(report, "NREA-TAURI-030")[0].severity, "high");
  assert.equal(byRule(report, "NREA-TAURI-031")[0].severity, "high");
  assert.equal(byRule(report, "NREA-TAURI-032")[0].severity, "high");
  assert.equal(byRule(report, "NREA-TAURI-033")[0].severity, "low");
  assert.equal(byRule(report, "NREA-TAURI-034")[0].severity, "medium");
  assert.equal(byRule(report, "NREA-TAURI-035")[0].severity, "low");

  const narrowDir = makeProject(
    {
      identifier: "com.example.narrow",
      app: {
        security: {
          csp: "'self'",
          freezePrototype: true,
          capabilities: [
            {
              identifier: "inline-wide",
              windows: ["main"],
              permissions: ["shell:allow-execute"]
            }
          ]
        }
      }
    },
    {
      "src-tauri/capabilities/narrow.json": JSON.stringify({
        identifier: "narrow",
        windows: ["main"],
        permissions: [
          "core:event:default",
          { identifier: "fs:allow-read-file", allow: [{ path: "$APPCACHE/demo/data.json" }] }
        ],
        remote: { urls: ["https://updates.example.invalid/"] }
      })
    }
  );
  const narrowReport = await scanTauri(narrowDir);
  assert.equal(byRule(narrowReport, "NREA-TAURI-031").length, 0);
  assert.equal(byRule(narrowReport, "NREA-TAURI-032").length, 0);
  assert.equal(byRule(narrowReport, "NREA-TAURI-030").length, 1);
  assert.equal(byRule(narrowReport, "NREA-TAURI-030")[0].path, "src-tauri/tauri.conf.json");
});

test("updater checks: missing pubkey, insecure transport, http endpoint, clean config", async () => {
  const badDir = makeProject({
    identifier: "com.example.updater-bad",
    app: { security: { csp: "'self'", freezePrototype: true } },
    bundle: { createUpdaterArtifacts: true },
    plugins: {
      updater: {
        endpoints: ["http://updates.example.invalid/{{target}}/{{current_version}}"],
        dangerousInsecureTransportProtocol: true
      }
    }
  });
  const bad = await scanTauri(badDir);
  assert.equal(byRule(bad, "NREA-TAURI-008")[0].severity, "high");
  assert.equal(byRule(bad, "NREA-TAURI-009")[0].severity, "high");
  assert.equal(byRule(bad, "NREA-TAURI-010")[0].severity, "medium");

  const cleanDir = makeProject({
    identifier: "com.example.updater-clean",
    app: { security: { csp: "'self'", freezePrototype: true } },
    bundle: { createUpdaterArtifacts: true },
    plugins: {
      updater: {
        pubkey: "PUBLIC_KEY_PLACEHOLDER_NOT_SECRET",
        endpoints: ["https://updates.example.invalid/{{target}}/{{current_version}}"]
      }
    }
  });
  const clean = await scanTauri(cleanDir);
  for (const id of ["NREA-TAURI-008", "NREA-TAURI-009", "NREA-TAURI-010"]) {
    assert.equal(rulesOf(clean).has(id), false, `clean updater should not trigger ${id}`);
  }
});

test("asset protocol scope checks: broad wildcard, narrow scope, requireLiteralLeadingDot", async () => {
  const broadDir = makeProject({
    identifier: "com.example.asset-broad",
    app: {
      security: {
        csp: "'self'",
        freezePrototype: true,
        assetProtocol: { enable: true, scope: ["**"] }
      }
    }
  });
  const broad = await scanTauri(broadDir);
  assert.equal(byRule(broad, "NREA-TAURI-007")[0].severity, "high");

  const homeDir = makeProject({
    identifier: "com.example.asset-home",
    app: {
      security: {
        csp: "'self'",
        freezePrototype: true,
        assetProtocol: { enable: true, scope: ["$HOME/**/*"] }
      }
    }
  });
  const home = await scanTauri(homeDir);
  assert.equal(byRule(home, "NREA-TAURI-007")[0].severity, "high");

  const narrowDir = makeProject({
    identifier: "com.example.asset-narrow",
    app: {
      security: {
        csp: "'self'",
        freezePrototype: true,
        assetProtocol: { enable: true, scope: ["$APPCACHE/demo/**/*"] }
      }
    }
  });
  const narrow = await scanTauri(narrowDir);
  assert.equal(rulesOf(narrow).has("NREA-TAURI-007"), false);

  const dotDir = makeProject({
    identifier: "com.example.asset-dot",
    app: {
      security: {
        csp: "'self'",
        freezePrototype: true,
        assetProtocol: {
          enable: true,
          scope: { allow: ["$APPCACHE/demo/**/*"], requireLiteralLeadingDot: false }
        }
      }
    }
  });
  const dot = await scanTauri(dotDir);
  assert.equal(byRule(dot, "NREA-TAURI-007")[0].severity, "medium");
});

test("source exposure rules cover maps, frontend sources, dev config, docs, Rust, Cargo and symbols", async () => {
  const dir = makeProject(
    {
      identifier: "com.example.exposure",
      app: { security: { csp: "'self'", freezePrototype: true } }
    },
    {
      "frontend/app.js.map": JSON.stringify({ version: 3, sources: ["app.ts"], sourcesContent: ["export const x = 1;"] }),
      "frontend/plain.js.map": "{}",
      "frontend/app.tsx": "export const App = () => null;\n",
      "frontend/App.vue": "<template><div /></template>\n",
      "frontend/App.svelte": "<div />\n",
      "frontend/config/development.json": "{}\n",
      "frontend/.env.local": "DEMO_ENVIRONMENT=demo\n",
      "frontend/docs/dev-notes.md": "# notes\n",
      "frontend/internal/plan.txt": "internal\n",
      "src-tauri/src/lib.rs": "fn main() {}\n",
      "src-tauri/Cargo.toml": "[package]\nname = \"demo\"\n",
      "src-tauri/Cargo.lock": "version = 4\n",
      "debug/app.pdb": "placeholder\n",
      "debug/app.dSYM/Contents/Info.plist": "<plist />\n"
    }
  );
  const report = await scanTauri(dir);
  const maps = byRule(report, "NREA-TAURI-040");
  assert.equal(maps.length, 2);
  assert.equal(maps.find((finding) => finding.path === "frontend/app.js.map").severity, "high");
  assert.equal(maps.find((finding) => finding.path === "frontend/plain.js.map").severity, "medium");
  assert.equal(byRule(report, "NREA-TAURI-041").length, 3);
  assert.equal(byRule(report, "NREA-TAURI-042").length, 2);
  assert.equal(byRule(report, "NREA-TAURI-043").length, 2);
  assert.equal(byRule(report, "NREA-TAURI-044")[0].path, "src-tauri/src/lib.rs");
  assert.equal(byRule(report, "NREA-TAURI-045").length, 2);
  assert.equal(byRule(report, "NREA-TAURI-046").length, 2);
});

test("hostile oversized and binary files are bounded and skipped", async () => {
  const dir = makeProject(
    { identifier: "com.example.limits", app: { security: { csp: "'self'", freezePrototype: true } } },
    {
      "frontend/a.txt": "small text a\n",
      "frontend/b.txt": "small text b\n",
      "frontend/c.txt": "small text c\n",
      "frontend/oversized.map": `{"version":3,"sources":["x.ts"],"sourcesContent":["${"y".repeat(200)}"]}`,
      "frontend/binary.txt": Buffer.from([0x41, 0x00, 0x42, 0x00, 0x43]),
      "frontend/large.txt": "z".repeat(300),
      "frontend/z-small.txt": "small text z\n"
    }
  );
  const report = await scanTauri(dir, {
    limits: { maxTextBytes: 128, maxTextFiles: 3, maxTotalTextBytes: 4096 }
  });
  assert.ok(report.text.files_scanned <= 3);
  assert.ok(report.text.skipped_size_limit >= 2);
  assert.ok(report.text.skipped_binary >= 1);
  assert.ok(report.text.skipped_file_budget >= 1);
  assert.ok(report.notes.some((note) => /text extraction bounds skipped/i.test(note)));
  const oversizedMap = byRule(report, "NREA-TAURI-040").find((finding) => finding.path === "frontend/oversized.map");
  assert.ok(oversizedMap);
  assert.equal(oversizedMap.severity, "medium");
  assert.match(oversizedMap.evidence, /skipped/);

  const cappedDir = makeProject(
    { identifier: "com.example.filecap", app: { security: { csp: "'self'", freezePrototype: true } } },
    {
      "frontend/1.txt": "1\n",
      "frontend/2.txt": "2\n",
      "frontend/3.txt": "3\n"
    }
  );
  const capped = await scanTauri(cappedDir, { limits: { maxFiles: 2 } });
  assert.equal(capped.files_truncated, true);
  assert.equal(capped.files_audited, 2);
  assert.ok(capped.notes.some((note) => /file limit reached/i.test(note)));
});

test("path sanitization strips drive prefixes, traversal, control characters and colons", async () => {
  const windowsPath = "C:" + "\\" + ["Users", "attacker", "..", "secret", "file.txt"].join("\\");
  assert.equal(normalizeEntry(windowsPath), "Users/attacker/secret/file.txt");
  assert.equal(normalizeEntry("../../etc/passwd"), "etc/passwd");
  assert.equal(normalizeEntry("a/b:c\x01d.txt"), "a/b_c?d.txt");
  assert.equal(normalizeEntry(""), "unknown");
  assert.equal(/[\\]|\.\.|[A-Za-z]:/.test(normalizeEntry(windowsPath)), false);

  const dir = makeProject(
    { identifier: "com.example.paths", app: { security: { csp: "'self'", freezePrototype: true } } },
    { "frontend/app.ts": "export const x = 1;\n" }
  );
  const report = await scanTauri(dir);
  const serialized = JSON.stringify(report);
  assert.equal(serialized.includes(TEMP_ROOT), false);
  assert.equal(serialized.includes(dir), false);
  assert.equal(/(?<![A-Za-z0-9+.-])[A-Za-z]:[\\/]/.test(serialized), false);
  assert.equal(/C:[\\/]+Users/i.test(serialized), false);
  for (const finding of report.findings) {
    assert.equal(path.isAbsolute(finding.path), false);
    assert.equal(finding.path.includes(".."), false);
    assert.equal(finding.path.includes("\\"), false);
  }
  assert.equal(report.root_label, path.basename(dir));
});

test("CLI exit codes, report writing and usage errors", async () => {
  const outPath = path.join(TEMP_ROOT, "cli-report.json");
  const clean = captureIo();
  assert.equal(await runCli([HARDENED_FIXTURE, "--json", outPath, "--fail-on", "high"], clean.io), 0);
  assert.equal(existsSync(outPath), true);
  const written = JSON.parse(readFileSync(outPath, "utf8"));
  assert.equal(written.experimental, true);
  assert.equal(written.summary.total, 0);

  const insecureHigh = captureIo();
  assert.equal(await runCli([INSECURE_FIXTURE, "--fail-on", "high"], insecureHigh.io), 1);
  assert.match(insecureHigh.out.stderr, /at or above severity "high"/);

  const insecureNone = captureIo();
  assert.equal(await runCli([INSECURE_FIXTURE, "--fail-on", "none"], insecureNone.io), 0);

  const badLevel = captureIo();
  assert.equal(await runCli([HARDENED_FIXTURE, "--fail-on", "bogus"], badLevel.io), 2);
  assert.match(badLevel.out.stderr, /unknown --fail-on/);

  const missingTarget = captureIo();
  assert.equal(await runCli([], missingTarget.io), 2);

  const unknownOption = captureIo();
  assert.equal(await runCli([HARDENED_FIXTURE, "--nope"], unknownOption.io), 2);

  const nonexistent = captureIo();
  assert.equal(await runCli([path.join(TEMP_ROOT, "does-not-exist")], nonexistent.io), 2);

  const help = captureIo();
  assert.equal(await runCli(["--help"], help.io), 0);
  assert.match(help.out.stdout, /Usage: node scan-tauri\.mjs/);
  assert.match(help.out.stdout, /--max-configs/);
  assert.match(help.out.stdout, /--max-total-config-bytes/);

  const badLimit = captureIo();
  assert.equal(await runCli([HARDENED_FIXTURE, "--max-files", "0"], badLimit.io), 2);
  const badConfigLimit = captureIo();
  assert.equal(await runCli([HARDENED_FIXTURE, "--max-configs", "0"], badConfigLimit.io), 2);
  const badTotalConfigLimit = captureIo();
  assert.equal(await runCli([HARDENED_FIXTURE, "--max-total-config-bytes", "abc"], badTotalConfigLimit.io), 2);
  const badLimitText = captureIo();
  assert.equal(await runCli([HARDENED_FIXTURE, "--max-text-bytes", "abc"], badLimitText.io), 2);
  await assert.rejects(() => scanTauri(HARDENED_FIXTURE, { limits: { maxFiles: 0 } }), /invalid limit/);
});

test("report hygiene: schema fields, unique ids, summary consistency and no local paths", async () => {
  const report = await scanTauri(INSECURE_FIXTURE);
  assert.equal(report.schema_version, "1.0");
  assert.equal(report.tool.name, "nrea-tauri-adapter");
  assert.match(report.tool.version, /^\d+\.\d+\.\d+$/);
  assert.match(report.generated_utc, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
  assert.equal(report.experimental, true);
  assert.equal(report.root_label, "insecure");
  assert.equal(report.target_kind, "tauri-project");
  assert.deepEqual(Object.keys(report.limits).sort(), Object.keys(DEFAULT_LIMITS).sort());
  assert.equal(report.summary.total, report.findings.length);
  assert.deepEqual(report.summary, summarizeFindings(report.findings));
  const ids = report.findings.map((finding) => finding.id);
  assert.equal(new Set(ids).size, ids.length, "finding ids must be unique");
  for (const finding of report.findings) {
    for (const key of ["id", "rule_id", "title", "severity", "category", "path", "origin", "evidence", "remediation"]) {
      assert.equal(typeof finding[key], "string", `finding.${key} must be a string`);
      assert.ok(finding[key].length > 0, `finding.${key} must not be empty`);
    }
    assert.equal(finding.origin, "nrea-tauri-adapter");
    assert.match(finding.rule_id, /^NREA-TAURI-\d{3}$/);
  }
  const serialized = JSON.stringify(report);
  assert.equal(serialized.includes(REPO), false);
  assert.equal(serialized.includes(TEMP_ROOT), false);
  assert.equal(/(?<![A-Za-z0-9+.-])[A-Za-z]:[\\/]/.test(serialized), false);
});

test("single config file target and platform overlay merge", async () => {
  const single = await scanTauri(path.join(HARDENED_FIXTURE, "src-tauri", "tauri.conf.json"));
  assert.equal(single.target_kind, "tauri-config-file");
  assert.equal(single.configs_parsed, 1);
  assert.equal(single.summary.total, 0);

  const overlayDir = makeProject(
    {
      identifier: "com.example.overlay",
      app: { security: { csp: "'self'", freezePrototype: true } }
    },
    {
      "src-tauri/tauri.windows.conf.json": JSON.stringify({ app: { withGlobalTauri: true } }),
      "src-tauri/tauri.linux.conf.json": JSON.stringify({ app: { security: { csp: null } } })
    }
  );
  const overlay = await scanTauri(overlayDir);
  const withGlobal = byRule(overlay, "NREA-TAURI-001");
  assert.equal(withGlobal.length, 1);
  assert.equal(withGlobal[0].path, "src-tauri/tauri.windows.conf.json");
  assert.equal(byRule(overlay, "NREA-TAURI-002").length, 1);
  assert.equal(byRule(overlay, "NREA-TAURI-002")[0].path, "src-tauri/tauri.linux.conf.json");
  assert.ok(overlay.notes.some((note) => /merged with/i.test(note)));
});

test("config count and aggregate byte limits bound parsing and fail closed honestly", async () => {
  const manyDir = makeCaseDir();
  const cleanConfig = `${JSON.stringify({
    identifier: "com.example.many",
    app: { security: { csp: "'self'", freezePrototype: true } }
  })}\n`;
  const manyFiles = {};
  for (let i = 0; i < 70; i += 1) {
    manyFiles[`src-tauri/pkg-${String(i).padStart(2, "0")}/tauri.conf.json`] = cleanConfig;
  }
  writeFiles(manyDir, manyFiles);
  writeFileSync(
    path.join(manyDir, "src-tauri", "pkg-10", "tauri.conf.json"),
    `${JSON.stringify({ identifier: "com.example.skipped", app: { withGlobalTauri: true } })}\n`
  );

  const capped = await scanTauri(manyDir, { limits: { maxConfigs: 5 } });
  assert.equal(capped.configs_found, 70);
  assert.equal(capped.configs_parsed, 5);
  assert.equal(capped.configs_truncated, true);
  assert.equal(capped.configs_skipped_limit, 65);
  assert.equal(capped.configs_skipped_byte_budget, 0);
  assert.equal(capped.configs.length, 5);
  assert.deepEqual(
    capped.configs.map((entry) => entry.path),
    [0, 1, 2, 3, 4].map((i) => `src-tauri/pkg-${String(i).padStart(2, "0")}/tauri.conf.json`)
  );
  assert.equal(byRule(capped, "NREA-TAURI-001").length, 0);
  const limitFinding = byRule(capped, "NREA-TAURI-016")[0];
  assert.equal(limitFinding.severity, "high");
  assert.match(limitFinding.evidence, /--max-configs 5/);
  assert.ok(capped.notes.some((note) => /config limit reached/i.test(note)));
  const cappedAgain = await scanTauri(manyDir, { limits: { maxConfigs: 5 } });
  assert.deepEqual(capped.configs, cappedAgain.configs);
  assert.deepEqual(capped.findings, cappedAgain.findings);

  const defaultCapped = await scanTauri(manyDir);
  assert.equal(defaultCapped.configs_found, 70);
  assert.equal(defaultCapped.configs_parsed, DEFAULT_LIMITS.maxConfigs);
  assert.equal(defaultCapped.configs_truncated, true);
  assert.equal(defaultCapped.configs_skipped_limit, 70 - DEFAULT_LIMITS.maxConfigs);
  assert.equal(defaultCapped.configs.length, DEFAULT_LIMITS.maxConfigs);
  assert.equal(byRule(defaultCapped, "NREA-TAURI-016")[0].severity, "high");

  const byteDir = makeCaseDir();
  const byteFiles = {};
  for (let i = 0; i < 6; i += 1) {
    byteFiles[`src-tauri/b-${i}/tauri.conf.json`] = `${JSON.stringify({
      identifier: `com.example.bytes${i}`,
      app: { security: { csp: "'self'", freezePrototype: true } },
      padding: "x".repeat(200)
    })}\n`;
  }
  writeFiles(byteDir, byteFiles);
  const perConfigBytes = Buffer.byteLength(byteFiles["src-tauri/b-0/tauri.conf.json"]);
  const totalLimit = perConfigBytes * 2 + 1;
  const byteCapped = await scanTauri(byteDir, {
    limits: { maxConfigBytes: 1024, maxTotalConfigBytes: totalLimit }
  });
  assert.equal(byteCapped.configs_found, 6);
  assert.equal(byteCapped.configs_parsed, 2);
  assert.equal(byteCapped.configs_truncated, true);
  assert.equal(byteCapped.configs_skipped_byte_budget, 4);
  assert.equal(byteCapped.config_bytes_parsed, perConfigBytes * 2);
  assert.ok(byteCapped.config_bytes_parsed <= totalLimit);
  assert.equal(byteCapped.configs.length, 2);
  const byteFinding = byRule(byteCapped, "NREA-TAURI-016")[0];
  assert.equal(byteFinding.severity, "high");
  assert.match(byteFinding.evidence, /--max-total-config-bytes/);
  assert.ok(byteCapped.notes.some((note) => /config total byte limit reached/i.test(note)));

  const cliReportPath = path.join(TEMP_ROOT, "config-limit-report.json");
  const cli = captureIo();
  assert.equal(
    await runCli(
      [manyDir, "--json", cliReportPath, "--max-configs", "3", "--max-total-config-bytes", "100000", "--fail-on", "none"],
      cli.io
    ),
    0
  );
  const cliReport = JSON.parse(readFileSync(cliReportPath, "utf8"));
  assert.equal(cliReport.limits.maxConfigs, 3);
  assert.equal(cliReport.limits.maxTotalConfigBytes, 100000);
  assert.equal(cliReport.configs_parsed, 3);
  assert.equal(cliReport.configs_truncated, true);
  assert.equal(cliReport.configs_skipped_limit, 67);
  assert.equal(byRule(cliReport, "NREA-TAURI-016")[0].severity, "high");
});

test("temporary directories created by tests are removed", () => {
  const scratch = makeCaseDir();
  writeFiles(scratch, { "file.txt": "temporary\n" });
  assert.equal(existsSync(scratch), true);
  rmSync(scratch, { recursive: true, force: true });
  assert.equal(existsSync(scratch), false);
  assert.equal(existsSync(TEMP_ROOT), true);
});
