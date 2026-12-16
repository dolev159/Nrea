// Tests for the optional NREA Electron/ASAR adapter.
// Usage (from repo root): node --test integrations/electron/scan-asar.test.mjs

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
  countAtOrAbove,
  isDevConfigEntry,
  isInternalDocEntry,
  isShippedSourceEntry,
  isSourceMapEntry,
  resolveAsarModule,
  scanRelease
} from "./scan-asar.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, "..", "..");
const FIXTURE_DIR = path.join(REPO_ROOT, "fixtures", "electron-demo");
const FIXTURE_ASAR = path.join(FIXTURE_DIR, "resources", "app.asar");
const SCAN_SCRIPT = path.join(HERE, "scan-asar.mjs");
const MARKER = "DEMO_ONLY_NOT_A_REAL_SECRET_0000";

const { mod: asar } = await resolveAsarModule();

const TEMP_DIRS = [];

function makeTemp(t, prefix = "nrea-asar-test-") {
  const dir = mkdtempSync(path.join(tmpdir(), prefix));
  TEMP_DIRS.push(dir);
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

async function makeArchive(tempRoot, relOut, files) {
  const srcDir = path.join(tempRoot, `src-${Math.random().toString(36).slice(2)}`);
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(srcDir, ...rel.split("/"));
    mkdirSync(path.dirname(abs), { recursive: true });
    writeFileSync(abs, content, "utf8");
  }
  const out = path.join(tempRoot, ...relOut.split("/"));
  mkdirSync(path.dirname(out), { recursive: true });
  await asar.createPackageWithOptions(srcDir, out, { dot: true });
  return out;
}

const CLEAN_FILES = {
  "package.json": '{"name":"clean-demo","version":"1.0.0","main":"main.js"}\n',
  "main.js": 'console.log("clean synthetic app");\n',
  "renderer.js": "// renderer helper\n"
};

test("entry classifiers match Electron exposure patterns", () => {
  assert.equal(isSourceMapEntry("app.js.map"), true);
  assert.equal(isSourceMapEntry("app.json"), false);

  assert.equal(isShippedSourceEntry("src/pricing.js"), true);
  assert.equal(isShippedSourceEntry("nested/src/app.mjs"), true);
  assert.equal(isShippedSourceEntry("src/legacy/LicenseValidator.java"), true);
  assert.equal(isShippedSourceEntry("main.js"), false);
  assert.equal(isShippedSourceEntry("renderer.js"), false);

  assert.equal(isDevConfigEntry("config/dev.json"), true);
  assert.equal(isDevConfigEntry("config/development.json"), true);
  assert.equal(isDevConfigEntry("settings.Development.json"), true);
  assert.equal(isDevConfigEntry("config/local.env"), true);
  assert.equal(isDevConfigEntry(".env"), true);
  assert.equal(isDevConfigEntry("config/prod.json"), false);
  assert.equal(isDevConfigEntry("device.json"), false);

  assert.equal(isInternalDocEntry("docs/dev-notes.md"), true);
  assert.equal(isInternalDocEntry("docs/design-notes.md"), true);
  assert.equal(isInternalDocEntry("internal/roadmap.txt"), true);
  assert.equal(isInternalDocEntry("README.md"), false);
});

test("fixture ASAR: reports map, source, dev config, docs and marker findings", async () => {
  const report = await scanRelease(FIXTURE_DIR);
  assert.equal(report.experimental, true);
  assert.equal(report.root_label, "electron-demo");
  assert.equal(report.target_kind, "release-directory");
  assert.equal(report.archives_found, 1);
  assert.equal(report.archives_scanned, 1);
  assert.equal(report.archives_truncated, false);
  assert.equal(report.asar_module.name, "@electron/asar");
  assert.equal(report.asar_module.license, "MIT");
  assert.match(report.asar_module.version, /^\d+\.\d+\.\d+/);

  const archive = report.archives[0];
  assert.equal(archive.path, "resources/app.asar");
  assert.equal(archive.entries_total, 9);
  assert.equal(archive.entries_scanned, 9);
  assert.equal(archive.entries_truncated, false);
  assert.equal(archive.text.files_scanned, 9);
  assert.equal(archive.text.skipped_size_limit, 0);
  assert.equal(archive.text.skipped_file_budget, 0);
  assert.equal(archive.text.skipped_byte_budget, 0);
  assert.equal(archive.text.skipped_read_error, 0);

  const byRule = (rule) =>
    report.findings.filter((finding) => finding.rule_id === rule).map((finding) => finding.path);

  assert.deepEqual(byRule("NREA-ASAR-001"), ["resources/app.asar!app.js.map"]);
  assert.deepEqual(byRule("NREA-ASAR-002").sort(), [
    "resources/app.asar!src/legacy/LicenseValidator.java",
    "resources/app.asar!src/pricing.js"
  ]);
  assert.deepEqual(byRule("NREA-ASAR-003").sort(), [
    "resources/app.asar!config/dev.json",
    "resources/app.asar!config/local.env"
  ]);
  assert.deepEqual(byRule("NREA-ASAR-004"), ["resources/app.asar!docs/dev-notes.md"]);
  assert.deepEqual(byRule("NREA-ASAR-005"), []);
  assert.deepEqual(byRule("NREA-ASAR-006").sort(), [
    "resources/app.asar!config/dev.json",
    "resources/app.asar!config/local.env",
    "resources/app.asar!docs/dev-notes.md"
  ]);

  const mapFinding = report.findings.find((finding) => finding.rule_id === "NREA-ASAR-001");
  assert.equal(mapFinding.severity, "high");
  assert.match(mapFinding.evidence, /sourcesContent entries: 1/);
  const markerFinding = report.findings.find((finding) => finding.rule_id === "NREA-ASAR-006");
  assert.equal(markerFinding.severity, "info");
  assert.equal(markerFinding.origin, "nrea-electron-asar-adapter");

  assert.deepEqual(report.summary, { critical: 0, high: 5, medium: 1, low: 0, info: 3, total: 9 });
  assert.equal(countAtOrAbove(report.findings, "high"), 5);
  assert.equal(countAtOrAbove(report.findings, "critical"), 0);
  assert.equal(countAtOrAbove(report.findings, "info"), 9);
  assert.equal(countAtOrAbove(report.findings, "none"), 0);

  const serialized = JSON.stringify(report);
  assert.equal(/C:[\\/]+Users/i.test(serialized), false);
  assert.equal(serialized.includes(REPO_ROOT), false);
  assert.equal(serialized.includes(REPO_ROOT.replace(/\\/g, "\\\\")), false);
});

test("scanning a single .asar file uses the archive basename as label", async () => {
  const report = await scanRelease(FIXTURE_ASAR);
  assert.equal(report.target_kind, "asar-archive");
  assert.equal(report.root_label, "app.asar");
  assert.equal(report.archives_found, 1);
  assert.equal(report.archives[0].path, "app.asar");
  assert.ok(report.findings.length > 0);
  for (const finding of report.findings) {
    assert.ok(finding.path.startsWith("app.asar!"), finding.path);
  }
});

test("CLI writes JSON, gates on --fail-on, and handles usage errors", (t) => {
  const tempRoot = makeTemp(t);
  const reportPath = path.join(tempRoot, "asar-report.json");

  const gated = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, FIXTURE_DIR, "--json", reportPath, "--fail-on", "high"],
    { encoding: "utf8", windowsHide: true }
  );
  assert.equal(gated.status, 1, gated.stderr);
  assert.match(gated.stdout, /1\/1 archive\(s\), 9 finding\(s\)/);
  assert.match(gated.stderr, /at or above severity "high"/);
  assert.equal(existsSync(reportPath), true);
  const reportText = readFileSync(reportPath, "utf8");
  const report = JSON.parse(reportText);
  assert.equal(report.summary.total, 9);
  assert.equal(/C:[\\/]+Users/i.test(reportText), false);
  assert.equal(reportText.includes(REPO_ROOT.replace(/\\/g, "\\\\")), false);

  const criticalOnly = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, FIXTURE_DIR, "--fail-on", "critical"],
    { encoding: "utf8", windowsHide: true }
  );
  assert.equal(criticalOnly.status, 0, criticalOnly.stderr);
  assert.match(criticalOnly.stdout, /9 finding\(s\)/);

  const noneThreshold = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, FIXTURE_DIR, "--fail-on", "none"],
    { encoding: "utf8", windowsHide: true }
  );
  assert.equal(noneThreshold.status, 0, noneThreshold.stderr);

  const badThreshold = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, FIXTURE_DIR, "--fail-on", "bogus"],
    { encoding: "utf8", windowsHide: true }
  );
  assert.equal(badThreshold.status, 2);
  assert.match(badThreshold.stderr, /unknown --fail-on/);

  const missingTarget = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, path.join(tempRoot, "does-not-exist")],
    { encoding: "utf8", windowsHide: true }
  );
  assert.equal(missingTarget.status, 2);
  assert.match(missingTarget.stderr, /target not found/);
});

test("clean synthetic ASAR has zero findings and CLI exits 0", async (t) => {
  const tempRoot = makeTemp(t);
  const releaseDir = path.join(tempRoot, "release");
  await makeArchive(releaseDir, "resources/app.asar", CLEAN_FILES);

  const report = await scanRelease(releaseDir);
  assert.equal(report.archives_scanned, 1);
  assert.equal(report.archives[0].entries_total, 3);
  assert.deepEqual(report.findings, []);
  assert.equal(report.summary.total, 0);

  const jsonPath = path.join(tempRoot, "clean-report.json");
  const run = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, releaseDir, "--json", jsonPath],
    { encoding: "utf8", windowsHide: true }
  );
  assert.equal(run.status, 0, run.stderr);
  assert.match(run.stdout, /0 finding\(s\)/);
  const written = JSON.parse(readFileSync(jsonPath, "utf8"));
  assert.deepEqual(written.findings, []);
});

test("embedded private key and credential patterns are critical and redacted", async (t) => {
  const tempRoot = makeTemp(t);
  const releaseDir = path.join(tempRoot, "release");
  // Assembled at runtime so the synthetic test markers never appear verbatim in repo files.
  const pem = ["-----BEGIN ", "RSA PRIVATE KEY-----"].join("");
  const assignment = ['api_key = "', "synthetic_placeholder_value_1234567890", '"'].join("");
  const cloudKey = ["AKIA", "Z7Q2LMN4PRSTUVWX"].join("");
  const markerLine = `marker: ${MARKER}`;

  await makeArchive(releaseDir, "resources/app.asar", {
    "config/prod.txt": `${pem}\n${assignment}\n${cloudKey}\n`,
    "main.js": CLEAN_FILES["main.js"],
    "notes.txt": `${markerLine}\n`
  });

  const report = await scanRelease(releaseDir);
  const secretFindings = report.findings.filter((finding) => finding.rule_id === "NREA-ASAR-005");
  assert.equal(secretFindings.length, 1);
  assert.equal(secretFindings[0].path, "resources/app.asar!config/prod.txt");
  assert.equal(secretFindings[0].severity, "critical");
  assert.match(secretFindings[0].evidence, /value redacted/);
  assert.match(secretFindings[0].evidence, /PEM private-key header/);
  assert.match(secretFindings[0].evidence, /cloud access key pattern/);
  assert.match(secretFindings[0].evidence, /secret-like assignment/);

  const markerFindings = report.findings.filter((finding) => finding.rule_id === "NREA-ASAR-006");
  assert.equal(markerFindings.length, 1);
  assert.equal(markerFindings[0].path, "resources/app.asar!notes.txt");
  assert.equal(markerFindings[0].severity, "info");

  const serialized = JSON.stringify(report);
  assert.equal(serialized.includes("synthetic_placeholder_value_1234567890"), false);
  assert.equal(serialized.includes(pem), false);
  assert.equal(serialized.includes(cloudKey), false);
  assert.equal(countAtOrAbove(report.findings, "critical"), 1);

  const jsonPath = path.join(tempRoot, "secret-report.json");
  const run = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, releaseDir, "--json", jsonPath, "--fail-on", "high"],
    { encoding: "utf8", windowsHide: true }
  );
  assert.equal(run.status, 1);
  const written = readFileSync(jsonPath, "utf8");
  assert.equal(written.includes("synthetic_placeholder_value_1234567890"), false);
  assert.equal(written.includes(pem), false);
});

test("entry and text bounds are enforced and reported", async (t) => {
  const tempRoot = makeTemp(t);
  const releaseDir = path.join(tempRoot, "release");
  const markerText = `marker: ${MARKER}\n`;
  await makeArchive(releaseDir, "resources/app.asar", {
    "a-large.txt": `${"x".repeat(200)}\n`,
    "b-small.txt": markerText,
    "c-small.txt": markerText,
    "d-small.txt": markerText,
    "e-small.txt": markerText
  });

  const entryBounded = await scanRelease(releaseDir, {
    limits: { maxEntries: 3, maxTextFiles: 1, maxTextBytes: 64 }
  });
  const archive1 = entryBounded.archives[0];
  assert.equal(archive1.entries_total, 5);
  assert.equal(archive1.entries_scanned, 3);
  assert.equal(archive1.entries_truncated, true);
  assert.equal(archive1.text.files_scanned, 1);
  assert.equal(archive1.text.skipped_size_limit, 1);
  assert.equal(archive1.text.skipped_file_budget, 1);
  assert.equal(archive1.text.skipped_byte_budget, 0);
  assert.deepEqual(
    entryBounded.findings.map((finding) => `${finding.rule_id}:${finding.path}`),
    ["NREA-ASAR-006:resources/app.asar!b-small.txt"]
  );
  assert.ok(entryBounded.notes.some((note) => note.includes("entry limit reached")));
  assert.ok(entryBounded.notes.some((note) => note.includes("text extraction bounds skipped 2")));

  const byteBounded = await scanRelease(releaseDir, {
    limits: { maxEntries: 10, maxTextFiles: 10, maxTextBytes: 1000, maxTotalTextBytes: 50 }
  });
  const archive2 = byteBounded.archives[0];
  assert.equal(archive2.entries_truncated, false);
  assert.equal(archive2.text.files_scanned, 1);
  assert.equal(archive2.text.bytes_scanned, markerText.length);
  assert.equal(archive2.text.skipped_byte_budget, 4);
  assert.deepEqual(
    byteBounded.findings.map((finding) => `${finding.rule_id}:${finding.path}`),
    ["NREA-ASAR-006:resources/app.asar!b-small.txt"]
  );
  assert.ok(byteBounded.notes.some((note) => note.includes("byte_budget=4")));
});

test("archive count and search depth bounds are enforced", async (t) => {
  const tempRoot = makeTemp(t);
  const releaseDir = path.join(tempRoot, "release");
  await makeArchive(releaseDir, "resources/a.asar", CLEAN_FILES);
  await makeArchive(releaseDir, "resources/b.asar", CLEAN_FILES);

  const limited = await scanRelease(releaseDir, { limits: { maxArchives: 1 } });
  assert.equal(limited.archives_found, 2);
  assert.equal(limited.archives_scanned, 1);
  assert.equal(limited.archives_truncated, true);
  assert.equal(limited.archives[0].path, "resources/a.asar");
  assert.ok(limited.notes.some((note) => note.includes("archive limit reached")));
  assert.equal(JSON.stringify(limited).includes(tempRoot), false);
  assert.equal(JSON.stringify(limited).includes(tempRoot.replace(/\\/g, "\\\\")), false);

  const shallow = await scanRelease(releaseDir, { limits: { maxSearchDepth: 0 } });
  assert.equal(shallow.archives_found, 0);
  assert.equal(shallow.archives_scanned, 0);
  assert.deepEqual(shallow.findings, []);
  assert.ok(shallow.notes.some((note) => note.includes("no .asar archives found")));

  const shallowRun = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, releaseDir, "--max-search-depth", "0"],
    { encoding: "utf8", windowsHide: true }
  );
  assert.equal(shallowRun.status, 0, shallowRun.stderr);
});

test("temporary test directories are cleaned up", () => {
  assert.ok(TEMP_DIRS.length > 0);
  for (const dir of TEMP_DIRS) {
    assert.equal(existsSync(dir), false, `temp directory was not removed: ${path.basename(dir)}`);
  }
});
