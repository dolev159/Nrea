// Tests for the optional NREA Python release-audit adapter.
// Usage (from repo root): node --test integrations/python/scan-python.test.mjs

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
  KNOWN_PYC_MAGICS,
  bytecodeInfo,
  countAtOrAbove,
  debugArtifactSeverity,
  devConfigInfo,
  extractPrintableStrings,
  findPycPathPatterns,
  isBuildMetadataEntry,
  isDevConfigEntry,
  isInternalDocEntry,
  isShippedSourceEntry,
  isTestEntry,
  isTextLikeEntry,
  normalizeEntry,
  parsePycHeader,
  scanRelease
} from "./scan-python.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, "..", "..");
const FIXTURE_DIR = path.join(REPO_ROOT, "fixtures", "python-demo");
const BUILD_SCRIPT = path.join(FIXTURE_DIR, "build_fixture.py");
const SCAN_SCRIPT = path.join(HERE, "scan-python.mjs");
function resolvePython() {
  if (process.env.NREA_PYTHON) return process.env.NREA_PYTHON;
  for (const candidate of ["python3", "python"]) {
    const probe = spawnSync(candidate, ["--version"], { encoding: "utf8", windowsHide: true });
    if (probe.status === 0) return candidate;
  }
  return "python3";
}

const PYTHON = resolvePython();
const MARKER = "DEMO_ONLY_NOT_A_REAL_SECRET_2026";

const TEMP_DIRS = [];

function makeTemp(t, prefix = "nrea-python-test-") {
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

function buildFixture(t, outName = "release") {
  const tempRoot = makeTemp(t, "nrea-python-fixture-");
  const out = path.join(tempRoot, outName);
  const run = spawnSync(PYTHON, [BUILD_SCRIPT, "--out", out], {
    cwd: REPO_ROOT,
    encoding: "utf8",
    windowsHide: true
  });
  assert.equal(run.status, 0, run.stderr || run.stdout);
  return { out, tempRoot };
}

function makePycBuffer({ magic = 3531, headerBytes = 16, flags = 3, payload } = {}) {
  const header = Buffer.alloc(headerBytes, 0);
  header.writeUInt16LE(magic, 0);
  header[2] = 0x0d;
  header[3] = 0x0a;
  if (headerBytes === 16) header.writeUInt32LE(flags, 4);
  const body =
    payload ?? Buffer.concat([Buffer.from([0xe3]), Buffer.from("synthetic-pyc-payload\0")]);
  return Buffer.concat([header, body]);
}

function makePayload(strings) {
  const parts = [Buffer.from([0xe3])];
  for (const value of strings) {
    parts.push(Buffer.from(value, "latin1"), Buffer.from([0x00]));
  }
  return Buffer.concat(parts);
}

function byRule(report, rule) {
  return report.findings.filter((finding) => finding.rule_id === rule).map((finding) => finding.path);
}

function assertNoLocalPaths(text, tempRoot) {
  assert.equal(/C:[\\/]+Users/i.test(text), false);
  assert.equal(/[A-Za-z]:[\\/]/.test(text), false);
  assert.equal(/[\x00-\x1f\x7f]/.test(text.replace(/\r?\n/g, "")), false);
  if (tempRoot) {
    assert.equal(text.includes(tempRoot), false);
    assert.equal(text.includes(tempRoot.replace(/\\/g, "\\\\")), false);
  }
  assert.equal(text.includes(REPO_ROOT), false);
  assert.equal(text.includes(REPO_ROOT.replace(/\\/g, "\\\\")), false);
}

test("classifiers match Python exposure patterns", () => {
  assert.equal(isShippedSourceEntry("app.py"), true);
  assert.equal(isShippedSourceEntry("src/pricing_engine.py"), true);
  assert.equal(isShippedSourceEntry("launcher.pyw"), true);
  assert.equal(isShippedSourceEntry("pyproject.toml"), false);

  assert.equal(isTestEntry("tests/test_pricing.py"), true);
  assert.equal(isTestEntry("test_app.py"), true);
  assert.equal(isTestEntry("pkg/app_test.py"), true);
  assert.equal(isTestEntry("conftest.py"), true);
  assert.equal(isTestEntry("app.py"), false);

  assert.equal(bytecodeInfo("pricing_engine.pyc").severity, "info");
  assert.equal(bytecodeInfo("pricing_engine.pyc").kind, "pyc");
  assert.equal(bytecodeInfo("__pycache__/pricing_engine.cpython-312.pyc").severity, "medium");
  assert.equal(bytecodeInfo("legacy.pyo").severity, "medium");
  assert.equal(bytecodeInfo("app.py"), null);

  assert.deepEqual(devConfigInfo(".env"), { severity: "high", kind: "env" });
  assert.deepEqual(devConfigInfo("config/local.env"), { severity: "high", kind: "env" });
  assert.deepEqual(devConfigInfo("config/dev.json"), { severity: "medium", kind: "dev-config" });
  assert.deepEqual(devConfigInfo("application-dev.yml"), { severity: "medium", kind: "dev-config" });
  assert.deepEqual(devConfigInfo("settings/dev.py"), { severity: "medium", kind: "dev-config" });
  assert.deepEqual(devConfigInfo("local_settings.py"), { severity: "medium", kind: "dev-config" });
  assert.equal(isDevConfigEntry("config/prod.json"), false);
  assert.equal(isDevConfigEntry("device.json"), false);

  assert.equal(isInternalDocEntry("docs/design-notes.md"), true);
  assert.equal(isInternalDocEntry("docs/readme.md"), true);
  assert.equal(isInternalDocEntry("README.md"), false);
  assert.equal(isInternalDocEntry("internal/plan.txt"), true);
  assert.equal(isInternalDocEntry("dev-notes.md"), true);
  assert.equal(isInternalDocEntry("config/dev.json"), false);

  assert.equal(debugArtifactSeverity("app.pdb"), "high");
  assert.equal(debugArtifactSeverity("app.map"), "medium");
  assert.equal(debugArtifactSeverity("app.debug"), "medium");
  assert.equal(debugArtifactSeverity("app.txt"), null);

  assert.equal(isBuildMetadataEntry("setup.py"), true);
  assert.equal(isBuildMetadataEntry("pyproject.toml"), true);
  assert.equal(isBuildMetadataEntry("pkg.egg-info/PKG-INFO"), true);
  assert.equal(isBuildMetadataEntry("app.py"), false);

  assert.equal(isTextLikeEntry(".env"), true);
  assert.equal(isTextLikeEntry("config/local.env"), true);
  assert.equal(isTextLikeEntry("app.py"), true);
  assert.equal(isTextLikeEntry("app.pyc"), false);
  assert.equal(isTextLikeEntry("PKG-INFO"), false);
});

test("fixture release: reports source, cache, test, config, docs, metadata, secret, marker and pyc path findings", async (t) => {
  const { out, tempRoot } = buildFixture(t);
  const report = await scanRelease(out);
  assert.equal(report.experimental, true);
  assert.equal(report.root_label, "release");
  assert.equal(report.target_kind, "release-directory");
  assert.equal(report.files.files_found, 12);
  assert.equal(report.files.files_scanned, 12);
  assert.equal(report.files.files_truncated, false);
  assert.equal(report.files.pycache_dirs, 1);
  assert.equal(report.files.pyc_files_found, 2);
  assert.equal(report.files.pyc_files_inspected, 2);
  assert.equal(report.files.pyc_files_uninspected, 0);
  assert.equal(report.files.text.files_scanned, 9);
  assert.ok(report.files.text.bytes_scanned > 0);
  assert.equal(
    report.files.pyc_bytes_inspected,
    report.pyc.reduce((sum, record) => sum + record.bytes, 0)
  );

  assert.equal(report.pyc.length, 2);
  const rootPyc = report.pyc.find((record) => record.path === "pricing_engine.pyc");
  const cachePyc = report.pyc.find((record) => record.path.startsWith("__pycache__/"));
  assert.ok(rootPyc, "root pricing_engine.pyc record missing");
  assert.ok(cachePyc, "cache pyc record missing");
  assert.equal(rootPyc.status, "inspected");
  assert.equal(rootPyc.invalidation_mode, "checked-hash");
  assert.equal(rootPyc.flags, 3);
  assert.equal(KNOWN_PYC_MAGICS_CHECK(rootPyc.magic), true);
  assert.match(rootPyc.python_version, /^3\.\d+$/);
  assert.ok(rootPyc.strings.path_patterns.includes("posix-home"));
  assert.ok(rootPyc.strings.path_patterns.includes("workspace-build"));
  assert.ok(rootPyc.strings.path_like_strings >= 1);
  assert.equal(cachePyc.status, "inspected");
  assert.equal(cachePyc.invalidation_mode, "checked-hash");
  assert.deepEqual(cachePyc.strings.path_patterns, []);

  assert.deepEqual(byRule(report, "NREA-PY-001").sort(), [
    "app.py",
    "src/pricing_engine.py",
    "tests/test_pricing.py"
  ]);
  const bytecodeFindings = report.findings.filter((finding) => finding.rule_id === "NREA-PY-002");
  assert.equal(bytecodeFindings.length, 2);
  assert.equal(
    bytecodeFindings.find((finding) => finding.path === "pricing_engine.pyc").severity,
    "info"
  );
  assert.equal(
    bytecodeFindings.find((finding) => finding.path.startsWith("__pycache__/")).severity,
    "medium"
  );
  assert.deepEqual(byRule(report, "NREA-PY-003"), ["tests/test_pricing.py"]);
  assert.deepEqual(byRule(report, "NREA-PY-004").sort(), [
    ".env",
    "config/dev.json",
    "config/local.env"
  ]);
  assert.deepEqual(byRule(report, "NREA-PY-005"), ["docs/design-notes.md"]);
  assert.deepEqual(byRule(report, "NREA-PY-006"), []);
  assert.deepEqual(byRule(report, "NREA-PY-007").sort(), [
    "pricing_demo.egg-info/PKG-INFO",
    "pyproject.toml"
  ]);
  assert.deepEqual(byRule(report, "NREA-PY-008"), [".env"]);
  assert.deepEqual(byRule(report, "NREA-PY-009"), []);
  assert.deepEqual(byRule(report, "NREA-PY-010").sort(), [
    ".env",
    "config/dev.json",
    "config/local.env",
    "docs/design-notes.md"
  ]);
  assert.deepEqual(byRule(report, "NREA-PY-011"), ["pricing_engine.pyc"]);

  const secretFinding = report.findings.find((finding) => finding.rule_id === "NREA-PY-008");
  assert.equal(secretFinding.severity, "high");
  assert.match(secretFinding.evidence, /value redacted/);
  assert.match(secretFinding.evidence, /secret-like assignment/);
  const pathFinding = report.findings.find((finding) => finding.rule_id === "NREA-PY-011");
  assert.equal(pathFinding.severity, "medium");
  assert.match(pathFinding.evidence, /value redacted/);
  assert.equal(pathFinding.origin, "nrea-python-release-adapter");

  assert.deepEqual(report.summary, {
    critical: 0,
    high: 6,
    medium: 5,
    low: 2,
    info: 5,
    total: 18
  });
  assert.equal(countAtOrAbove(report.findings, "high"), 6);
  assert.equal(countAtOrAbove(report.findings, "critical"), 0);
  assert.equal(countAtOrAbove(report.findings, "medium"), 11);
  assert.equal(countAtOrAbove(report.findings, "info"), 18);
  assert.equal(countAtOrAbove(report.findings, "none"), 0);
  assert.ok(report.notes.some((note) => note.includes("1 __pycache__ directory observed")));

  const serialized = JSON.stringify(report);
  assertNoLocalPaths(serialized, tempRoot);
  assert.equal(serialized.includes(MARKER), false);
  assert.equal(serialized.includes("API_KEY"), false);
  assert.equal(serialized.includes("/home/ci/build"), false);
});

// Helper used only to keep the assertion above readable.
function KNOWN_PYC_MAGICS_CHECK(magic) {
  return Object.prototype.hasOwnProperty.call(KNOWN_PYC_MAGICS, magic);
}

test("clean release has zero findings and CLI exits 0", async (t) => {
  const tempRoot = makeTemp(t);
  const releaseDir = path.join(tempRoot, "clean-release");
  writeFiles(releaseDir, {
    "config/prod.json": '{"environment":"production","currency":"USD"}\n',
    "data/balance.json": '{"startingCredits":500}\n',
    "bin/launcher.bin": "SYNTHETIC_BINARY_PLACEHOLDER\n"
  });

  const report = await scanRelease(releaseDir);
  assert.equal(report.target_kind, "release-directory");
  assert.deepEqual(report.findings, []);
  assert.equal(report.summary.total, 0);
  assert.ok(report.notes.some((note) => note.includes("no .pyc/.pyo bytecode files found")));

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

test("single .pyc: parses header, detects synthetic build path without echoing it", async (t) => {
  const { out, tempRoot } = buildFixture(t);
  const pycPath = path.join(out, "pricing_engine.pyc");
  const report = await scanRelease(pycPath);
  assert.equal(report.target_kind, "pyc-file");
  assert.equal(report.root_label, "pricing_engine.pyc");
  assert.equal(report.pyc.length, 1);
  const record = report.pyc[0];
  assert.equal(record.status, "inspected");
  assert.equal(record.invalidation_mode, "checked-hash");
  assert.equal(record.flags, 3);
  assert.equal(KNOWN_PYC_MAGICS[record.magic].version, record.python_version);
  assert.equal(record.header_bytes, 16);
  assert.ok(record.strings.path_patterns.includes("posix-home"));
  assert.ok(record.strings.path_patterns.includes("workspace-build"));
  assert.ok(record.strings.path_like_strings >= 1);
  assert.deepEqual(byRule(report, "NREA-PY-002"), ["pricing_engine.pyc"]);
  assert.deepEqual(byRule(report, "NREA-PY-011"), ["pricing_engine.pyc"]);
  assert.equal(report.summary.high, 0);
  assert.equal(report.summary.medium, 1);
  assert.equal(report.summary.info, 1);
  const serialized = JSON.stringify(report);
  assertNoLocalPaths(serialized, tempRoot);
  assert.equal(serialized.includes("/home/ci"), false);
  assert.equal(serialized.includes("build/pricing_engine.py"), false);
});

test("synthetic pyc headers: timestamp, legacy 12/8-byte, hash modes and path labels", (t) => {
  const tempRoot = makeTemp(t);
  const releaseDir = path.join(tempRoot, "release");
  mkdirSync(releaseDir, { recursive: true });

  const winPath = ["C:", "\\", "build", "\\", "agent", "\\", "app.py"].join("");
  const timestampPyc = makePycBuffer({
    flags: 0,
    payload: makePayload(["co_name", winPath, "identifier"])
  });
  const uncheckedPyc = makePycBuffer({
    flags: 1,
    payload: makePayload(["unchecked", "/workspace/repo/tool.py"])
  });
  const legacy12 = makePycBuffer({
    magic: 3379,
    headerBytes: 12,
    payload: makePayload(["legacy", "/home/dev/project/app.py"])
  });
  const legacy8 = makePycBuffer({
    magic: 3180,
    headerBytes: 8,
    payload: makePayload(["legacy", "plain-identifier"])
  });
  writeFileSync(path.join(releaseDir, "timestamp.pyc"), timestampPyc);
  writeFileSync(path.join(releaseDir, "unchecked.pyc"), uncheckedPyc);
  writeFileSync(path.join(releaseDir, "legacy12.pyc"), legacy12);
  writeFileSync(path.join(releaseDir, "legacy8.pyc"), legacy8);

  const h1 = parsePycHeader(timestampPyc);
  assert.equal(h1.ok, true);
  assert.equal(h1.invalidationMode, "timestamp");
  assert.equal(h1.flags, 0);
  const h2 = parsePycHeader(uncheckedPyc);
  assert.equal(h2.ok, true);
  assert.equal(h2.invalidationMode, "unchecked-hash");
  assert.equal(h2.flags, 1);
  const h3 = parsePycHeader(legacy12);
  assert.equal(h3.ok, true);
  assert.equal(h3.version, "3.6");
  assert.equal(h3.headerBytes, 12);
  assert.equal(h3.invalidationMode, "timestamp-legacy-12");
  const h4 = parsePycHeader(legacy8);
  assert.equal(h4.ok, true);
  assert.equal(h4.version, "3.2");
  assert.equal(h4.headerBytes, 8);
  assert.equal(h4.invalidationMode, "timestamp-legacy-8");
  const badFlags = parsePycHeader(makePycBuffer({ flags: 2 }));
  assert.equal(badFlags.ok, false);
  assert.match(badFlags.error, /invalid PEP 552 pyc flags/);
  const badMagic = parsePycHeader(Buffer.from([0x34, 0x12, 0x0d, 0x0a]));
  assert.equal(badMagic.ok, false);
  assert.match(badMagic.error, /unsupported Python bytecode magic/);
  const tooSmall = parsePycHeader(Buffer.from([0x01, 0x02]));
  assert.equal(tooSmall.ok, false);
  assert.match(tooSmall.error, /too small/);

  return scanRelease(releaseDir).then((report) => {
    const byPath = new Map(report.pyc.map((record) => [record.path, record]));
    assert.equal(byPath.get("timestamp.pyc").invalidation_mode, "timestamp");
    assert.deepEqual(byPath.get("timestamp.pyc").strings.path_patterns, ["windows-drive"]);
    assert.equal(byPath.get("unchecked.pyc").invalidation_mode, "unchecked-hash");
    assert.ok(byPath.get("unchecked.pyc").strings.path_patterns.includes("workspace-build"));
    assert.equal(byPath.get("legacy12.pyc").python_version, "3.6");
    assert.ok(byPath.get("legacy12.pyc").strings.path_patterns.includes("posix-home"));
    assert.equal(byPath.get("legacy8.pyc").python_version, "3.2");
    assert.deepEqual(byPath.get("legacy8.pyc").strings.path_patterns, []);
    assert.deepEqual(byRule(report, "NREA-PY-011").sort(), [
      "legacy12.pyc",
      "timestamp.pyc",
      "unchecked.pyc"
    ]);
    const serialized = JSON.stringify(report);
    assertNoLocalPaths(serialized, tempRoot);
    assert.equal(serialized.includes(winPath), false);
    assert.equal(serialized.includes("/workspace/repo"), false);
    assert.equal(serialized.includes("/home/dev/project"), false);
  });
});

test("unsupported and corrupt pyc files fail closed with high findings and notes", async (t) => {
  const tempRoot = makeTemp(t);
  const releaseDir = path.join(tempRoot, "release");
  writeFiles(releaseDir, {
    "unsupported.pyc": Buffer.concat([Buffer.from([0x34, 0x12, 0x0d, 0x0a]), Buffer.from("payload")]),
    "truncated.pyc": Buffer.from([0xcb, 0x0d]),
    "badflags.pyc": makePycBuffer({ flags: 0x10 }),
    "empty.pyc": makePycBuffer({ payload: Buffer.alloc(0) }),
    "notcode.pyc": makePycBuffer({ payload: Buffer.from("Xnot-a-code-object\0") })
  });

  const report = await scanRelease(releaseDir);
  assert.equal(report.files.pyc_files_found, 5);
  assert.equal(report.files.pyc_files_inspected, 0);
  assert.equal(report.files.pyc_files_uninspected, 5);
  for (const record of report.pyc) {
    assert.equal(record.status, "uninspected");
    assert.match(record.sha256, /^[0-9a-f]{64}$/);
    assert.equal(typeof record.error, "string");
    assert.ok(record.error.length > 0);
  }
  const auditFindings = report.findings.filter((finding) => finding.rule_id === "NREA-PY-009");
  assert.equal(auditFindings.length, 5);
  for (const finding of auditFindings) {
    assert.equal(finding.severity, "high");
    assert.match(finding.evidence, /not audited/);
    assert.match(finding.evidence, /not claimed clean/);
  }
  const notes = report.notes.join("\n");
  assert.match(notes, /unsupported Python bytecode magic/);
  assert.match(notes, /too small/);
  assert.match(notes, /invalid PEP 552 pyc flags/);
  assert.match(notes, /no marshal payload/);
  assert.match(notes, /code object marker/);
  assert.equal(countAtOrAbove(report.findings, "high"), 5);
  assertNoLocalPaths(JSON.stringify(report), tempRoot);

  const single = await scanRelease(path.join(releaseDir, "unsupported.pyc"));
  assert.equal(single.target_kind, "pyc-file");
  assert.equal(single.summary.high, 1);
  assert.equal(single.pyc[0].status, "uninspected");
  assert.ok(single.notes.some((note) => note.includes("unsupported Python bytecode magic")));
});

test("pyc size limits and printable-string bounds are enforced", async (t) => {
  const tempRoot = makeTemp(t);
  const releaseDir = path.join(tempRoot, "release");
  mkdirSync(releaseDir, { recursive: true });
  const bigPyc = makePycBuffer({
    payload: Buffer.concat([Buffer.from([0xe3]), Buffer.alloc(400, 0x41)])
  });
  writeFileSync(path.join(releaseDir, "big.pyc"), bigPyc);

  const oversized = await scanRelease(releaseDir, { limits: { maxPycBytes: 64 } });
  assert.equal(oversized.pyc.length, 1);
  assert.equal(oversized.pyc[0].status, "uninspected");
  assert.match(oversized.pyc[0].error, /exceeds maxPycBytes limit \(64\)/);
  assert.equal(oversized.pyc[0].sha256, null);
  assert.deepEqual(byRule(oversized, "NREA-PY-009"), ["big.pyc"]);
  assert.ok(oversized.notes.some((note) => note.includes("maxPycBytes")));

  const boundedDir = path.join(tempRoot, "bounded");
  mkdirSync(boundedDir, { recursive: true });
  const many = [];
  for (let i = 0; i < 40; i += 1) many.push(`string-${String(i).padStart(3, "0")}`);
  const payload = makePayload(["LONGLONGLONGSTRING", "/home/ci/build/x.py", "third", ...many]);
  writeFileSync(path.join(boundedDir, "bounded.pyc"), makePycBuffer({ payload }));
  const bounded = await scanRelease(boundedDir, {
    limits: { maxPycStrings: 3, maxPycStringLength: 8 }
  });
  const record = bounded.pyc[0];
  assert.equal(record.status, "inspected");
  assert.equal(record.strings.extracted, 3);
  assert.equal(record.strings.truncated, true);
  assert.ok(record.strings.path_patterns.includes("posix-home"));
  assert.deepEqual(byRule(bounded, "NREA-PY-011"), ["bounded.pyc"]);

  const extracted = extractPrintableStrings(
    Buffer.from("xxxxxxxxxxxxxxxxxxxx\0alpha\0beta\0gamma\0"),
    { maxStrings: 2, maxStringLength: 10, minLength: 4 }
  );
  assert.equal(extracted.strings.length, 2);
  assert.equal(extracted.truncated, true);
  assert.ok(extracted.strings.every((value) => value.length <= 10));
  const longRun = extractPrintableStrings(Buffer.from("abcdefghijklmnopqrstuvwxyz\0"), {
    maxStrings: 10,
    maxStringLength: 5,
    minLength: 4
  });
  assert.deepEqual(longRun.strings, ["abcde"]);
  assert.equal(longRun.truncated, true);
  const patterns = findPycPathPatterns(["safe", "/root/secret.py", "D:\\work\\app.py"]);
  assert.deepEqual(
    patterns.matched.map((pattern) => pattern.key).sort(),
    ["posix-home", "windows-drive"]
  );
  assert.equal(patterns.pathLikeStrings, 2);
});

test("credential patterns are critical/high and redacted in report and CLI JSON", async (t) => {
  const tempRoot = makeTemp(t);
  const releaseDir = path.join(tempRoot, "release");
  const pem = ["-----BEGIN ", "RSA PRIVATE KEY-----"].join("");
  const assignment = ['api_key = "', "synthetic_placeholder_value_1234567890", '"'].join("");
  const cloudKey = ["AKIA", "Z7Q2LMN4PRSTUVWX"].join("");
  writeFiles(releaseDir, {
    "config/prod.txt": `${pem}\n${assignment}\n${cloudKey}\n`,
    "notes.txt": `marker: ${MARKER}\n`
  });

  const report = await scanRelease(releaseDir);
  const secretFindings = report.findings.filter((finding) => finding.rule_id === "NREA-PY-008");
  assert.equal(secretFindings.length, 1);
  assert.equal(secretFindings[0].path, "config/prod.txt");
  assert.equal(secretFindings[0].severity, "critical");
  assert.match(secretFindings[0].evidence, /value redacted/);
  assert.match(secretFindings[0].evidence, /PEM private-key header/);
  assert.match(secretFindings[0].evidence, /cloud access key pattern/);
  assert.match(secretFindings[0].evidence, /secret-like assignment/);
  const markerFindings = report.findings.filter((finding) => finding.rule_id === "NREA-PY-010");
  assert.deepEqual(markerFindings.map((finding) => finding.path), ["notes.txt"]);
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
  assert.equal(written.includes(cloudKey), false);
});

test("text, directory-file and search-depth bounds are enforced", async (t) => {
  const tempRoot = makeTemp(t);
  const releaseDir = path.join(tempRoot, "release");
  const markerText = `marker: ${MARKER}\n`;
  writeFiles(releaseDir, {
    "a-large.txt": `${"x".repeat(200)}\n`,
    "b-small.txt": markerText,
    "c-small.txt": markerText,
    "d-small.txt": markerText,
    "e-small.txt": markerText
  });

  const fileBounded = await scanRelease(releaseDir, {
    limits: { maxDirFiles: 10, maxTextFiles: 1, maxTextBytes: 64 }
  });
  assert.equal(fileBounded.files.files_found, 5);
  assert.equal(fileBounded.files.files_scanned, 5);
  assert.equal(fileBounded.files.text.files_scanned, 1);
  assert.equal(fileBounded.files.text.skipped_size_limit, 1);
  assert.equal(fileBounded.files.text.skipped_file_budget, 3);
  assert.deepEqual(
    fileBounded.findings.map((finding) => `${finding.rule_id}:${finding.path}`),
    ["NREA-PY-010:b-small.txt"]
  );
  assert.ok(fileBounded.notes.some((note) => note.includes("file_budget=3")));

  const byteBounded = await scanRelease(releaseDir, {
    limits: { maxDirFiles: 10, maxTextFiles: 10, maxTextBytes: 1000, maxTotalTextBytes: 50 }
  });
  assert.equal(byteBounded.files.text.files_scanned, 1);
  assert.equal(byteBounded.files.text.bytes_scanned, markerText.length);
  assert.equal(byteBounded.files.text.skipped_size_limit, 0);
  assert.equal(byteBounded.files.text.skipped_byte_budget, 4);
  assert.ok(byteBounded.notes.some((note) => note.includes("byte_budget=4")));

  const dirBounded = await scanRelease(releaseDir, { limits: { maxDirFiles: 3 } });
  assert.equal(dirBounded.files.files_found, 5);
  assert.equal(dirBounded.files.files_scanned, 3);
  assert.equal(dirBounded.files.files_truncated, true);
  assert.ok(dirBounded.notes.some((note) => note.includes("directory file limit reached")));

  const depthRoot = path.join(tempRoot, "depth");
  writeFiles(depthRoot, {
    "root.txt": "plain\n",
    "nested/deep.txt": "plain\n"
  });
  const shallow = await scanRelease(depthRoot, { limits: { maxSearchDepth: 0 } });
  assert.equal(shallow.files.files_found, 1);
  assert.equal(shallow.files.files_scanned, 1);
  const deep = await scanRelease(depthRoot, { limits: { maxSearchDepth: 1 } });
  assert.equal(deep.files.files_found, 2);
});

test("pyc file budget fails closed and search depth bounds bytecode discovery", async (t) => {
  const tempRoot = makeTemp(t);
  const releaseDir = path.join(tempRoot, "release");
  const valid = makePycBuffer({ payload: makePayload(["identifier"]) });
  mkdirSync(path.join(releaseDir, "nested"), { recursive: true });
  writeFileSync(path.join(releaseDir, "a.pyc"), valid);
  writeFileSync(path.join(releaseDir, "b.pyc"), valid);
  writeFileSync(path.join(releaseDir, "c.pyc"), valid);
  writeFileSync(path.join(releaseDir, "nested", "deep.pyc"), valid);

  const bounded = await scanRelease(releaseDir, { limits: { maxPycFiles: 1 } });
  assert.equal(bounded.files.pyc_files_found, 4);
  assert.equal(bounded.files.pyc_files_inspected, 1);
  assert.equal(bounded.files.pyc_files_truncated, true);
  assert.deepEqual(bounded.pyc.map((record) => record.path), ["a.pyc"]);
  assert.deepEqual(byRule(bounded, "NREA-PY-009"), ["b.pyc"]);
  assert.ok(
    bounded.notes.some(
      (note) => note.includes("bytecode file limit reached") && note.includes("inspected 1 of 4")
    )
  );

  const shallow = await scanRelease(releaseDir, { limits: { maxSearchDepth: 0 } });
  assert.equal(shallow.files.pyc_files_found, 3);
  assert.deepEqual(shallow.pyc.map((record) => record.path), ["a.pyc", "b.pyc", "c.pyc"]);
  const deep = await scanRelease(releaseDir, { limits: { maxSearchDepth: 1 } });
  assert.equal(deep.files.pyc_files_found, 4);
  assert.deepEqual(deep.pyc.map((record) => record.path), [
    "a.pyc",
    "b.pyc",
    "c.pyc",
    "nested/deep.pyc"
  ]);
});

test("CLI writes JSON, gates on --fail-on, accepts bounds flags and handles usage errors", (t) => {
  const { out, tempRoot } = buildFixture(t);
  const reportPath = path.join(tempRoot, "python-report.json");

  const gated = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, out, "--json", reportPath, "--fail-on", "high"],
    { encoding: "utf8", windowsHide: true }
  );
  assert.equal(gated.status, 1, gated.stderr);
  assert.match(gated.stdout, /12 file\(s\), 2\/2 bytecode file\(s\) inspected, 18 finding\(s\)/);
  assert.match(gated.stderr, /at or above severity "high"/);
  assert.equal(existsSync(reportPath), true);
  const reportText = readFileSync(reportPath, "utf8");
  const report = JSON.parse(reportText);
  assert.equal(report.summary.total, 18);
  assertNoLocalPaths(reportText, tempRoot);

  const criticalOnly = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, out, "--fail-on", "critical"],
    { encoding: "utf8", windowsHide: true }
  );
  assert.equal(criticalOnly.status, 0, criticalOnly.stderr);
  assert.match(criticalOnly.stdout, /18 finding\(s\)/);

  const noneThreshold = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, out, "--fail-on", "none"],
    { encoding: "utf8", windowsHide: true }
  );
  assert.equal(noneThreshold.status, 0, noneThreshold.stderr);

  const boundedPath = path.join(tempRoot, "bounded-report.json");
  const boundedRun = spawnSync(
    process.execPath,
    [
      SCAN_SCRIPT,
      out,
      "--json",
      boundedPath,
      "--max-dir-files",
      "2",
      "--max-pyc-files",
      "1",
      "--max-text-files",
      "1",
      "--max-text-bytes",
      "64",
      "--max-total-text-bytes",
      "64",
      "--max-pyc-bytes",
      "1024",
      "--max-pyc-strings",
      "5",
      "--max-pyc-string-length",
      "16",
      "--max-search-depth",
      "1",
      "--fail-on",
      "none"
    ],
    { encoding: "utf8", windowsHide: true }
  );
  assert.equal(boundedRun.status, 0, boundedRun.stderr);
  const bounded = JSON.parse(readFileSync(boundedPath, "utf8"));
  assert.equal(bounded.limits.maxDirFiles, 2);
  assert.equal(bounded.limits.maxPycFiles, 1);
  assert.equal(bounded.limits.maxTextFiles, 1);
  assert.equal(bounded.limits.maxTextBytes, 64);
  assert.equal(bounded.limits.maxTotalTextBytes, 64);
  assert.equal(bounded.limits.maxPycBytes, 1024);
  assert.equal(bounded.limits.maxPycStrings, 5);
  assert.equal(bounded.limits.maxPycStringLength, 16);
  assert.equal(bounded.limits.maxSearchDepth, 1);

  const singlePyc = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, path.join(out, "pricing_engine.pyc"), "--fail-on", "high"],
    { encoding: "utf8", windowsHide: true }
  );
  assert.equal(singlePyc.status, 0, singlePyc.stderr);
  assert.match(singlePyc.stdout, /2 finding\(s\)/);

  const help = spawnSync(process.execPath, [SCAN_SCRIPT, "--help"], {
    encoding: "utf8",
    windowsHide: true
  });
  assert.equal(help.status, 0);
  assert.match(help.stdout, /Usage: node scan-python\.mjs/);

  const badThreshold = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, out, "--fail-on", "bogus"],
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

  const nonPycFile = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, path.join(out, "app.py")],
    { encoding: "utf8", windowsHide: true }
  );
  assert.equal(nonPycFile.status, 2);
  assert.match(nonPycFile.stderr, /target must be a release directory or a \.pyc file/);

  const unknownOption = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, out, "--nope"],
    { encoding: "utf8", windowsHide: true }
  );
  assert.equal(unknownOption.status, 2);
  assert.match(unknownOption.stderr, /unknown option --nope/);

  const badLimit = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, out, "--max-dir-files", "abc"],
    { encoding: "utf8", windowsHide: true }
  );
  assert.equal(badLimit.status, 2);
  assert.match(badLimit.stderr, /--max-dir-files expects a positive integer/);
});

test("hostile entry names are sanitized and report paths stay relative", async (t) => {
  const hostileDrive = ["C:", "\\", "Users", "\\", "attacker", "\\", "config", "\\", "dev.json"].join("");
  assert.equal(normalizeEntry("..\\..\\src\\..\\pricing.py"), "src/pricing.py");
  assert.equal(normalizeEntry(hostileDrive), "Users/attacker/config/dev.json");
  assert.equal(normalizeEntry("D:relative\\plain.txt"), "relative/plain.txt");
  assert.equal(normalizeEntry("sub/../bad\x7fname.txt"), "sub/bad?name.txt");
  const hostile = normalizeEntry("/etc/evil\x00\x1f:notes.md");
  assert.equal(hostile, "etc/evil??_notes.md");
  for (const value of [
    normalizeEntry("..\\..\\src\\..\\pricing.py"),
    normalizeEntry(hostileDrive),
    hostile
  ]) {
    assert.equal(value.includes(".."), false);
    assert.equal(value.includes("\\"), false);
    assert.equal(/[A-Za-z]:/.test(value), false);
    assert.equal(/[\x00-\x1f\x7f]/.test(value), false);
  }

  const { out, tempRoot } = buildFixture(t);
  const report = await scanRelease(out);
  const serialized = JSON.stringify(report);
  assertNoLocalPaths(serialized, tempRoot);
  for (const finding of report.findings) {
    assert.ok(finding.path.length > 0);
    assert.equal(finding.path.includes(".."), false, finding.path);
    assert.equal(finding.path.includes("\\"), false, finding.path);
    assert.equal(/[A-Za-z]:/.test(finding.path), false, finding.path);
    assert.equal(/[\x00-\x1f\x7f]/.test(finding.evidence), false, finding.rule_id);
  }

  const hostileDir = path.join(tempRoot, "hostile");
  mkdirSync(hostileDir, { recursive: true });
  const hostilePath = ["C:", "\\", "Users", "\\", "attacker", "\\", "project", "\\", "app.py"].join("");
  writeFileSync(
    path.join(hostileDir, "embedded.pyc"),
    makePycBuffer({ payload: makePayload(["co_filename", hostilePath]) })
  );
  const hostileReport = await scanRelease(hostileDir);
  assert.deepEqual(byRule(hostileReport, "NREA-PY-011"), ["embedded.pyc"]);
  const hostileSerialized = JSON.stringify(hostileReport);
  assertNoLocalPaths(hostileSerialized, tempRoot);
  assert.equal(hostileSerialized.includes("attacker"), false);
  assert.equal(hostileSerialized.includes("C:"), false);
});

test("default limits are frozen and temporary test directories are cleaned up", () => {
  assert.equal(Object.isFrozen(DEFAULT_LIMITS), true);
  assert.equal(DEFAULT_LIMITS.maxDirFiles, 5000);
  assert.equal(DEFAULT_LIMITS.maxTextFiles, 200);
  assert.equal(DEFAULT_LIMITS.maxTextBytes, 256 * 1024);
  assert.equal(DEFAULT_LIMITS.maxTotalTextBytes, 2 * 1024 * 1024);
  assert.ok(TEMP_DIRS.length > 0);
  for (const dir of TEMP_DIRS) {
    assert.equal(existsSync(dir), false, `temp directory was not removed: ${path.basename(dir)}`);
  }
});
