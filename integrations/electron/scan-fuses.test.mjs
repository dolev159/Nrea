// Tests for the optional NREA Electron fuse adapter (experimental).
// Usage (from repo root): node --test integrations/electron/scan-fuses.test.mjs

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import process from "node:process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  DEFAULT_LIMITS,
  FUSE_SENTINEL,
  FUSE_STATE_BYTES,
  FUSE_V1_SCHEMA,
  countAtOrAbove,
  scanRelease,
  summarizeFindings
} from "./scan-fuses.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, "..", "..");
const FIXTURE_DIR = path.join(REPO_ROOT, "fixtures", "electron-demo");
const SCAN_SCRIPT = path.join(HERE, "scan-fuses.mjs");
const SENTINEL = Buffer.from(FUSE_SENTINEL, "ascii");

const HARDENED_WIRE = "010011101";
const DEFAULT_WIRE = "101100011";

const TEMP_DIRS = [];

function makeTemp(t, prefix = "nrea-fuse-test-") {
  const dir = mkdtempSync(path.join(tmpdir(), prefix));
  TEMP_DIRS.push(dir);
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function writeBinary(rootDir, relPath, buffer) {
  const abs = path.join(rootDir, ...relPath.split("/"));
  mkdirSync(path.dirname(abs), { recursive: true });
  writeFileSync(abs, buffer);
  return abs;
}

function fuseBlock(wire, options = {}) {
  const wireBytes = Buffer.isBuffer(wire) ? wire : Buffer.from(String(wire), "ascii");
  const version = options.version ?? 1;
  const length = options.length ?? wireBytes.length;
  return Buffer.concat([
    SENTINEL,
    Buffer.from([version & 0xff, length & 0xff]),
    wireBytes
  ]);
}

const PAD = Buffer.from("NREA SYNTHETIC FUSE TEST DATA\n", "ascii");

function assertNoLocalPaths(serialized, tempRoot) {
  assert.equal(serialized.includes(REPO_ROOT), false);
  assert.equal(serialized.includes(REPO_ROOT.replace(/\\/g, "\\\\")), false);
  if (tempRoot) {
    assert.equal(serialized.includes(tempRoot), false);
    assert.equal(serialized.includes(tempRoot.replace(/\\/g, "\\\\")), false);
  }
  assert.equal(/(?<![A-Za-z0-9_])[A-Za-z]:[\\/]/.test(serialized), false);
  assert.equal(/C:[\\/]+Users/i.test(serialized), false);
  assert.equal(serialized.includes("\\\\"), false);
  assert.equal(/\u0000/.test(serialized), false);
}

function ruleIds(report) {
  return report.findings.map((finding) => finding.rule_id);
}

test("fixture release: default-insecure binary findings and hardened binary clean", async () => {
  const report = await scanRelease(FIXTURE_DIR);
  assert.equal(report.experimental, true);
  assert.equal(report.root_label, "electron-demo");
  assert.equal(report.target_kind, "release-directory");
  assert.equal(report.binaries_found, 2);
  assert.equal(report.binaries_scanned, 2);
  assert.equal(report.binaries_truncated, false);
  assert.equal(report.binaries_inspected, 2);
  assert.deepEqual(report.status_counts, {
    inspected: 2,
    not_electron: 0,
    uninspected: 0,
    skipped: 0,
    error: 0
  });

  const [insecure, hardened] = report.binaries;
  assert.equal(insecure.path, "resources/electron.exe");
  assert.equal(insecure.candidate, "strong");
  assert.equal(insecure.explicit_target, false);
  assert.equal(insecure.status, "inspected");
  assert.equal(insecure.sentinel_found, true);
  assert.equal(insecure.sentinel_count, 1);
  assert.equal(insecure.copies.length, 1);
  assert.equal(insecure.copies[0].fuse_version, 1);
  assert.equal(insecure.copies[0].wire_length, 9);
  assert.equal(insecure.copies[0].wire_truncated, false);
  assert.equal(insecure.copies[0].error, null);
  assert.deepEqual(
    insecure.copies[0].fuses.map((fuse) => fuse.state),
    [
      "enabled",
      "disabled",
      "enabled",
      "enabled",
      "disabled",
      "disabled",
      "disabled",
      "enabled",
      "enabled"
    ]
  );

  assert.equal(hardened.path, "resources/electron-hardened.exe");
  assert.equal(hardened.candidate, "weak");
  assert.equal(hardened.status, "inspected");
  assert.equal(hardened.sentinel_count, 1);
  assert.equal(hardened.copies[0].wire_length, 9);
  assert.deepEqual(
    hardened.copies[0].fuses.map((fuse) => fuse.state),
    [
      "disabled",
      "enabled",
      "disabled",
      "disabled",
      "enabled",
      "enabled",
      "enabled",
      "disabled",
      "enabled"
    ]
  );

  assert.equal(report.findings.length, 8);
  assert.deepEqual(ruleIds(report), [
    "NREA-EFUSE-001",
    "NREA-EFUSE-002",
    "NREA-EFUSE-003",
    "NREA-EFUSE-004",
    "NREA-EFUSE-005",
    "NREA-EFUSE-006",
    "NREA-EFUSE-007",
    "NREA-EFUSE-008"
  ]);
  assert.ok(report.findings.every((finding) => finding.path === "resources/electron.exe"));
  assert.deepEqual(report.summary, {
    critical: 0,
    high: 3,
    medium: 3,
    low: 2,
    info: 0,
    total: 8
  });
  assert.equal(countAtOrAbove(report.findings, "high"), 3);
  assert.equal(countAtOrAbove(report.findings, "medium"), 6);
  assert.equal(countAtOrAbove(report.findings, "low"), 8);
  assert.equal(countAtOrAbove(report.findings, "critical"), 0);
  assert.equal(countAtOrAbove(report.findings, "none"), 0);

  const serialized = JSON.stringify(report);
  assertNoLocalPaths(serialized, FIXTURE_DIR);
  assert.equal(/[\x00-\x1f\x7f]/.test(serialized), false);
});

test("scanning a single hardened binary is a clean binary-target report", async () => {
  const report = await scanRelease(
    path.join(FIXTURE_DIR, "resources", "electron-hardened.exe")
  );
  assert.equal(report.target_kind, "binary");
  assert.equal(report.root_label, "electron-hardened.exe");
  assert.equal(report.binaries_found, 1);
  assert.equal(report.binaries_scanned, 1);
  assert.equal(report.binaries_inspected, 1);
  assert.equal(report.binaries[0].path, "electron-hardened.exe");
  assert.equal(report.binaries[0].explicit_target, true);
  assert.equal(report.binaries[0].status, "inspected");
  assert.deepEqual(report.findings, []);
  assert.deepEqual(report.summary, {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
    total: 0
  });
  assertNoLocalPaths(JSON.stringify(report), FIXTURE_DIR);
});

test("report shape, fuse schema defaults, and summary helpers", async () => {
  const report = await scanRelease(
    path.join(FIXTURE_DIR, "resources", "electron.exe")
  );
  assert.equal(report.schema_version, "1.0");
  assert.equal(report.tool.name, "nrea-electron-fuse-adapter");
  assert.equal(report.tool.version, "0.1.0");
  assert.match(report.generated_utc, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
  assert.equal(report.experimental, true);
  assert.equal(report.target_kind, "binary");
  assert.deepEqual(report.limits, { ...DEFAULT_LIMITS });
  assert.equal(report.fuse_schema.version, 1);
  assert.equal(report.fuse_schema.sentinel, FUSE_SENTINEL);
  assert.deepEqual(report.fuse_schema.state_bytes, {
    disabled: "0x30",
    enabled: "0x31",
    removed: "0x72"
  });
  assert.equal(FUSE_STATE_BYTES.disabled, 0x30);
  assert.equal(FUSE_STATE_BYTES.enabled, 0x31);
  assert.equal(FUSE_STATE_BYTES.removed, 0x72);
  assert.equal(report.fuse_schema.fuses.length, FUSE_V1_SCHEMA.length);
  assert.deepEqual(
    report.fuse_schema.fuses.map((fuse) => fuse.key),
    [
      "runAsNode",
      "cookieEncryption",
      "nodeOptions",
      "nodeCliInspect",
      "embeddedAsarIntegrityValidation",
      "onlyLoadAppFromAsar",
      "loadBrowserProcessSpecificV8Snapshot",
      "grantFileProtocolExtraPrivileges",
      "wasmTrapHandlers"
    ]
  );
  const byKey = Object.fromEntries(report.fuse_schema.fuses.map((fuse) => [fuse.key, fuse]));
  assert.equal(byKey.runAsNode.default_state, "enabled");
  assert.equal(byKey.runAsNode.recommended_state, "disabled");
  assert.equal(byKey.cookieEncryption.default_state, "disabled");
  assert.equal(byKey.cookieEncryption.recommended_state, "enabled");
  assert.equal(byKey.nodeOptions.default_state, "enabled");
  assert.equal(byKey.nodeCliInspect.default_state, "enabled");
  assert.equal(byKey.nodeCliInspect.recommended_state, "disabled");
  assert.equal(byKey.embeddedAsarIntegrityValidation.default_state, "disabled");
  assert.equal(byKey.embeddedAsarIntegrityValidation.recommended_state, "enabled");
  assert.equal(byKey.onlyLoadAppFromAsar.default_state, "disabled");
  assert.equal(byKey.onlyLoadAppFromAsar.recommended_state, "enabled");
  assert.equal(byKey.loadBrowserProcessSpecificV8Snapshot.default_state, "disabled");
  assert.equal(byKey.loadBrowserProcessSpecificV8Snapshot.recommended_state, "enabled");
  assert.equal(byKey.grantFileProtocolExtraPrivileges.default_state, "enabled");
  assert.equal(byKey.grantFileProtocolExtraPrivileges.recommended_state, "disabled");
  assert.equal(byKey.wasmTrapHandlers.default_state, "enabled");
  assert.equal(byKey.wasmTrapHandlers.recommended_state, null);

  for (const finding of report.findings) {
    assert.equal(finding.id, `${finding.rule_id}:${finding.path}`);
    assert.equal(finding.category, "electron-fuse");
    assert.equal(finding.origin, "nrea-electron-fuse-adapter");
    assert.equal(typeof finding.title, "string");
    assert.ok(finding.title.length > 0);
    assert.equal(typeof finding.severity, "string");
    assert.equal(typeof finding.path, "string");
    assert.equal(typeof finding.evidence, "string");
    assert.ok(finding.evidence.length > 0);
    assert.equal(typeof finding.remediation, "string");
    assert.ok(finding.remediation.length > 0);
    assert.equal(/[\x00-\x1f\x7f]/.test(finding.evidence), false);
  }

  const sample = [
    { severity: "critical" },
    { severity: "high" },
    { severity: "low" },
    { severity: "info" }
  ];
  assert.deepEqual(summarizeFindings(sample), {
    critical: 1,
    high: 1,
    medium: 0,
    low: 1,
    info: 1,
    total: 4
  });
  assert.equal(countAtOrAbove(sample, "critical"), 1);
  assert.equal(countAtOrAbove(sample, "high"), 2);
  assert.equal(countAtOrAbove(sample, "medium"), 2);
  assert.equal(countAtOrAbove(sample, "low"), 3);
  assert.equal(countAtOrAbove(sample, "info"), 4);
  assert.equal(countAtOrAbove(sample, "none"), 0);
});

test("CLI writes JSON, gates on --fail-on, and handles usage errors", (t) => {
  const tempRoot = makeTemp(t);
  const reportName = "fuse-report.json";

  const gated = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, FIXTURE_DIR, "--json", reportName, "--fail-on", "high"],
    { cwd: tempRoot, encoding: "utf8", windowsHide: true }
  );
  assert.equal(gated.status, 1, gated.stderr);
  assert.match(
    gated.stdout,
    /2\/2 binary\(ies\) inspected \(2 scanned\), 8 finding\(s\) \[critical=0 high=3 medium=3 low=2 info=0\]/
  );
  assert.match(gated.stderr, /3 finding\(s\) at or above severity "high"/);
  assert.match(gated.stdout, /report: fuse-report\.json/);
  const reportText = readFileSync(path.join(tempRoot, reportName), "utf8");
  const report = JSON.parse(reportText);
  assert.equal(report.summary.total, 8);
  assertNoLocalPaths(reportText, tempRoot);
  assert.equal(/C:[\\/]+Users/i.test(gated.stdout), false);

  const hardenedPath = path.join(FIXTURE_DIR, "resources", "electron-hardened.exe");
  const hardenedRun = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, hardenedPath, "--fail-on", "high"],
    { cwd: tempRoot, encoding: "utf8", windowsHide: true }
  );
  assert.equal(hardenedRun.status, 0, hardenedRun.stderr);
  assert.match(hardenedRun.stdout, /1\/1 binary\(ies\) inspected \(1 scanned\), 0 finding\(s\)/);
  assert.match(hardenedRun.stdout, /\[critical=0 high=0 medium=0 low=0 info=0\]/);

  const noneThreshold = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, FIXTURE_DIR, "--fail-on", "none"],
    { cwd: tempRoot, encoding: "utf8", windowsHide: true }
  );
  assert.equal(noneThreshold.status, 0, noneThreshold.stderr);

  const criticalOnly = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, FIXTURE_DIR, "--fail-on", "critical"],
    { cwd: tempRoot, encoding: "utf8", windowsHide: true }
  );
  assert.equal(criticalOnly.status, 0, criticalOnly.stderr);

  const mediumThreshold = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, FIXTURE_DIR, "--fail-on", "medium"],
    { cwd: tempRoot, encoding: "utf8", windowsHide: true }
  );
  assert.equal(mediumThreshold.status, 1, mediumThreshold.stderr);
  assert.match(mediumThreshold.stderr, /6 finding\(s\) at or above severity "medium"/);

  const help = spawnSync(process.execPath, [SCAN_SCRIPT, "--help"], {
    cwd: tempRoot,
    encoding: "utf8",
    windowsHide: true
  });
  assert.equal(help.status, 0, help.stderr);
  assert.match(help.stdout, /Usage: node scan-fuses\.mjs/);

  const badThreshold = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, FIXTURE_DIR, "--fail-on", "bogus"],
    { cwd: tempRoot, encoding: "utf8", windowsHide: true }
  );
  assert.equal(badThreshold.status, 2);
  assert.match(badThreshold.stderr, /unknown --fail-on/);

  const missingTarget = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, path.join(tempRoot, "does-not-exist")],
    { cwd: tempRoot, encoding: "utf8", windowsHide: true }
  );
  assert.equal(missingTarget.status, 2);
  assert.match(missingTarget.stderr, /target not found/);

  const missingArg = spawnSync(process.execPath, [SCAN_SCRIPT], {
    cwd: tempRoot,
    encoding: "utf8",
    windowsHide: true
  });
  assert.equal(missingArg.status, 2);
  assert.match(missingArg.stderr, /missing <release-dir\|binary>/);

  const unknownOption = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, FIXTURE_DIR, "--nope"],
    { cwd: tempRoot, encoding: "utf8", windowsHide: true }
  );
  assert.equal(unknownOption.status, 2);
  assert.match(unknownOption.stderr, /unknown option --nope/);

  const missingValue = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, FIXTURE_DIR, "--json"],
    { cwd: tempRoot, encoding: "utf8", windowsHide: true }
  );
  assert.equal(missingValue.status, 2);
  assert.match(missingValue.stderr, /missing value for --json/);

  const badLimit = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, FIXTURE_DIR, "--max-binaries", "0"],
    { cwd: tempRoot, encoding: "utf8", windowsHide: true }
  );
  assert.equal(badLimit.status, 2);
  assert.match(badLimit.stderr, /--max-binaries expects a positive integer/);
});

test("sentinel missing: Electron candidate is uninspected, non-Electron is a note, empty dir is a note", async (t) => {
  const tempRootA = makeTemp(t);
  const releaseA = path.join(tempRootA, "release");
  writeBinary(releaseA, "electron.exe", Buffer.from("NREA synthetic data without a sentinel\n", "ascii"));
  const reportA = await scanRelease(releaseA);
  assert.equal(reportA.binaries_found, 1);
  assert.equal(reportA.binaries_inspected, 0);
  assert.equal(reportA.binaries[0].status, "uninspected");
  assert.equal(reportA.binaries[0].sentinel_found, false);
  assert.equal(reportA.binaries[0].sentinel_count, 0);
  assert.equal(reportA.binaries[0].error, "fuse sentinel not found");
  assert.match(reportA.binaries[0].sha256, /^[0-9a-f]{64}$/);
  assert.deepEqual(ruleIds(reportA), ["NREA-EFUSE-013"]);
  assert.equal(reportA.findings[0].severity, "high");
  assert.equal(reportA.findings[0].path, "electron.exe");
  assert.match(reportA.findings[0].evidence, /Uninspected is not clean/);
  assert.ok(
    reportA.notes.some(
      (note) => note.includes("could not be inspected") && note.includes("no fuse sentinel found")
    )
  );
  assertNoLocalPaths(JSON.stringify(reportA), tempRootA);

  const tempRootB = makeTemp(t);
  const releaseB = path.join(tempRootB, "release");
  const helperAbs = writeBinary(
    releaseB,
    "helper.exe",
    Buffer.from("NREA synthetic non-Electron executable data\n", "ascii")
  );
  const reportB = await scanRelease(releaseB);
  assert.equal(reportB.binaries_found, 1);
  assert.equal(reportB.binaries_inspected, 0);
  assert.equal(reportB.binaries[0].status, "not-electron");
  assert.deepEqual(reportB.findings, []);
  assert.equal(reportB.summary.total, 0);
  assert.ok(
    reportB.notes.some(
      (note) => note.includes("not an Electron binary (no fuse sentinel): helper.exe")
    )
  );
  assertNoLocalPaths(JSON.stringify(reportB), tempRootB);

  const weakCli = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, releaseB, "--json", "weak.json"],
    { cwd: tempRootB, encoding: "utf8", windowsHide: true }
  );
  assert.equal(weakCli.status, 0, weakCli.stderr);
  assert.match(weakCli.stdout, /note: not an Electron binary/);

  const explicitWeak = await scanRelease(helperAbs);
  assert.equal(explicitWeak.binaries[0].explicit_target, true);
  assert.equal(explicitWeak.binaries[0].status, "uninspected");
  assert.deepEqual(ruleIds(explicitWeak), ["NREA-EFUSE-013"]);

  const tempRootC = makeTemp(t);
  const emptyDir = path.join(tempRootC, "empty-release");
  mkdirSync(emptyDir, { recursive: true });
  const emptyReport = await scanRelease(emptyDir);
  assert.equal(emptyReport.binaries_found, 0);
  assert.equal(emptyReport.binaries_scanned, 0);
  assert.deepEqual(emptyReport.findings, []);
  assert.ok(
    emptyReport.notes.some((note) => note.includes("no Electron candidate binaries found"))
  );
});

test("truncated, zero-length, and unsupported fuse wires are flagged", async (t) => {
  const headerCases = [
    { name: "no header bytes", suffix: Buffer.alloc(0) },
    { name: "one header byte", suffix: Buffer.from([1]) }
  ];
  for (const entry of headerCases) {
    const tempRoot = makeTemp(t);
    const releaseDir = path.join(tempRoot, "release");
    writeBinary(
      releaseDir,
      "electron.exe",
      Buffer.concat([PAD, SENTINEL, entry.suffix])
    );
    const report = await scanRelease(releaseDir);
    const copy = report.binaries[0].copies[0];
    assert.equal(copy.wire_truncated, true, entry.name);
    assert.equal(copy.error, "truncated fuse header", entry.name);
    assert.equal(copy.fuse_version, null, entry.name);
    assert.equal(copy.wire_length, null, entry.name);
    assert.deepEqual(ruleIds(report), ["NREA-EFUSE-010"], entry.name);
    assert.equal(report.findings[0].severity, "high", entry.name);
    assert.match(report.findings[0].evidence, /truncated/, entry.name);
    assertNoLocalPaths(JSON.stringify(report), tempRoot);
  }

  const tempRootTrunc = makeTemp(t);
  const releaseTrunc = path.join(tempRootTrunc, "release");
  writeBinary(releaseTrunc, "electron.exe", fuseBlock("0100", { length: 9 }));
  const truncReport = await scanRelease(releaseTrunc);
  const truncCopy = truncReport.binaries[0].copies[0];
  assert.equal(truncCopy.fuse_version, 1);
  assert.equal(truncCopy.wire_length, 9);
  assert.equal(truncCopy.wire_bytes_read, 4);
  assert.equal(truncCopy.wire_truncated, true);
  assert.equal(truncCopy.fuses.length, 4);
  assert.deepEqual(
    truncCopy.fuses.map((fuse) => fuse.state),
    ["disabled", "enabled", "disabled", "disabled"]
  );
  assert.deepEqual(ruleIds(truncReport), ["NREA-EFUSE-010"]);
  assert.equal(truncReport.findings[0].severity, "high");
  assert.match(truncReport.findings[0].evidence, /declared fuse wire length 9 exceeds available bytes/);

  const tempRootZero = makeTemp(t);
  const releaseZero = path.join(tempRootZero, "release");
  writeBinary(releaseZero, "electron.exe", fuseBlock("", { length: 0 }));
  const zeroReport = await scanRelease(releaseZero);
  const zeroCopy = zeroReport.binaries[0].copies[0];
  assert.equal(zeroCopy.fuse_version, 1);
  assert.equal(zeroCopy.wire_length, 0);
  assert.equal(zeroCopy.wire_truncated, false);
  assert.equal(zeroCopy.error, "fuse wire length is zero");
  assert.deepEqual(ruleIds(zeroReport), ["NREA-EFUSE-010"]);
  assert.match(zeroReport.findings[0].evidence, /length is 0/);

  const tempRootVersion = makeTemp(t);
  const releaseVersion = path.join(tempRootVersion, "release");
  writeBinary(releaseVersion, "electron.exe", fuseBlock("101", { version: 2, length: 3 }));
  const versionReport = await scanRelease(releaseVersion);
  const versionCopy = versionReport.binaries[0].copies[0];
  assert.equal(versionCopy.fuse_version, 2);
  assert.equal(versionCopy.wire_length, 3);
  assert.equal(versionCopy.wire_truncated, false);
  assert.equal(versionCopy.raw_wire_hex, "313031");
  assert.deepEqual(versionCopy.fuses, []);
  assert.deepEqual(ruleIds(versionReport), ["NREA-EFUSE-012"]);
  assert.equal(versionReport.findings[0].severity, "high");
  assert.match(versionReport.findings[0].evidence, /version 2 is not supported/);

  const versionCli = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, releaseVersion, "--json", "version.json"],
    { cwd: tempRootVersion, encoding: "utf8", windowsHide: true }
  );
  assert.equal(versionCli.status, 1, versionCli.stderr);
  const written = JSON.parse(readFileSync(path.join(tempRootVersion, "version.json"), "utf8"));
  assert.deepEqual(ruleIds(written), ["NREA-EFUSE-012"]);
});

test("unknown fuse states, short wires, extra slots, and removed states", async (t) => {
  const tempRootUnknown = makeTemp(t);
  const releaseUnknown = path.join(tempRootUnknown, "release");
  writeBinary(releaseUnknown, "electron.exe", fuseBlock("0X0011101"));
  const unknownReport = await scanRelease(releaseUnknown);
  const unknownFuses = unknownReport.binaries[0].copies[0].fuses;
  assert.equal(unknownFuses[1].key, "cookieEncryption");
  assert.equal(unknownFuses[1].state, "unknown");
  assert.equal(unknownFuses[1].state_byte, "0x58");
  assert.deepEqual(ruleIds(unknownReport), ["NREA-EFUSE-009"]);
  assert.equal(unknownReport.findings[0].severity, "medium");
  assert.match(unknownReport.findings[0].evidence, /1 \(cookieEncryption, byte 0x58\)/);

  const tempRootShort = makeTemp(t);
  const releaseShort = path.join(tempRootShort, "release");
  writeBinary(releaseShort, "electron.exe", fuseBlock("0100"));
  const shortReport = await scanRelease(releaseShort);
  assert.equal(shortReport.binaries[0].copies[0].fuses.length, 4);
  assert.equal(shortReport.binaries[0].copies[0].extra_slots, 0);
  assert.deepEqual(ruleIds(shortReport), ["NREA-EFUSE-014"]);
  assert.equal(shortReport.findings[0].severity, "low");
  assert.match(shortReport.findings[0].evidence, /shorter than the known v1 schema \(9 fuses\)/);

  const tempRootExtra = makeTemp(t);
  const releaseExtra = path.join(tempRootExtra, "release");
  writeBinary(releaseExtra, "electron.exe", fuseBlock("010011101010"));
  const extraReport = await scanRelease(releaseExtra);
  assert.equal(extraReport.binaries[0].copies[0].fuses.length, 9);
  assert.equal(extraReport.binaries[0].copies[0].extra_slots, 3);
  assert.deepEqual(extraReport.findings, []);
  assert.ok(
    extraReport.notes.some(
      (note) =>
        note.includes("3 slot(s) beyond the known v1 schema (9 fuses)") &&
        note.includes("extra slots were not interpreted")
    )
  );

  const tempRootRemoved = makeTemp(t);
  const releaseRemoved = path.join(tempRootRemoved, "release");
  writeBinary(releaseRemoved, "electron.exe", fuseBlock("rrrrrrrrr"));
  const removedReport = await scanRelease(releaseRemoved);
  const removedFuses = removedReport.binaries[0].copies[0].fuses;
  assert.equal(removedFuses.length, 9);
  assert.ok(removedFuses.every((fuse) => fuse.state === "removed"));
  assert.ok(removedFuses.every((fuse) => fuse.state_byte === "0x72"));
  assert.deepEqual(removedReport.findings, []);
});

test("multiple sentinel copies and maxSentinels bounds", async (t) => {
  const tempRootThree = makeTemp(t);
  const releaseThree = path.join(tempRootThree, "release");
  writeBinary(
    releaseThree,
    "electron.exe",
    Buffer.concat([PAD, fuseBlock(HARDENED_WIRE), PAD, fuseBlock(HARDENED_WIRE), PAD, fuseBlock(HARDENED_WIRE)])
  );
  const threeReport = await scanRelease(releaseThree);
  assert.equal(threeReport.binaries[0].sentinel_count, 3);
  assert.equal(threeReport.binaries[0].sentinel_scan_truncated, false);
  assert.equal(threeReport.binaries[0].copies.length, 3);
  assert.deepEqual(ruleIds(threeReport), ["NREA-EFUSE-011"]);
  assert.equal(threeReport.findings[0].severity, "high");
  assert.match(threeReport.findings[0].evidence, /Found 3 sentinel copies/);

  const tempRootTwo = makeTemp(t);
  const releaseTwo = path.join(tempRootTwo, "release");
  writeBinary(
    releaseTwo,
    "electron.exe",
    Buffer.concat([PAD, fuseBlock(HARDENED_WIRE), PAD, fuseBlock(HARDENED_WIRE)])
  );
  const twoReport = await scanRelease(releaseTwo);
  assert.equal(twoReport.binaries[0].sentinel_count, 2);
  assert.equal(twoReport.binaries[0].sentinel_scan_truncated, false);
  assert.deepEqual(twoReport.findings, []);
  assert.ok(
    twoReport.notes.some((note) => note.includes("two identical sentinel copies observed"))
  );

  const tempRootDisagree = makeTemp(t);
  const releaseDisagree = path.join(tempRootDisagree, "release");
  writeBinary(
    releaseDisagree,
    "electron.exe",
    Buffer.concat([PAD, fuseBlock(HARDENED_WIRE), PAD, fuseBlock(DEFAULT_WIRE)])
  );
  const disagreeReport = await scanRelease(releaseDisagree);
  assert.equal(disagreeReport.binaries[0].sentinel_count, 2);
  const disagreeFinding = disagreeReport.findings.find(
    (finding) => finding.rule_id === "NREA-EFUSE-011"
  );
  assert.ok(disagreeFinding);
  assert.match(disagreeFinding.evidence, /disagree/);
  assert.ok(disagreeReport.findings.some((finding) => finding.rule_id === "NREA-EFUSE-001"));

  const tempRootFlood = makeTemp(t);
  const releaseFlood = path.join(tempRootFlood, "release");
  const floodParts = [];
  for (let i = 0; i < 10; i += 1) {
    floodParts.push(PAD, fuseBlock(HARDENED_WIRE));
  }
  writeBinary(releaseFlood, "electron.exe", Buffer.concat(floodParts));
  const floodReport = await scanRelease(releaseFlood);
  assert.equal(floodReport.binaries[0].sentinel_scan_truncated, true);
  assert.equal(floodReport.binaries[0].sentinel_count, DEFAULT_LIMITS.maxSentinels + 1);
  assert.equal(floodReport.binaries[0].copies.length, DEFAULT_LIMITS.maxSentinels + 1);
  assert.deepEqual(ruleIds(floodReport), ["NREA-EFUSE-011"]);
  assert.match(
    floodReport.findings[0].evidence,
    /more than maxSentinels \(8\) copies \(9 seen\)/
  );

  const tempRootCapSingle = makeTemp(t);
  const releaseCapSingle = path.join(tempRootCapSingle, "release");
  writeBinary(releaseCapSingle, "electron.exe", fuseBlock(HARDENED_WIRE));
  const capSingle = await scanRelease(releaseCapSingle, { limits: { maxSentinels: 1 } });
  assert.equal(capSingle.binaries[0].sentinel_scan_truncated, false);
  assert.equal(capSingle.binaries[0].sentinel_count, 1);
  assert.deepEqual(capSingle.findings, []);

  const tempRootCapTwo = makeTemp(t);
  const releaseCapTwo = path.join(tempRootCapTwo, "release");
  writeBinary(
    releaseCapTwo,
    "electron.exe",
    Buffer.concat([PAD, fuseBlock(HARDENED_WIRE), PAD, fuseBlock(HARDENED_WIRE)])
  );
  const capTwo = await scanRelease(releaseCapTwo, { limits: { maxSentinels: 1 } });
  assert.equal(capTwo.binaries[0].sentinel_scan_truncated, true);
  assert.equal(capTwo.binaries[0].sentinel_count, 2);
  assert.deepEqual(ruleIds(capTwo), ["NREA-EFUSE-011"]);
  assert.match(capTwo.findings[0].evidence, /more than maxSentinels \(1\) copies \(2 seen\)/);

  const capTwoExact = await scanRelease(releaseCapTwo, { limits: { maxSentinels: 2 } });
  assert.equal(capTwoExact.binaries[0].sentinel_scan_truncated, false);
  assert.equal(capTwoExact.binaries[0].sentinel_count, 2);
  assert.deepEqual(capTwoExact.findings, []);
});

test("sentinel search detects copies across small chunk boundaries", async (t) => {
  for (const chunkBytes of [1, 7, 31, 32, 64]) {
    const tempRoot = makeTemp(t);
    const releaseDir = path.join(tempRoot, "release");
    const prefix = Buffer.from("A".repeat(37), "ascii");
    writeBinary(
      releaseDir,
      "electron.exe",
      Buffer.concat([prefix, fuseBlock(HARDENED_WIRE), Buffer.from("tail", "ascii")])
    );
    const report = await scanRelease(releaseDir, { limits: { chunkBytes } });
    assert.equal(report.binaries[0].sentinel_count, 1, `chunkBytes=${chunkBytes}`);
    assert.equal(report.binaries[0].copies[0].sentinel_offset, 37, `chunkBytes=${chunkBytes}`);
    assert.deepEqual(report.findings, [], `chunkBytes=${chunkBytes}`);
  }
});

test("binary size, binary count, search depth, and wire length bounds are enforced", async (t) => {
  const tempRootSize = makeTemp(t);
  const releaseSize = path.join(tempRootSize, "release");
  const strongAbs = writeBinary(releaseSize, "electron.exe", fuseBlock(HARDENED_WIRE));
  const strongSize = statSync(strongAbs).size;
  assert.ok(strongSize > 10);

  const exactLimit = await scanRelease(releaseSize, {
    limits: { maxBinaryBytes: strongSize }
  });
  assert.equal(exactLimit.binaries[0].status, "inspected");
  assert.deepEqual(exactLimit.findings, []);

  const overLimit = await scanRelease(releaseSize, {
    limits: { maxBinaryBytes: strongSize - 1 }
  });
  assert.equal(overLimit.binaries[0].status, "skipped");
  assert.equal(overLimit.binaries[0].bytes, strongSize);
  assert.equal(overLimit.binaries[0].sha256, null);
  assert.equal(overLimit.binaries[0].error, "binary exceeds maxBinaryBytes limit");
  assert.deepEqual(ruleIds(overLimit), ["NREA-EFUSE-013"]);
  assert.ok(
    overLimit.notes.some(
      (note) =>
        note.includes("binary skipped") &&
        note.includes(`maxBinaryBytes ${strongSize - 1}`) &&
        note.includes("electron.exe")
    )
  );

  const tempRootWeak = makeTemp(t);
  const releaseWeak = path.join(tempRootWeak, "release");
  const weakAbs = writeBinary(releaseWeak, "helper.exe", fuseBlock(HARDENED_WIRE));
  const weakSize = statSync(weakAbs).size;
  const weakSkip = await scanRelease(releaseWeak, { limits: { maxBinaryBytes: weakSize - 1 } });
  assert.equal(weakSkip.binaries[0].status, "skipped");
  assert.deepEqual(weakSkip.findings, []);
  assert.ok(
    weakSkip.notes.some(
      (note) => note.includes("binary skipped") && note.includes("helper.exe")
    )
  );
  const explicitSkip = await scanRelease(weakAbs, { limits: { maxBinaryBytes: weakSize - 1 } });
  assert.equal(explicitSkip.binaries[0].explicit_target, true);
  assert.equal(explicitSkip.binaries[0].status, "skipped");
  assert.deepEqual(ruleIds(explicitSkip), ["NREA-EFUSE-013"]);

  const tempRootCount = makeTemp(t);
  const releaseCount = path.join(tempRootCount, "release");
  writeBinary(releaseCount, "a-helper.exe", fuseBlock(HARDENED_WIRE));
  writeBinary(releaseCount, "sub/electron.exe", fuseBlock(HARDENED_WIRE));
  writeBinary(releaseCount, "z-tool.exe", fuseBlock(HARDENED_WIRE));
  const limited = await scanRelease(releaseCount, { limits: { maxBinaries: 1 } });
  assert.equal(limited.binaries_found, 3);
  assert.equal(limited.binaries_scanned, 1);
  assert.equal(limited.binaries_truncated, true);
  assert.equal(limited.binaries[0].path, "sub/electron.exe");
  assert.equal(limited.binaries[0].candidate, "strong");
  assert.ok(
    limited.notes.some(
      (note) => note.includes("binary limit reached: scanned 1 of 3 candidate binaries")
    )
  );
  assertNoLocalPaths(JSON.stringify(limited), tempRootCount);

  const tempRootDepth = makeTemp(t);
  const releaseDepth = path.join(tempRootDepth, "release");
  writeBinary(releaseDepth, "a/b/electron.exe", fuseBlock(HARDENED_WIRE));
  const depthZero = await scanRelease(releaseDepth, { limits: { maxSearchDepth: 0 } });
  assert.equal(depthZero.binaries_found, 0);
  assert.ok(depthZero.notes.some((note) => note.includes("no Electron candidate binaries found")));
  const depthOne = await scanRelease(releaseDepth, { limits: { maxSearchDepth: 1 } });
  assert.equal(depthOne.binaries_found, 0);
  const depthTwo = await scanRelease(releaseDepth, { limits: { maxSearchDepth: 2 } });
  assert.equal(depthTwo.binaries_found, 1);
  assert.equal(depthTwo.binaries[0].path, "a/b/electron.exe");

  const tempRootWire = makeTemp(t);
  const releaseWire = path.join(tempRootWire, "release");
  const longWire = Buffer.from(HARDENED_WIRE.repeat(28) + "010", "ascii");
  assert.equal(longWire.length, 255);
  writeBinary(releaseWire, "electron.exe", fuseBlock(longWire, { length: 255 }));
  const longReport = await scanRelease(releaseWire);
  assert.equal(longReport.binaries[0].copies[0].wire_bytes_read, 255);
  assert.equal(longReport.binaries[0].copies[0].extra_slots, 246);
  assert.deepEqual(longReport.findings, []);
  assert.ok(
    longReport.notes.some((note) =>
      note.includes("246 slot(s) beyond the known v1 schema (9 fuses)")
    )
  );

  const tempRootWireTrunc = makeTemp(t);
  const releaseWireTrunc = path.join(tempRootWireTrunc, "release");
  writeBinary(
    releaseWireTrunc,
    "electron.exe",
    fuseBlock("01001", { length: 255 })
  );
  const longTruncReport = await scanRelease(releaseWireTrunc);
  assert.equal(longTruncReport.binaries[0].copies[0].wire_bytes_read, 5);
  assert.equal(longTruncReport.binaries[0].copies[0].wire_truncated, true);
  assert.equal(longTruncReport.binaries[0].copies[0].extra_slots, 0);
  assert.deepEqual(ruleIds(longTruncReport), ["NREA-EFUSE-010"]);
  assert.equal(
    longTruncReport.notes.some((note) => note.includes("slot(s) beyond the known v1 schema")),
    false
  );
});

test("report paths stay relative and sanitized for nested and traversal targets", async (t) => {
  const tempRoot = makeTemp(t);
  const releaseDir = path.join(tempRoot, "release");
  const nestedAbs = writeBinary(releaseDir, "bin/electron.exe", fuseBlock(DEFAULT_WIRE));
  const traversalTarget = path.join(releaseDir, "bin", "..", "bin", "electron.exe");

  const report = await scanRelease(traversalTarget);
  assert.equal(report.target_kind, "binary");
  assert.equal(report.root_label, "electron.exe");
  assert.equal(report.binaries[0].path, "electron.exe");
  assert.equal(report.binaries[0].explicit_target, true);
  assert.ok(report.findings.length > 0);
  const serialized = JSON.stringify(report);
  assertNoLocalPaths(serialized, tempRoot);
  assert.equal(serialized.includes(".."), false);
  assert.equal(serialized.includes(nestedAbs), false);

  const dirReport = await scanRelease(path.join(releaseDir, "bin", ".."));
  assert.equal(dirReport.target_kind, "release-directory");
  assert.equal(dirReport.root_label, "release");
  assert.equal(dirReport.binaries[0].path, "bin/electron.exe");
  assert.equal(dirReport.binaries[0].candidate, "strong");
  const dirSerialized = JSON.stringify(dirReport);
  assertNoLocalPaths(dirSerialized, tempRoot);
  assert.equal(dirSerialized.includes(".."), false);

  const jsonName = "nested/report.json";
  const cliRun = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, releaseDir, "--json", jsonName],
    { cwd: tempRoot, encoding: "utf8", windowsHide: true }
  );
  assert.equal(cliRun.status, 1, cliRun.stderr);
  assert.equal(/C:[\\/]+Users/i.test(cliRun.stdout), false);
  assert.equal(cliRun.stdout.includes(tempRoot), false);
  assert.equal(cliRun.stdout.includes(".."), false);
  assert.equal(cliRun.stdout.includes("\\"), false);
  const writtenText = readFileSync(path.join(tempRoot, "nested", "report.json"), "utf8");
  assertNoLocalPaths(writtenText, tempRoot);
  assert.equal(writtenText.includes(".."), false);
});

test("temporary test directories are cleaned up", () => {
  assert.ok(TEMP_DIRS.length > 0);
  for (const dir of TEMP_DIRS) {
    assert.equal(existsSync(dir), false, `temp directory was not removed: ${path.basename(dir)}`);
  }
});
