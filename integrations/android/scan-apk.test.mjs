// Tests for the optional NREA Android APK release-audit adapter.
// Usage (from repo root): node --test integrations/android/scan-apk.test.mjs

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
  DEMO_MARKER,
  buildDebugDex,
  buildManifestAxml,
  buildStrippedDex,
  buildZipBuffer
} from "../../fixtures/android-demo/build-apk.mjs";
import {
  DEFAULT_LIMITS,
  countAtOrAbove,
  devConfigInfo,
  isEnvEntry,
  isInternalDocEntry,
  isNativeLibEntry,
  isShippedSourceEntry,
  isSourceMapEntry,
  isTextLikeEntry,
  isUnsafeRawPath,
  debugSymbolInfo,
  normalizeEntry,
  scanRelease
} from "./scan-apk.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, "..", "..");
const FIXTURE_RELEASE = path.join(REPO_ROOT, "fixtures", "android-demo", "release");
const FIXTURE_APK = path.join(FIXTURE_RELEASE, "nrea-android-demo.apk");
const SCAN_SCRIPT = path.join(HERE, "scan-apk.mjs");

const TEMP_DIRS = [];

// Runtime-constructed synthetic placeholder; never a real credential and never
// written as a literal secret-assignment line in this test source.
const FAKE_VALUE = ["DEMO", "VALUE", "1234567890"].join("_");
function secretAssignment(value) {
  return `API_KEY="${value}"`;
}

function makeTemp(t, prefix = "nrea-android-test-") {
  const dir = mkdtempSync(path.join(tmpdir(), prefix));
  TEMP_DIRS.push(dir);
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function writeFile(root, rel, data) {
  const abs = path.join(root, ...rel.split("/"));
  mkdirSync(path.dirname(abs), { recursive: true });
  writeFileSync(abs, data);
  return abs;
}

function writeApk(root, rel, entries) {
  return writeFile(root, rel, buildZipBuffer(entries));
}

const CLEAN_MANIFEST = buildManifestAxml({
  packageName: "com.example.clean",
  debuggable: false,
  allowBackup: false,
  usesCleartextTraffic: false,
  components: [{ type: "activity", name: "com.example.clean.MainActivity", exported: false }]
});

function cleanEntries() {
  return [
    { name: "AndroidManifest.xml", data: CLEAN_MANIFEST, compress: false },
    { name: "classes.dex", data: buildStrippedDex(), compress: false },
    { name: "resources.arsc", data: Buffer.from([0x02, 0x00, 0x0c, 0x00, 0x00, 0x00]), compress: false },
    { name: "assets/config/prod.json", data: '{"demo":true}\n', compress: true },
    { name: "assets/web/app.js", data: "export const value = 1;\n", compress: true },
    { name: "res/raw/notice.txt", data: "clean runtime notice\n", compress: true }
  ];
}

async function scanApkBuffer(t, entries, limits, rel = "app.apk") {
  const root = makeTemp(t);
  const apk = writeApk(root, rel, entries);
  return scanRelease(apk, { limits });
}

test("classifiers recognize Android exposure policies", () => {
  assert.equal(isShippedSourceEntry("assets/src/PricingEngine.java"), true);
  assert.equal(isShippedSourceEntry("assets/src/web/index.js"), true);
  assert.equal(isShippedSourceEntry("assets/web/app.js"), false);
  assert.equal(isShippedSourceEntry("kotlin/com/example/Main.kt"), true);
  assert.equal(isSourceMapEntry("assets/web/app.js.map"), true);
  assert.deepEqual(debugSymbolInfo("proguard/mapping.txt"), { severity: "high", kind: "mapping" });
  assert.deepEqual(debugSymbolInfo("lib/arm64-v8a/libdemo.pdb"), { severity: "high", kind: "pdb" });
  assert.deepEqual(debugSymbolInfo("lib/arm64-v8a/libdemo.sym"), { severity: "medium", kind: "symbol" });
  assert.equal(debugSymbolInfo("assets/config/prod.json"), null);
  assert.equal(isEnvEntry("assets/config/local.env"), true);
  assert.equal(isEnvEntry(".env.production"), true);
  assert.equal(devConfigInfo("assets/config/dev.json")?.severity, "medium");
  assert.equal(devConfigInfo("application-dev.properties")?.kind, "dev-config");
  assert.equal(devConfigInfo("google-services.json")?.kind, "google-services");
  assert.equal(devConfigInfo("application.properties"), null);
  assert.equal(isInternalDocEntry("assets/docs/internal-notes.md"), true);
  assert.equal(isInternalDocEntry("docs/dev-notes.md"), true);
  assert.equal(isInternalDocEntry("assets/docs/release-notes.md"), false);
  assert.equal(isTextLikeEntry("assets/config/local.env"), true);
  assert.equal(isTextLikeEntry("classes.dex"), false);
  assert.equal(isNativeLibEntry("lib/arm64-v8a/libdemo.so"), true);
  assert.equal(isNativeLibEntry("lib/arm64-v8a/libdemo.so.1"), false);
  assert.equal(isUnsafeRawPath("../evil.txt"), true);
  assert.equal(isUnsafeRawPath("/abs/evil.txt"), true);
  assert.equal(isUnsafeRawPath("C:/drive/evil.txt"), true);
  assert.equal(isUnsafeRawPath("bad\x01name.txt"), true);
  assert.equal(isUnsafeRawPath("assets/ok.txt"), false);
  assert.equal(normalizeEntry("..\\..\\assets\\src\\A.java"), "assets/src/A.java");
  assert.equal(countAtOrAbove([{ severity: "high" }, { severity: "info" }], "high"), 1);
  assert.equal(countAtOrAbove([{ severity: "high" }], "critical"), 0);
  assert.equal(countAtOrAbove([{ severity: "high" }], "none"), 0);
  assert.equal(DEFAULT_LIMITS.maxArchiveBytes, 256 * 1024 * 1024);
  assert.equal(DEFAULT_LIMITS.maxEntryBytes, 16 * 1024 * 1024);
  assert.equal(DEFAULT_LIMITS.maxTotalInspectedBytes, 64 * 1024 * 1024);
});

test("clean APK passes with zero findings and a parsed manifest", async (t) => {
  const report = await scanApkBuffer(t, cleanEntries());
  assert.equal(report.experimental, true);
  assert.equal(report.target_kind, "apk-archive");
  assert.equal(report.root_label, "app.apk");
  assert.equal(report.schema_version, "1.0");
  assert.equal(report.tool.name, "nrea-android-apk-adapter");
  assert.equal(report.archives_found, 1);
  assert.equal(report.archives_scanned, 1);
  assert.deepEqual(report.findings, []);
  assert.deepEqual(report.summary, { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 });
  const archive = report.archives[0];
  assert.equal(archive.entries_total, 6);
  assert.equal(archive.entries_scanned, 6);
  assert.equal(archive.entries_uninspected, 0);
  assert.equal(archive.entries_read_errors, 0);
  assert.equal(archive.manifest.present, true);
  assert.equal(archive.manifest.format, "binary-axml");
  assert.equal(archive.manifest.parsed, true);
  assert.equal(archive.manifest.package, "com.example.clean");
  assert.equal(archive.manifest.debuggable, false);
  assert.equal(archive.manifest.allow_backup, false);
  assert.equal(archive.manifest.uses_cleartext_traffic, false);
  assert.deepEqual(archive.manifest.exported_components, []);
  assert.equal(archive.native_libs.count, 0);
  assert.equal(archive.text.files_scanned, 3);
  assert.ok(archive.text.bytes_scanned > 0);
  assert.equal(archive.sha256.length, 64);
});

test("fixture APK produces expected findings and never echoes secret values", async () => {
  const report = await scanRelease(FIXTURE_APK);
  assert.equal(report.root_label, "nrea-android-demo.apk");
  assert.deepEqual(report.summary, { critical: 0, high: 7, medium: 7, low: 1, info: 4, total: 19 });
  const archive = report.archives[0];
  assert.equal(archive.entries_scanned, 14);
  assert.equal(archive.dex.present, true);
  assert.equal(archive.dex.multi_dex, true);
  assert.equal(archive.dex.files_total, 2);
  assert.equal(archive.dex.files_scanned, 2);
  assert.equal(archive.dex.methods_with_debug_info, 3);
  assert.equal(archive.dex.source_file_classes, 2);
  assert.equal(archive.dex.absolute_path_count, 1);
  assert.ok(report.findings.some((finding) => finding.rule_id === "NREA-DEX-001"));
  assert.ok(report.findings.some((finding) => finding.rule_id === "NREA-DEX-002"));
  assert.ok(report.findings.some((finding) => finding.rule_id === "NREA-DEX-003"));
  const kotlinFinding = report.findings.find((finding) => finding.rule_id === "NREA-DEX-005");
  assert.ok(kotlinFinding);
  assert.equal(kotlinFinding.severity, "low");
  assert.match(kotlinFinding.evidence, /string:kotlin\.Metadata/);
  assert.equal(report.findings.some((finding) => finding.rule_id === "NREA-DEX-004"), false);
  assert.equal(report.findings.some((finding) => finding.path.endsWith("classes2.dex")), false);
  assert.ok(report.capabilities.some((capability) => capability.id === "android-dex-metadata"));
  assert.ok(report.notes.some((note) => note.includes("multi-dex archive with 2 classes*.dex")));
  assert.equal(archive.manifest.parsed, true);
  assert.equal(archive.manifest.format, "binary-axml");
  assert.equal(archive.manifest.debuggable, true);
  assert.equal(archive.native_libs.count, 1);
  assert.deepEqual(archive.native_libs.abis, ["arm64-v8a"]);
  assert.equal(archive.native_libs.elf_valid, 1);
  assert.deepEqual(archive.native_libs.debug_markers, [
    { path: "lib/arm64-v8a/libdemo.so", markers: [".debug_info", ".debug_line"] }
  ]);
  const secretFinding = report.findings.find((finding) => finding.rule_id === "NREA-APK-007");
  assert.ok(secretFinding);
  assert.equal(secretFinding.severity, "high");
  assert.match(secretFinding.evidence, /secret-like assignment/);
  const serialized = JSON.stringify(report);
  assert.equal(serialized.includes(DEMO_MARKER), false);
  assert.equal(serialized.includes(secretAssignment(DEMO_MARKER)), false);
  assert.equal(serialized.includes(REPO_ROOT), false);
  assert.equal(serialized.includes(REPO_ROOT.replace(/\\/g, "/")), false);
  assert.equal(serialized.includes("/home/ci/build/nreademo/PricingEngine.kt"), false);
  assert.equal(serialized.includes("<abs>/.../PricingEngine.kt"), true);
});

test("hostile entry names are sanitized and reported as unsafe paths", async (t) => {
  const entries = [
    ...cleanEntries(),
    { name: "../evil.txt", data: "traversal\n" },
    { name: "/abs/evil.txt", data: "absolute\n" },
    { name: "C:/drive/evil.txt", data: "drive\n" },
    { name: "bad\x01name.txt", data: "control\n" },
    { name: "back\\slash.txt", data: "backslash\n" }
  ];
  const report = await scanApkBuffer(t, entries);
  const unsafe = report.findings.filter((finding) => finding.rule_id === "NREA-APK-012");
  assert.equal(unsafe.length, 5);
  const labels = unsafe.map((finding) => finding.path.replace(/^app\.apk!/, "")).sort();
  assert.deepEqual(labels, ["abs/evil.txt", "back/slash.txt", "bad?name.txt", "drive/evil.txt", "evil.txt"]);
  for (const finding of unsafe) {
    assert.equal(finding.severity, "medium");
    assert.equal(finding.path.includes(".."), false);
    assert.equal(finding.path.includes("\\"), false);
    assert.equal(/[\x00-\x1f\x7f]/.test(finding.path), false);
  }
  assert.equal(report.summary.medium, 5);
  assert.equal(report.summary.total, 5);
});

test("archive size limit skips before hashing", async (t) => {
  const root = makeTemp(t);
  const apk = writeApk(root, "app.apk", cleanEntries());
  const report = await scanRelease(apk, { limits: { maxArchiveBytes: 16 } });
  assert.equal(report.archives[0].sha256, null);
  assert.equal(report.archives[0].error, "archive exceeds maxArchiveBytes limit");
  assert.equal(report.archives[0].entries_scanned, 0);
  assert.equal(report.summary.high, 1);
  assert.equal(report.findings[0].rule_id, "NREA-APK-009");
  assert.ok(report.notes.some((note) => note.includes("exceeds maxArchiveBytes")));
});

test("entry limit truncates and reports limited coverage", async (t) => {
  const report = await scanApkBuffer(t, cleanEntries(), { maxEntries: 2 });
  const archive = report.archives[0];
  assert.equal(archive.entries_total, 6);
  assert.equal(archive.entries_scanned, 2);
  assert.equal(archive.entries_truncated, true);
  assert.equal(archive.manifest.parsed, true);
  const limited = report.findings.filter((finding) => finding.rule_id === "NREA-APK-011");
  assert.equal(limited.length, 1);
  assert.equal(limited[0].severity, "medium");
  assert.match(limited[0].evidence, /entry limit reached/);
  assert.ok(report.notes.some((note) => note.includes("entry limit reached")));
});

test("per-entry size limit and total inspected byte budget limit coverage", async (t) => {
  const big = `${secretAssignment(FAKE_VALUE)}\n${"A".repeat(4096)}\n`;
  const entries = [...cleanEntries(), { name: "assets/big.txt", data: big, compress: true }];
  const limited = await scanApkBuffer(t, entries, { maxEntryBytes: 1024 });
  const archive = limited.archives[0];
  assert.equal(archive.entries_size_limited, 1);
  assert.equal(archive.entries_uninspected, 1);
  assert.equal(archive.manifest.parsed, true);
  assert.equal(
    limited.findings.some((finding) => finding.rule_id === "NREA-APK-007"),
    false,
    "size-limited entry content must not be scanned"
  );
  assert.equal(limited.findings.some((finding) => finding.rule_id === "NREA-APK-011"), true);

  const full = await scanApkBuffer(t, entries);
  assert.equal(full.archives[0].entries_uninspected, 0);
  assert.equal(full.findings.some((finding) => finding.rule_id === "NREA-APK-007"), true);
  assert.equal(JSON.stringify(full).includes(FAKE_VALUE), false);

  const manifestOnlyBudget = await scanApkBuffer(t, cleanEntries(), {
    maxTotalInspectedBytes: CLEAN_MANIFEST.length + 10
  });
  const budgetArchive = manifestOnlyBudget.archives[0];
  assert.equal(budgetArchive.manifest.parsed, true);
  assert.ok(budgetArchive.entries_budget_limited >= 1);
  assert.equal(budgetArchive.entries_uninspected >= 1, true);
  assert.equal(
    manifestOnlyBudget.findings.some((finding) => finding.rule_id === "NREA-APK-011"),
    true
  );
  assert.equal(
    manifestOnlyBudget.findings.some((finding) => finding.rule_id === "NREA-APK-007"),
    false
  );

  const tinyBudget = await scanApkBuffer(t, cleanEntries(), { maxTotalInspectedBytes: 1 });
  assert.equal(tinyBudget.archives[0].manifest.parsed, false);
  assert.ok(tinyBudget.archives[0].entries_budget_limited >= 1);
  assert.ok(tinyBudget.archives[0].entries_uninspected >= 1);
  assert.equal(
    tinyBudget.findings.some((finding) => finding.rule_id === "NREA-APK-016"),
    true
  );
});

test("text extraction budgets count skipped entries and limit coverage", async (t) => {
  const bySize = await scanApkBuffer(t, cleanEntries(), { maxTextBytes: 8 });
  assert.equal(bySize.archives[0].text.files_scanned, 0);
  assert.ok(bySize.archives[0].text.skipped_size_limit >= 1);
  assert.ok(bySize.findings.some((finding) => finding.rule_id === "NREA-APK-011"));
  assert.ok(bySize.notes.some((note) => note.includes("text extraction bounds skipped")));

  const byFiles = await scanApkBuffer(t, cleanEntries(), { maxTextFiles: 1 });
  assert.equal(byFiles.archives[0].text.files_scanned, 1);
  assert.ok(byFiles.archives[0].text.skipped_file_budget >= 1);
  assert.ok(byFiles.findings.some((finding) => finding.rule_id === "NREA-APK-011"));

  const byBytes = await scanApkBuffer(t, cleanEntries(), { maxTotalTextBytes: 5 });
  assert.equal(byBytes.archives[0].text.files_scanned, 0);
  assert.ok(byBytes.archives[0].text.skipped_byte_budget >= 1);
  assert.ok(byBytes.findings.some((finding) => finding.rule_id === "NREA-APK-011"));
});

test("compression ratio cap marks entries uninspected with path rules only", async (t) => {
  const entries = [
    ...cleanEntries(),
    { name: "assets/config/dev.json", data: Buffer.alloc(300000, 0x41), compress: true }
  ];
  const report = await scanApkBuffer(t, entries);
  const archive = report.archives[0];
  assert.equal(archive.entries_ratio_limited, 1);
  assert.equal(archive.entries_uninspected, 1);
  assert.equal(archive.text.files_scanned, 3);
  const pathFinding = report.findings.find((finding) => finding.rule_id === "NREA-APK-005");
  assert.ok(pathFinding, "path rules still apply to ratio-limited entries");
  assert.ok(report.findings.some((finding) => finding.rule_id === "NREA-APK-011"));
  assert.ok(report.notes.some((note) => note.includes("ratio_limit=1")));
});

test("corrupt, truncated and empty archives fail closed", async (t) => {
  const root = makeTemp(t);
  const valid = buildZipBuffer(cleanEntries());
  const variants = [
    ["truncated.apk", valid.subarray(0, valid.length - 20)],
    ["tiny.apk", valid.subarray(0, 50)],
    ["garbage.apk", Buffer.from("this is not a zip archive at all")],
    ["empty.apk", Buffer.alloc(0)]
  ];
  for (const [name, bytes] of variants) {
    const apk = writeFile(root, name, bytes);
    const report = await scanRelease(apk);
    assert.equal(report.archives[0].entries_scanned, 0, name);
    assert.ok(report.archives[0].error, name);
    assert.equal(report.summary.high, 1, name);
    assert.equal(report.findings[0].rule_id, "NREA-APK-009", name);
    assert.equal(report.findings[0].severity, "high", name);
    assert.ok(report.notes.some((note) => note.includes("archive could not be audited")), name);
  }
});

test("ZIP64 and multi-disk archives fail closed", async (t) => {
  const root = makeTemp(t);
  const base = buildZipBuffer(cleanEntries());
  const eocd = base.length - 22;
  assert.equal(base.readUInt32LE(eocd), 0x06054b50);

  const zip64 = Buffer.from(base);
  zip64.writeUInt16LE(0xffff, eocd + 8);
  zip64.writeUInt16LE(0xffff, eocd + 10);
  const zip64Report = await scanRelease(writeFile(root, "zip64.apk", zip64));
  assert.equal(zip64Report.archives[0].error, "ZIP64 archives are not supported");
  assert.equal(zip64Report.findings[0].rule_id, "NREA-APK-009");

  const multiDisk = Buffer.from(base);
  multiDisk.writeUInt16LE(1, eocd + 4);
  const multiReport = await scanRelease(writeFile(root, "multidisk.apk", multiDisk));
  assert.equal(multiReport.archives[0].error, "multi-disk ZIP archives are not supported");
  assert.equal(multiReport.findings[0].rule_id, "NREA-APK-009");

  const cdLimit = await scanRelease(writeFile(root, "cdlimit.apk", base), {
    limits: { maxCentralDirectoryBytes: 16 }
  });
  assert.equal(cdLimit.archives[0].error, "central directory exceeds maxCentralDirectoryBytes limit");
  assert.equal(cdLimit.findings[0].rule_id, "NREA-APK-009");
});

test("encrypted entries and unsupported compression are uninspected, not clean", async (t) => {
  const secret = secretAssignment(FAKE_VALUE);
  const entries = [
    ...cleanEntries(),
    {
      name: "assets/src/Secret.java",
      data: `// ${secret}\nclass Secret {}\n`,
      flags: 0x1,
      compress: false
    },
    {
      name: "assets/config/dev.json",
      data: `{"note":"${secret}"}\n`,
      method: 12,
      compress: false
    }
  ];
  const report = await scanApkBuffer(t, entries);
  const archive = report.archives[0];
  assert.equal(archive.entries_encrypted, 1);
  assert.equal(archive.entries_unsupported_compression, 1);
  assert.equal(archive.entries_uninspected, 2);
  assert.equal(archive.manifest.parsed, true);
  assert.equal(report.findings.some((finding) => finding.rule_id === "NREA-APK-001"), true);
  assert.equal(report.findings.some((finding) => finding.rule_id === "NREA-APK-005"), true);
  assert.equal(
    report.findings.some((finding) => finding.rule_id === "NREA-APK-007"),
    false,
    "encrypted/unsupported entry content must not be scanned"
  );
  const limited = report.findings.find((finding) => finding.rule_id === "NREA-APK-011");
  assert.ok(limited);
  assert.match(limited.evidence, /encrypted=1/);
  assert.match(limited.evidence, /unsupported_compression=1/);
  assert.ok(report.notes.some((note) => note.includes("not inspected")));
  assert.equal(JSON.stringify(report).includes(FAKE_VALUE), false);
});

test("CRC-32 mismatch is a read error and uninspected", async (t) => {
  const badText = cleanEntries().map((entry) =>
    entry.name === "assets/config/prod.json" ? { ...entry, crcOverride: 0xdeadbeef } : entry
  );
  const report = await scanApkBuffer(t, badText);
  const archive = report.archives[0];
  assert.equal(archive.entries_read_errors, 1);
  assert.equal(archive.entries_uninspected, 1);
  assert.equal(archive.text.skipped_read_error, 1);
  assert.equal(archive.manifest.parsed, true);
  assert.ok(report.findings.some((finding) => finding.rule_id === "NREA-APK-011"));
  assert.ok(report.notes.some((note) => note.includes("CRC-32 mismatch")));

  const badManifest = cleanEntries().map((entry) =>
    entry.name === "AndroidManifest.xml" ? { ...entry, crcOverride: 0xdeadbeef } : entry
  );
  const manifestReport = await scanApkBuffer(t, badManifest);
  assert.equal(manifestReport.archives[0].manifest.parsed, false);
  assert.match(manifestReport.archives[0].manifest.error, /CRC-32 mismatch/);
  assert.equal(manifestReport.archives[0].entries_read_errors, 1);
  assert.equal(manifestReport.archives[0].entries_uninspected, 1);
  assert.ok(manifestReport.findings.some((finding) => finding.rule_id === "NREA-APK-016"));
  assert.ok(manifestReport.findings.some((finding) => finding.rule_id === "NREA-APK-011"));
});

test("duplicate entry names are reported as uninspected", async (t) => {
  const entries = [
    ...cleanEntries(),
    { name: "assets/config/prod.json", data: '{"demo":false,"duplicate":true}\n', compress: true }
  ];
  const report = await scanApkBuffer(t, entries);
  const archive = report.archives[0];
  assert.equal(archive.entries_total, 7);
  assert.equal(archive.entries_scanned, 7);
  assert.equal(archive.entries_duplicate, 1);
  assert.equal(archive.entries_uninspected, 1);
  assert.equal(archive.text.files_scanned, 3);
  const limited = report.findings.find((finding) => finding.rule_id === "NREA-APK-011");
  assert.ok(limited);
  assert.match(limited.evidence, /duplicate_names=1/);
  assert.ok(report.notes.some((note) => note.includes("duplicate entry name")));
});

test("AXML debuggable detection and plain-text manifest fallback", async (t) => {
  const debugManifest = buildManifestAxml({
    packageName: "com.example.debug",
    debuggable: true,
    allowBackup: false,
    usesCleartextTraffic: false,
    components: []
  });
  const debugEntries = cleanEntries().map((entry) =>
    entry.name === "AndroidManifest.xml" ? { ...entry, data: debugManifest } : entry
  );
  const debugReport = await scanApkBuffer(t, debugEntries);
  assert.equal(debugReport.summary.high, 1);
  assert.equal(debugReport.summary.total, 1);
  assert.equal(debugReport.findings[0].rule_id, "NREA-APK-008");
  assert.equal(debugReport.findings[0].severity, "high");
  assert.equal(debugReport.archives[0].manifest.debuggable, true);
  assert.equal(debugReport.archives[0].manifest.allow_backup, false);

  const plainXml =
    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.plain">' +
    '<application android:debuggable="true" android:usesCleartextTraffic="true" android:allowBackup="false">' +
    '<activity android:name=".MainActivity" android:exported="true"/>' +
    '<service android:name=".HiddenService" android:exported="false"/>' +
    "</application></manifest>";
  const plainEntries = cleanEntries().map((entry) =>
    entry.name === "AndroidManifest.xml" ? { ...entry, data: plainXml } : entry
  );
  const plainReport = await scanApkBuffer(t, plainEntries);
  const manifest = plainReport.archives[0].manifest;
  assert.equal(manifest.format, "plain-xml");
  assert.equal(manifest.parsed, true);
  assert.equal(manifest.package, "com.example.plain");
  assert.equal(manifest.debuggable, true);
  assert.equal(manifest.uses_cleartext_traffic, true);
  assert.equal(manifest.allow_backup, false);
  assert.deepEqual(manifest.exported_components, [{ type: "activity", name: ".MainActivity" }]);
  const ruleIds = plainReport.findings.map((finding) => finding.rule_id).sort();
  assert.deepEqual(ruleIds, ["NREA-APK-008", "NREA-APK-013", "NREA-APK-015"]);
  assert.ok(
    plainReport.findings.some(
      (finding) => finding.rule_id === "NREA-APK-015" && finding.path.endsWith("#activity:.MainActivity")
    )
  );
});

test("malformed or missing AndroidManifest.xml produces a coverage finding", async (t) => {
  const truncatedManifest = CLEAN_MANIFEST.subarray(0, Math.floor(CLEAN_MANIFEST.length / 2));
  const malformedEntries = cleanEntries().map((entry) =>
    entry.name === "AndroidManifest.xml" ? { ...entry, data: truncatedManifest } : entry
  );
  const malformed = await scanApkBuffer(t, malformedEntries);
  const archive = malformed.archives[0];
  assert.equal(archive.manifest.present, true);
  assert.equal(archive.manifest.parsed, false);
  assert.ok(archive.manifest.error);
  assert.equal(malformed.findings.some((finding) => finding.rule_id === "NREA-APK-016"), true);
  assert.equal(malformed.findings.some((finding) => finding.rule_id === "NREA-APK-008"), false);
  assert.ok(malformed.notes.some((note) => note.includes("manifest could not be audited")));

  const unknownEntries = cleanEntries().map((entry) =>
    entry.name === "AndroidManifest.xml" ? { ...entry, data: "not xml or axml" } : entry
  );
  const unknown = await scanApkBuffer(t, unknownEntries);
  assert.equal(unknown.archives[0].manifest.parsed, false);
  assert.equal(unknown.findings.some((finding) => finding.rule_id === "NREA-APK-016"), true);

  const noManifestEntries = cleanEntries().filter((entry) => entry.name !== "AndroidManifest.xml");
  const missing = await scanApkBuffer(t, noManifestEntries);
  assert.equal(missing.archives[0].manifest.present, false);
  assert.equal(missing.findings.some((finding) => finding.rule_id === "NREA-APK-016"), true);
  assert.ok(missing.notes.some((note) => note.includes("AndroidManifest.xml not found")));
});

test("CLI writes JSON, gates on --fail-on, and handles usage errors", async (t) => {
  const run = (args) =>
    spawnSync(process.execPath, [SCAN_SCRIPT, ...args], {
      cwd: REPO_ROOT,
      encoding: "utf8",
      windowsHide: true
    });

  const fixtureHigh = run([FIXTURE_RELEASE, "--fail-on", "high"]);
  assert.equal(fixtureHigh.status, 1);
  assert.match(fixtureHigh.stdout, /android-apk-adapter \(experimental\): 1\/1 archive\(s\), 19 finding\(s\)/);
  assert.match(fixtureHigh.stderr, /7 finding\(s\) at or above severity "high"/);

  const fixtureCritical = run([FIXTURE_APK, "--fail-on", "critical"]);
  assert.equal(fixtureCritical.status, 0);

  const root = makeTemp(t);
  const cleanApk = writeApk(root, "clean.apk", cleanEntries());
  const jsonPath = path.join(root, "report.json");
  const cleanRun = run([cleanApk, "--json", jsonPath, "--fail-on", "high"]);
  assert.equal(cleanRun.status, 0);
  const written = JSON.parse(readFileSync(jsonPath, "utf8"));
  assert.equal(written.root_label, "clean.apk");
  assert.equal(written.summary.total, 0);
  assert.equal(JSON.stringify(written).includes(root), false);

  assert.equal(run([]).status, 2);
  assert.equal(run([FIXTURE_APK, "--fail-on", "bogus"]).status, 2);
  assert.equal(run([FIXTURE_APK, "--unknown-flag"]).status, 2);
  assert.equal(run([path.join(root, "does-not-exist.apk")]).status, 2);
  const notAnArchive = writeFile(root, "notes.txt", "not an apk\n");
  assert.equal(run([notAnArchive]).status, 2);
  const help = run(["--help"]);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /Usage: node scan-apk\.mjs/);
});

test("report path hygiene and directory discovery bounds", async (t) => {
  const root = makeTemp(t);
  const release = path.join(root, "release");
  mkdirSync(path.join(release, "sub"), { recursive: true });
  writeApk(release, "a.apk", cleanEntries());
  writeApk(release, "b.apk", cleanEntries());
  writeApk(release, "sub/c.apk", cleanEntries());
  writeFile(release, "notes.txt", "ignored\n");

  const full = await scanRelease(release);
  assert.equal(full.root_label, "release");
  assert.equal(full.archives_found, 3);
  assert.equal(full.archives_scanned, 3);
  assert.deepEqual(full.archives.map((archive) => archive.path), ["a.apk", "b.apk", "sub/c.apk"]);
  const serialized = JSON.stringify(full);
  assert.equal(serialized.includes(root), false);
  assert.equal(serialized.includes(root.replace(/\\/g, "/")), false);
  assert.equal(serialized.includes(root.replace(/\\/g, "\\\\")), false);
  assert.equal(serialized.includes(tmpdir()), false);

  const limited = await scanRelease(release, { limits: { maxArchives: 2 } });
  assert.equal(limited.archives_found, 3);
  assert.equal(limited.archives_scanned, 2);
  assert.equal(limited.archives_truncated, true);
  assert.ok(limited.notes.some((note) => note.includes("archive limit reached")));
  assert.equal(JSON.stringify(limited).includes(root), false);

  const shallow = await scanRelease(release, { limits: { maxSearchDepth: 0 } });
  assert.equal(shallow.archives_found, 2);
  assert.deepEqual(shallow.archives.map((archive) => archive.path), ["a.apk", "b.apk"]);

  const emptyDir = path.join(root, "empty");
  mkdirSync(emptyDir, { recursive: true });
  const empty = await scanRelease(emptyDir);
  assert.equal(empty.archives_found, 0);
  assert.equal(empty.summary.total, 0);
  assert.ok(empty.notes.some((note) => note.includes("no .apk or .aab archives found")));
});

test("AAB single-file target is audited as a ZIP with a manifest coverage note", async (t) => {
  const root = makeTemp(t);
  const aab = writeApk(root, "app-release.aab", [
    { name: "base/dex/classes.dex", data: buildStrippedDex(), compress: false },
    {
      name: "base/manifest/AndroidManifest.xml",
      data: Buffer.from([0x0a, 0x02, 0x08, 0x01]),
      compress: false
    },
    { name: "base/assets/config/dev.json", data: '{"demo":true}\n', compress: true }
  ]);
  const report = await scanRelease(aab);
  assert.equal(report.target_kind, "aab-archive");
  assert.equal(report.root_label, "app-release.aab");
  assert.equal(report.archives_scanned, 1);
  assert.equal(report.archives[0].manifest.present, true);
  assert.equal(report.archives[0].manifest.parsed, false);
  assert.match(report.archives[0].manifest.error, /protobuf/);
  assert.equal(report.archives[0].dex.files_scanned, 1);
  assert.equal(report.archives[0].dex.multi_dex, false);
  assert.equal(report.findings.some((finding) => finding.rule_id === "NREA-APK-016"), true);
  assert.equal(report.findings.some((finding) => finding.rule_id === "NREA-APK-005"), true);
});

const BASE_PATH = "base/manifest/AndroidManifest.xml";
const ANDROID_URI = "http://schemas.android.com/apk/res/android";

function field(number, value) {
  const bytes = Buffer.from(value);
  const length = [];
  let rest = bytes.length;
  while (rest > 127) {
    length.push((rest & 127) | 128);
    rest >>>= 7;
  }
  return Buffer.concat([Buffer.from([number * 8 + 2, ...length, rest]), bytes]);
}

function protoAttr(name, raw, bit, namespace = ANDROID_URI) {
  const parts = [field(1, namespace), field(2, name)];
  if (raw !== null) parts.push(field(3, raw));
  if (bit !== undefined) parts.push(field(6, field(7, [64, bit])));
  return field(4, Buffer.concat(parts));
}

function protoNode(tag, attrs, children = []) {
  return field(1, Buffer.concat([field(3, tag), ...attrs, ...children.map((child) => field(5, child))]));
}

function baseManifest(attrs, children = []) {
  return protoNode("manifest", [protoAttr("package", "org.example.app", undefined, "")], [
    protoNode("application", attrs, children)
  ]);
}

async function scanBundle(context, data, limits, extra = []) {
  return scanApkBuffer(context, [{ name: BASE_PATH, data, compress: true }, ...extra], limits, "test.AAB");
}

test("AAB selects the exact base path and reads compiled and literal flags", async (context) => {
  const data = baseManifest([
    protoAttr("debuggable", null, 1), protoAttr("allowBackup", "false", 0),
    protoAttr("usesCleartextTraffic", "true"), protoAttr("allowBackup", "true", 1, "urn:other")
  ], [protoNode("service", [protoAttr("exported", "true", 1), protoAttr("name", ".Worker")])]);
  const result = await scanBundle(context, data, {}, [{ name: "AndroidManifest.xml", data: CLEAN_MANIFEST }]);
  const manifest = result.archives[0].manifest;
  assert.equal(manifest.format, "protobuf-xml");
  assert.equal(manifest.package, "org.example.app");
  assert.equal(manifest.debuggable, true);
  assert.equal(manifest.allow_backup, false);
  assert.equal(manifest.uses_cleartext_traffic, true);
  assert.deepEqual(manifest.exported_components, [{ type: "service", name: ".Worker" }]);
  assert.deepEqual(result.findings.map((item) => item.rule_id).sort(), ["NREA-APK-008", "NREA-APK-013", "NREA-APK-015"]);
  assert.ok(result.findings.every((item) => item.path.startsWith(`test.AAB!${BASE_PATH}`)));
});

test("AAB absent flags are unknown, not false; exported components are bounded", async (context) => {
  const service = protoNode("service", [protoAttr("exported", null, 1)]);
  const result = await scanBundle(context, baseManifest([], Array(65).fill(service)));
  const manifest = result.archives[0].manifest;
  assert.equal(manifest.parsed, true);
  assert.equal(manifest.debuggable, null);
  assert.equal(manifest.exported_components.length, 64);
  assert.equal(manifest.exported_components_truncated, true);
});

test("AAB malformed wire data, unresolved flags, conflicting values and structural limits give no partial claims", async (context) => {
  const debug = protoAttr("debuggable", "true", 1);
  let deep = protoNode("meta-data", []);
  for (let depth = 0; depth < 33; depth += 1) deep = protoNode("meta-data", [], [deep]);
  for (const data of [
    Buffer.from([10, 128]), Buffer.from([10, 255, 255, 255, 255, 16]), Buffer.from([11]),
    baseManifest([debug]).subarray(0, -1), baseManifest([debug, debug]),
    baseManifest([protoAttr("allowBackup", "@bool/backup")]), baseManifest([protoAttr("debuggable", "false", 1)]),
    baseManifest([protoAttr("debuggable", null, 2)]), baseManifest([protoAttr("debuggable", Buffer.from([255]))]),
    baseManifest([debug], [deep]), baseManifest(Array(1025).fill(debug)), protoNode("manifest", [])
  ]) {
    const result = await scanBundle(context, data);
    assert.equal(result.archives[0].manifest.parsed, false);
    assert.equal(result.archives[0].manifest.debuggable, null);
    assert.ok(result.findings.some((item) => item.rule_id === "NREA-APK-016" && item.path.endsWith(BASE_PATH)));
    assert.ok(!result.findings.some((item) => item.rule_id === "NREA-APK-008"));
  }
});

test("AAB coverage issues survive ambiguous, missing and limited inputs", async (context) => {
  const data = baseManifest([protoAttr("debuggable", "true")]);
  const entry = { name: BASE_PATH, data };
  for (const result of [
    await scanBundle(context, data, { maxManifestBytes: 8 }),
    await scanBundle(context, data, { maxTotalInspectedBytes: 8 }),
    await scanBundle(context, data, {}, [entry]),
    await scanBundle(context, data, { maxEntries: 1 }, [{ name: "extra", data: "text" }]),
    await scanApkBuffer(context, [{ name: "AndroidManifest.xml", data: CLEAN_MANIFEST }], {}, "missing.aab"),
    await scanApkBuffer(context, [{ ...entry, crcOverride: 1 }], {}, "crc.aab")
  ]) {
    assert.equal(result.archives[0].manifest.parsed, false);
    assert.ok(result.findings.some((item) => item.rule_id === "NREA-APK-016"));
  }
});

test("temporary test directories are cleaned up", () => {
  assert.ok(TEMP_DIRS.length > 0);
  for (const dir of TEMP_DIRS) {
    assert.equal(existsSync(dir), false, `temp directory was not removed: ${path.basename(dir)}`);
  }
});
