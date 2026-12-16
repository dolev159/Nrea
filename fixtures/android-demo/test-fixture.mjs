// Verifies the committed synthetic Android APK fixture:
// - release/nrea-android-demo.apk parses as a classic ZIP archive and every
//   stored/deflated entry passes its CRC-32 check in memory
// - it lists the expected synthetic entries with clean relative paths
// - the committed binary AndroidManifest.xml parses as AXML with the expected flags
// - the synthetic classes.dex / classes2.dex are real minimal DEX 035 files with
//   valid header/magic/checksum/signature; the debug DEX exposes debug_info,
//   source_file_idx and a synthetic absolute build path, and the stripped DEX
//   has none of those
// - archive bytes contain no local absolute paths
// - rebuilding apk-src reproduces the committed archive bytes (deterministic)
// - the fixture produces the expected adapter findings (including NREA-DEX-*)
//
// Usage (from repo root): node --test fixtures/android-demo/test-fixture.mjs

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  FIXTURE_MANIFEST_SPEC,
  buildDebugDex,
  buildFixtureApk,
  buildManifestAxml,
  buildStrippedDex
} from "./build-apk.mjs";
import {
  normalizeEntry,
  parseBinaryManifest,
  readZipDirectory,
  scanRelease
} from "../../integrations/android/scan-apk.mjs";
import { adler32, parseDexBuffer } from "../../integrations/android/scan-dex.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, "..", "..");
const APK_PATH = path.join(HERE, "release", "nrea-android-demo.apk");
const APK_SRC = path.join(HERE, "apk-src");
const RELEASE_DIR = path.join(HERE, "release");

const EXPECTED_ENTRIES = [
  "AndroidManifest.xml",
  "assets/config/dev.json",
  "assets/config/local.env",
  "assets/config/prod.json",
  "assets/docs/internal-notes.md",
  "assets/src/PricingEngine.java",
  "assets/web/app.js",
  "assets/web/app.js.map",
  "classes.dex",
  "classes2.dex",
  "lib/arm64-v8a/libdemo.so",
  "proguard/mapping.txt",
  "res/raw/notice.txt",
  "resources.arsc"
];

function sha256(buffer) {
  return createHash("sha256").update(buffer).digest("hex");
}

test("committed APK exists, lists expected entries and every CRC-32 is valid", () => {
  assert.equal(existsSync(APK_PATH), true, "release/nrea-android-demo.apk is missing; run build-apk.mjs");
  const info = readZipDirectory(APK_PATH);
  assert.equal(info.entries_total, EXPECTED_ENTRIES.length);
  assert.equal(info.entries_truncated, false);
  assert.deepEqual(
    info.entries.map((entry) => entry.name).sort(),
    EXPECTED_ENTRIES
  );
  for (const entry of info.entries) {
    assert.equal(entry.encrypted, false, entry.name);
    assert.ok(entry.method === 0 || entry.method === 8, entry.name);
    assert.ok(entry.uncompressed > 0, entry.name);
    assert.equal(entry.crc_valid, true, `${entry.name}: ${entry.error}`);
    assert.equal(entry.error, null, entry.name);
  }
});

test("committed archive entry names are clean relative paths", () => {
  const info = readZipDirectory(APK_PATH);
  for (const entry of info.entries) {
    const raw = entry.raw_name;
    assert.equal(raw.includes("\\"), false, raw);
    assert.equal(raw.startsWith("/"), false, raw);
    assert.equal(raw.includes(".."), false, raw);
    assert.equal(/[A-Za-z]:/.test(raw), false, raw);
    assert.equal(/[\x00-\x1f\x7f]/.test(raw), false, JSON.stringify(raw));
    assert.equal(normalizeEntry(raw), raw, raw);
    for (const segment of raw.split("/")) {
      assert.notEqual(segment, "", raw);
      assert.notEqual(segment, ".", raw);
      assert.notEqual(segment, "..", raw);
      assert.equal(segment.includes(":"), false, raw);
    }
  }
});

test("committed binary AndroidManifest.xml parses as AXML", () => {
  const manifest = parseBinaryManifest(buildManifestAxml(FIXTURE_MANIFEST_SPEC));
  assert.equal(manifest.package, "com.example.nreademo");
  assert.equal(manifest.debuggable, true);
  assert.equal(manifest.allow_backup, true);
  assert.equal(manifest.uses_cleartext_traffic, true);
  assert.deepEqual(manifest.exported_components, [
    { type: "activity", name: "com.example.nreademo.MainActivity" }
  ]);
  assert.equal(manifest.exported_components_truncated, false);
});

test("synthetic DEX buffers have valid header, magic, checksum and signature", () => {
  for (const [label, buffer] of [
    ["classes.dex", buildDebugDex()],
    ["classes2.dex", buildStrippedDex()]
  ]) {
    assert.equal(buffer.subarray(0, 8).toString("latin1"), "dex\n035\0", label);
    assert.equal(buffer.readUInt32LE(32), buffer.length, `${label}: file_size`);
    assert.equal(buffer.readUInt32LE(36), 0x70, `${label}: header_size`);
    assert.equal(buffer.readUInt32LE(40), 0x12345678, `${label}: endian_tag`);
    assert.ok(buffer.readUInt32LE(52) >= 0x70, `${label}: map_off`);
    assert.equal(buffer.readUInt32LE(8), adler32(buffer.subarray(12)), `${label}: Adler-32`);
    const signature = createHash("sha1").update(buffer.subarray(32)).digest();
    assert.equal(signature.equals(buffer.subarray(12, 32)), true, `${label}: SHA-1`);
    const parsed = parseDexBuffer(buffer);
    assert.equal(parsed.parsed, true, label);
    assert.equal(parsed.version, "035", label);
    assert.equal(parsed.checksum_valid, true, label);
    assert.equal(parsed.signature_valid, true, label);
    assert.equal(parsed.complete, true, label);
  }
});

test("debug DEX metadata is found and stripped DEX metadata is clean", () => {
  const debug = parseDexBuffer(buildDebugDex());
  assert.equal(debug.class_count, 2);
  assert.equal(debug.method_count, 3);
  assert.equal(debug.methods_with_code, 3);
  assert.equal(debug.methods_with_debug_info, 3);
  assert.equal(debug.source_file_classes, 2);
  assert.deepEqual(debug.source_files.slice().sort(), ["LicenseGate.kt", "PricingEngine.kt"]);
  assert.equal(debug.absolute_path_count, 1);
  assert.deepEqual(debug.absolute_paths, ["<abs>/.../PricingEngine.kt"]);
  assert.equal(debug.kotlin_metadata, true);
  assert.equal(debug.kotlin_metadata_in_string_table, true);
  assert.equal(debug.kotlin_metadata_in_type_table, false);
  assert.equal(debug.kotlin_metadata_marker_count, 1);
  assert.deepEqual(debug.kotlin_metadata_markers, ["string:kotlin.Metadata"]);
  assert.equal(debug.limited_reasons.length, 0);
  const serialized = JSON.stringify(debug);
  assert.equal(serialized.includes("/home/ci/build/nreademo/PricingEngine.kt"), false);
  assert.equal(serialized.includes("build/nreademo"), false);

  const stripped = parseDexBuffer(buildStrippedDex());
  assert.equal(stripped.class_count, 1);
  assert.equal(stripped.method_count, 1);
  assert.equal(stripped.methods_with_code, 1);
  assert.equal(stripped.methods_with_debug_info, 0);
  assert.equal(stripped.source_file_classes, 0);
  assert.deepEqual(stripped.source_files, []);
  assert.equal(stripped.absolute_path_count, 0);
  assert.deepEqual(stripped.absolute_paths, []);
  assert.equal(stripped.kotlin_metadata, false);
  assert.equal(stripped.kotlin_metadata_in_string_table, false);
  assert.equal(stripped.kotlin_metadata_in_type_table, false);
  assert.equal(stripped.kotlin_metadata_marker_count, 0);
  assert.deepEqual(stripped.kotlin_metadata_markers, []);
  assert.equal(stripped.complete, true);
});

test("archive bytes contain no local absolute paths", () => {
  const bytes = readFileSync(APK_PATH);
  const text = bytes.toString("latin1");
  assert.equal(/C:[\\/]+Users/i.test(text), false);
  assert.equal(text.includes(HERE), false);
  assert.equal(text.includes(REPO_ROOT), false);
  assert.equal(text.includes(REPO_ROOT.replace(/\\/g, "/")), false);
});

test("rebuilding apk-src reproduces the committed archive bytes", () => {
  const first = buildFixtureApk(APK_SRC);
  const second = buildFixtureApk(APK_SRC);
  const committed = readFileSync(APK_PATH);
  assert.equal(sha256(first), sha256(second), "APK building is not deterministic");
  assert.equal(
    sha256(first),
    sha256(committed),
    "committed nrea-android-demo.apk is stale; run node fixtures/android-demo/build-apk.mjs"
  );
});

test("fixture release directory produces the expected adapter findings", async () => {
  const report = await scanRelease(RELEASE_DIR);
  assert.equal(report.experimental, true);
  assert.equal(report.target_kind, "release-directory");
  assert.equal(report.archives_found, 1);
  assert.equal(report.archives_scanned, 1);
  assert.equal(report.archives[0].entries_scanned, EXPECTED_ENTRIES.length);
  assert.equal(report.archives[0].entries_uninspected, 0);
  assert.equal(report.archives[0].entries_read_errors, 0);
  assert.equal(report.archives[0].manifest.parsed, true);
  assert.equal(report.archives[0].manifest.format, "binary-axml");
  assert.equal(report.archives[0].manifest.debuggable, true);
  assert.equal(report.archives[0].native_libs.count, 1);
  assert.equal(report.archives[0].text.files_scanned, 9);
  assert.deepEqual(report.summary, { critical: 0, high: 7, medium: 7, low: 1, info: 4, total: 19 });

  const dex = report.archives[0].dex;
  assert.equal(dex.present, true);
  assert.equal(dex.multi_dex, true);
  assert.equal(dex.files_total, 2);
  assert.equal(dex.files_scanned, 2);
  assert.equal(dex.files_uninspected, 0);
  assert.equal(dex.parse_errors, 0);
  assert.equal(dex.classes, 3);
  assert.equal(dex.methods, 4);
  assert.equal(dex.methods_with_code, 4);
  assert.equal(dex.methods_with_debug_info, 3);
  assert.equal(dex.source_file_classes, 2);
  assert.equal(dex.absolute_path_count, 1);
  assert.equal(dex.kotlin_metadata_files, 1);
  assert.deepEqual(dex.files.map((file) => file.path), ["classes.dex", "classes2.dex"]);
  assert.equal(dex.files[1].complete, true);
  assert.equal(dex.files[1].methods_with_debug_info, 0);
  assert.equal(dex.files[1].source_file_classes, 0);
  assert.equal(dex.files[1].absolute_path_count, 0);
  const serialized = JSON.stringify(report);
  assert.equal(serialized.includes("/home/ci/build/nreademo/PricingEngine.kt"), false);
  assert.equal(serialized.includes("/home/ci/"), false);
  assert.equal(serialized.includes("<abs>/.../PricingEngine.kt"), true);

  const prefix = "nrea-android-demo.apk!";
  const byRule = (rule) =>
    report.findings.filter((finding) => finding.rule_id === rule).map((finding) => finding.path);
  assert.deepEqual(byRule("NREA-APK-001"), [`${prefix}assets/src/PricingEngine.java`]);
  assert.deepEqual(byRule("NREA-APK-002"), [`${prefix}assets/web/app.js.map`]);
  assert.deepEqual(byRule("NREA-APK-003"), [`${prefix}proguard/mapping.txt`]);
  assert.deepEqual(byRule("NREA-APK-004"), [`${prefix}assets/config/local.env`]);
  assert.deepEqual(byRule("NREA-APK-005"), [`${prefix}assets/config/dev.json`]);
  assert.deepEqual(byRule("NREA-APK-006"), [`${prefix}assets/docs/internal-notes.md`]);
  assert.deepEqual(byRule("NREA-APK-007"), [`${prefix}assets/config/local.env`]);
  assert.deepEqual(byRule("NREA-APK-008"), [`${prefix}AndroidManifest.xml`]);
  assert.deepEqual(byRule("NREA-APK-010").sort(), [
    `${prefix}assets/config/dev.json`,
    `${prefix}assets/config/local.env`,
    `${prefix}assets/docs/internal-notes.md`
  ]);
  assert.deepEqual(byRule("NREA-APK-013"), [`${prefix}AndroidManifest.xml`]);
  assert.deepEqual(byRule("NREA-APK-014"), [`${prefix}AndroidManifest.xml`]);
  assert.deepEqual(byRule("NREA-APK-015"), [
    `${prefix}AndroidManifest.xml#activity:com.example.nreademo.MainActivity`
  ]);
  assert.deepEqual(byRule("NREA-APK-017"), ["nrea-android-demo.apk"]);
  assert.deepEqual(byRule("NREA-DEX-001"), [`${prefix}classes.dex`]);
  assert.deepEqual(byRule("NREA-DEX-002"), [`${prefix}classes.dex`]);
  assert.deepEqual(byRule("NREA-DEX-003"), [`${prefix}classes.dex`]);
  assert.deepEqual(byRule("NREA-DEX-004"), []);
  assert.deepEqual(byRule("NREA-DEX-005"), [`${prefix}classes.dex`]);
  assert.ok(report.notes.some((note) => note.includes("multi-dex archive with 2 classes*.dex")));
  assert.ok(report.capabilities.some((capability) => capability.id === "android-dex-metadata"));
});
