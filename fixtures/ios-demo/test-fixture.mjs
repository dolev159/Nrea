// Verifies the committed synthetic iOS IPA fixture:
// - release/nrea-ios-demo.ipa parses as a classic ZIP archive and every
//   stored/deflated entry passes its CRC-32 check in memory
// - it lists the expected synthetic entries with clean relative paths
// - Info.plist and the CMS-wrapped provisioning profile parse conservatively
//   (XML plist) with the expected flags and without exposing sensitive values
// - archive bytes contain no local absolute paths
// - rebuilding ipa-src reproduces the committed archive bytes (deterministic)
// - the fixture produces the expected adapter findings
//
// Usage (from repo root): node --test fixtures/ios-demo/test-fixture.mjs

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  DEMO_CERT_BLOB_BASE64,
  DEMO_MARKER,
  DEMO_PROFILE_NAME,
  DEMO_TEAM_ID,
  DEMO_TEAM_NAME,
  FIXTURE_INFO_PLIST_XML,
  FIXTURE_PROFILE_PLIST_XML,
  buildFixtureIpa
} from "./build-ipa.mjs";
import {
  extractInfoPlistFields,
  extractProvisioningFields,
  normalizeEntry,
  parseProvisioningProfileBuffer,
  parseXmlPlist,
  readZipDirectory,
  scanRelease
} from "../../integrations/ios/scan-ipa.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, "..", "..");
const IPA_PATH = path.join(HERE, "release", "nrea-ios-demo.ipa");
const IPA_SRC = path.join(HERE, "ipa-src");
const RELEASE_DIR = path.join(HERE, "release");

const EXPECTED_ENTRIES = [
  "Payload/DemoApp.app/.env",
  "Payload/DemoApp.app/DemoApp",
  "Payload/DemoApp.app/Frameworks/Demo.framework/Demo",
  "Payload/DemoApp.app/Info.plist",
  "Payload/DemoApp.app/Sources/Pricing.swift",
  "Payload/DemoApp.app/config/dev.json",
  "Payload/DemoApp.app/config/prod.json",
  "Payload/DemoApp.app/docs/internal-notes.md",
  "Payload/DemoApp.app/embedded.mobileprovision",
  "Payload/DemoApp.app/res/notice.txt",
  "Payload/DemoApp.app/www/app.js.map",
  "Payload/DemoApp.app/www/app.ts"
];

function sha256(buffer) {
  return createHash("sha256").update(buffer).digest("hex");
}

test("committed IPA exists, lists expected entries and every CRC-32 is valid", () => {
  assert.equal(existsSync(IPA_PATH), true, "release/nrea-ios-demo.ipa is missing; run build-ipa.mjs");
  const info = readZipDirectory(IPA_PATH);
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
  const info = readZipDirectory(IPA_PATH);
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

test("Info.plist and synthetic CMS-wrapped provisioning profile parse as XML plists", () => {
  const info = extractInfoPlistFields({ format: "xml", value: parseXmlPlist(FIXTURE_INFO_PLIST_XML) });
  assert.equal(info.get_task_allow, true);
  assert.equal(info.ui_file_sharing_enabled, true);
  assert.equal(info.app_transport_security_present, true);
  assert.equal(info.allows_arbitrary_loads, true);
  assert.equal(info.bundle_identifier_present, true);

  const wrapped = Buffer.concat([
    Buffer.from("SYNTHETIC_CMS_WRAPPER_NOT_A_REAL_SIGNATURE\n", "utf8"),
    Buffer.from(FIXTURE_PROFILE_PLIST_XML, "utf8"),
    Buffer.from("\nSYNTHETIC_CMS_END\n", "utf8")
  ]);
  const parsed = parseProvisioningProfileBuffer(wrapped);
  assert.equal(parsed.format, "xml");
  const profile = extractProvisioningFields(parsed);
  assert.equal(profile.get_task_allow, true);
  assert.equal(profile.provisioned_devices_present, true);
  assert.equal(profile.provisioned_devices_count, 2);
  assert.equal(profile.expiration_present, true);
  assert.equal(profile.expired, true);
  assert.equal(profile.provisions_all_devices, null);
});

test("archive bytes contain no local absolute paths", () => {
  const bytes = readFileSync(IPA_PATH);
  const text = bytes.toString("latin1");
  assert.equal(/C:[\\/]+Users/i.test(text), false);
  assert.equal(text.includes(HERE), false);
  assert.equal(text.includes(REPO_ROOT), false);
  assert.equal(text.includes(REPO_ROOT.replace(/\\/g, "/")), false);
});

test("rebuilding ipa-src reproduces the committed archive bytes", () => {
  const first = buildFixtureIpa(IPA_SRC);
  const second = buildFixtureIpa(IPA_SRC);
  const committed = readFileSync(IPA_PATH);
  assert.equal(sha256(first), sha256(second), "IPA building is not deterministic");
  assert.equal(
    sha256(first),
    sha256(committed),
    "committed nrea-ios-demo.ipa is stale; run node fixtures/ios-demo/build-ipa.mjs"
  );
});

test("fixture release directory produces the expected adapter findings", async () => {
  const report = await scanRelease(RELEASE_DIR);
  assert.equal(report.experimental, true);
  assert.equal(report.target_kind, "release-directory");
  assert.equal(report.archives_found, 1);
  assert.equal(report.archives_scanned, 1);
  const archive = report.archives[0];
  assert.equal(archive.entries_scanned, EXPECTED_ENTRIES.length);
  assert.equal(archive.entries_uninspected, 0);
  assert.equal(archive.entries_read_errors, 0);
  assert.equal(archive.app_bundle.detected, true);
  assert.equal(archive.app_bundle.name, "DemoApp.app");
  assert.equal(archive.info_plist.parsed, true);
  assert.equal(archive.info_plist.format, "xml");
  assert.equal(archive.info_plist.get_task_allow, true);
  assert.equal(archive.info_plist.ui_file_sharing_enabled, true);
  assert.equal(archive.info_plist.allows_arbitrary_loads, true);
  assert.equal(archive.provisioning_profiles.length, 1);
  assert.equal(archive.provisioning_profiles[0].parsed, true);
  assert.equal(archive.provisioning_profiles[0].get_task_allow, true);
  assert.equal(archive.provisioning_profiles[0].provisioned_devices_present, true);
  assert.equal(archive.provisioning_profiles[0].expired, true);
  assert.equal(archive.frameworks.count, 1);
  assert.deepEqual(archive.frameworks.names, ["Demo.framework"]);
  assert.equal(archive.plugins.count, 0);
  assert.equal(archive.binaries.count, 2);
  assert.equal(archive.binaries.inspected, 2);
  assert.equal(archive.binaries.macho_magic, 2);
  assert.deepEqual(archive.binaries.debug_markers, [
    {
      path: "Payload/DemoApp.app/Frameworks/Demo.framework/Demo",
      markers: [".debug_info", ".debug_line"]
    }
  ]);
  assert.equal(archive.text.files_scanned, 8);
  assert.deepEqual(report.summary, { critical: 0, high: 7, medium: 7, low: 0, info: 4, total: 18 });

  const prefix = "nrea-ios-demo.ipa!Payload/DemoApp.app/";
  const byRule = (rule) =>
    report.findings.filter((finding) => finding.rule_id === rule).map((finding) => finding.path).sort();
  assert.deepEqual(byRule("NREA-IOS-001"), [`${prefix}Sources/Pricing.swift`, `${prefix}www/app.ts`]);
  assert.deepEqual(byRule("NREA-IOS-002"), [`${prefix}www/app.js.map`]);
  assert.deepEqual(byRule("NREA-IOS-003"), []);
  assert.deepEqual(byRule("NREA-IOS-004"), [`${prefix}.env`]);
  assert.deepEqual(byRule("NREA-IOS-005"), [`${prefix}config/dev.json`]);
  assert.deepEqual(byRule("NREA-IOS-006"), [`${prefix}docs/internal-notes.md`]);
  assert.deepEqual(byRule("NREA-IOS-007"), [`${prefix}.env`]);
  assert.deepEqual(byRule("NREA-IOS-008"), [`${prefix}embedded.mobileprovision`]);
  assert.deepEqual(byRule("NREA-IOS-009"), [`${prefix}embedded.mobileprovision`]);
  assert.deepEqual(byRule("NREA-IOS-010"), [`${prefix}embedded.mobileprovision`]);
  assert.deepEqual(byRule("NREA-IOS-011"), [`${prefix}Info.plist`]);
  assert.deepEqual(byRule("NREA-IOS-012"), [`${prefix}Info.plist`]);
  assert.deepEqual(byRule("NREA-IOS-013"), [`${prefix}Info.plist`]);
  assert.deepEqual(byRule("NREA-IOS-019"), ["nrea-ios-demo.ipa"]);
  assert.deepEqual(byRule("NREA-IOS-020"), [
    `${prefix}.env`,
    `${prefix}config/dev.json`,
    `${prefix}docs/internal-notes.md`
  ]);
  assert.deepEqual(byRule("NREA-IOS-021"), [`${prefix}Frameworks/Demo.framework/Demo`]);

  const serialized = JSON.stringify(report);
  for (const sensitive of [
    DEMO_MARKER,
    DEMO_TEAM_ID,
    DEMO_TEAM_NAME,
    DEMO_PROFILE_NAME,
    DEMO_CERT_BLOB_BASE64,
    "com.example.nreademo"
  ]) {
    assert.equal(serialized.includes(sensitive), false, `report echoed sensitive fixture value: ${sensitive}`);
  }
  assert.equal(serialized.includes(REPO_ROOT), false);
  assert.equal(serialized.includes(REPO_ROOT.replace(/\\/g, "/")), false);
});
