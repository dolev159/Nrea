// Tests for the optional NREA iOS IPA release-audit adapter.
// Usage (from repo root): node --test integrations/ios/scan-ipa.test.mjs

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
  buildZipBuffer,
  encodeBinaryPlist
} from "../../fixtures/ios-demo/build-ipa.mjs";
import {
  DEFAULT_LIMITS,
  PlistFormatError,
  countAtOrAbove,
  debugSymbolInfo,
  devConfigInfo,
  extractInfoPlistFields,
  extractProvisioningFields,
  isEnvEntry,
  isInternalDocEntry,
  isMachOBinaryEntry,
  isShippedSourceEntry,
  isSourceMapEntry,
  isTextLikeEntry,
  isUnsafeRawPath,
  normalizeEntry,
  parseBinaryPlist,
  parsePlistBuffer,
  parseProvisioningProfileBuffer,
  parseXmlPlist,
  scanRelease
} from "./scan-ipa.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, "..", "..");
const FIXTURE_RELEASE = path.join(REPO_ROOT, "fixtures", "ios-demo", "release");
const FIXTURE_IPA = path.join(FIXTURE_RELEASE, "nrea-ios-demo.ipa");
const SCAN_SCRIPT = path.join(HERE, "scan-ipa.mjs");

const TEMP_DIRS = [];

// Runtime-constructed synthetic placeholder; never a real credential and never
// written as a literal secret-assignment line in this test source.
const FAKE_VALUE = ["DEMO", "VALUE", "1234567890"].join("_");
function secretAssignment(value) {
  return `API_KEY="${value}"`;
}

function makeTemp(t, prefix = "nrea-ios-test-") {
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

function writeIpa(root, rel, entries) {
  return writeFile(root, rel, buildZipBuffer(entries));
}

const CLEAN_INFO_PLIST_XML = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key>
  <string>com.example.clean</string>
  <key>CFBundleExecutable</key>
  <string>CleanApp</string>
  <key>get-task-allow</key>
  <false/>
  <key>UIFileSharingEnabled</key>
  <false/>
  <key>NSAppTransportSecurity</key>
  <dict>
    <key>NSAllowsArbitraryLoads</key>
    <false/>
  </dict>
</dict>
</plist>
`;

const CLEAN_PROFILE_XML = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>Name</key>
  <string>Clean Distribution Profile</string>
  <key>ExpirationDate</key>
  <date>2099-01-01T00:00:00Z</date>
  <key>Entitlements</key>
  <dict>
    <key>get-task-allow</key>
    <false/>
  </dict>
</dict>
</plist>
`;

function machoPlaceholder(extra = "") {
  return Buffer.concat([
    Buffer.from([0xcf, 0xfa, 0xed, 0xfe]),
    Buffer.from(`SYNTHETIC_MACHO_PLACEHOLDER\n${extra}`, "latin1"),
    Buffer.alloc(32, 0)
  ]);
}

function cleanEntries() {
  return [
    { name: "Payload/CleanApp.app/Info.plist", data: CLEAN_INFO_PLIST_XML, compress: true },
    {
      name: "Payload/CleanApp.app/embedded.mobileprovision",
      data: CLEAN_PROFILE_XML,
      compress: true
    },
    { name: "Payload/CleanApp.app/CleanApp", data: machoPlaceholder(), compress: false },
    {
      name: "Payload/CleanApp.app/config/prod.json",
      data: '{"environment":"production"}\n',
      compress: true
    },
    {
      name: "Payload/CleanApp.app/www/index.html",
      data: "<html><body>clean</body></html>\n",
      compress: true
    },
    {
      name: "Payload/CleanApp.app/res/notice.txt",
      data: "clean runtime notice\n",
      compress: true
    }
  ];
}

async function scanIpaBuffer(t, entries, limits, rel = "app.ipa") {
  const root = makeTemp(t);
  const ipa = writeIpa(root, rel, entries);
  return scanRelease(ipa, { limits });
}

function profileXml({ getTaskAllow = false, devices = null, expiration = "2099-01-01T00:00:00Z" }) {
  const deviceBlock =
    devices === null
      ? ""
      : `  <key>ProvisionedDevices</key>\n  <array>\n${devices
          .map((id) => `    <string>${id}</string>`)
          .join("\n")}\n  </array>\n`;
  return `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>ExpirationDate</key>
  <date>${expiration}</date>
${deviceBlock}  <key>Entitlements</key>
  <dict>
    <key>get-task-allow</key>
    <${getTaskAllow ? "true" : "false"}/>
  </dict>
</dict>
</plist>
`;
}

function replaceEntry(entries, name, data) {
  return entries.map((entry) => (entry.name === name ? { ...entry, data } : entry));
}

test("classifiers recognize iOS exposure policies", () => {
  assert.equal(isShippedSourceEntry("Payload/DemoApp.app/Sources/Pricing.swift"), true);
  assert.equal(isShippedSourceEntry("Payload/DemoApp.app/main.m"), true);
  assert.equal(isShippedSourceEntry("Payload/DemoApp.app/ObjC.mm"), true);
  assert.equal(isShippedSourceEntry("Payload/DemoApp.app/Header.h"), true);
  assert.equal(isShippedSourceEntry("Payload/DemoApp.app/native.cpp"), true);
  assert.equal(isShippedSourceEntry("Payload/DemoApp.app/native.c"), true);
  assert.equal(isShippedSourceEntry("Payload/DemoApp.app/www/app.js"), true);
  assert.equal(isShippedSourceEntry("Payload/DemoApp.app/www/app.ts"), true);
  assert.equal(isShippedSourceEntry("Payload/DemoApp.app/www/app.js.map"), false);
  assert.equal(isShippedSourceEntry("Payload/DemoApp.app/Info.plist"), false);
  assert.equal(isShippedSourceEntry("Payload/DemoApp.app/res/notice.txt"), false);
  assert.equal(isSourceMapEntry("Payload/DemoApp.app/www/app.js.map"), true);
  assert.equal(isSourceMapEntry("Payload/DemoApp.app/www/app.js"), false);
  assert.deepEqual(debugSymbolInfo("Payload/DemoApp.app/DemoApp.dSYM/Contents/Info.plist"), {
    severity: "high",
    kind: "dsym"
  });
  assert.deepEqual(debugSymbolInfo("Foo.dSYM"), { severity: "high", kind: "dsym" });
  assert.deepEqual(debugSymbolInfo("lib/Demo.pdb"), { severity: "high", kind: "pdb" });
  assert.deepEqual(debugSymbolInfo("lib/Demo.sym"), { severity: "medium", kind: "symbol" });
  assert.deepEqual(debugSymbolInfo("lib/Demo.debug"), { severity: "medium", kind: "symbol" });
  assert.equal(debugSymbolInfo("Payload/DemoApp.app/res/notice.txt"), null);
  assert.equal(isEnvEntry("Payload/DemoApp.app/.env"), true);
  assert.equal(isEnvEntry(".env.production"), true);
  assert.equal(isEnvEntry("config/local.env"), true);
  assert.equal(isEnvEntry("environment.txt"), false);
  assert.equal(devConfigInfo("Payload/DemoApp.app/config/dev.json")?.severity, "medium");
  assert.equal(devConfigInfo("application-dev.properties")?.kind, "dev-config");
  assert.equal(devConfigInfo("GoogleService-Info.plist")?.kind, "google-service-info");
  assert.equal(devConfigInfo("Payload/DemoApp.app/config/prod.json"), null);
  assert.equal(isInternalDocEntry("Payload/DemoApp.app/docs/internal-notes.md"), true);
  assert.equal(isInternalDocEntry("docs/dev-notes.md"), true);
  assert.equal(isInternalDocEntry("docs/release-notes.md"), false);
  assert.equal(isTextLikeEntry("Payload/DemoApp.app/.env"), true);
  assert.equal(isTextLikeEntry("Payload/DemoApp.app/www/app.js.map"), true);
  assert.equal(isTextLikeEntry("Payload/DemoApp.app/CleanApp"), false);
  assert.equal(isMachOBinaryEntry("Payload/DemoApp.app/DemoApp", "Payload/DemoApp.app"), true);
  assert.equal(
    isMachOBinaryEntry("Payload/DemoApp.app/Frameworks/Demo.framework/Demo", "Payload/DemoApp.app"),
    true
  );
  assert.equal(
    isMachOBinaryEntry("Payload/DemoApp.app/Frameworks/Demo.framework/Info.plist", "Payload/DemoApp.app"),
    false
  );
  assert.equal(isMachOBinaryEntry("Payload/DemoApp.app/config/prod.json", "Payload/DemoApp.app"), false);
  assert.equal(isUnsafeRawPath("../evil.txt"), true);
  assert.equal(isUnsafeRawPath("/abs/evil.txt"), true);
  assert.equal(isUnsafeRawPath("C:/drive/evil.txt"), true);
  assert.equal(isUnsafeRawPath("bad\x01name.txt"), true);
  assert.equal(isUnsafeRawPath("Payload/ok.txt"), false);
  assert.equal(normalizeEntry("..\\..\\Payload\\DemoApp.app\\Info.plist"), "Payload/DemoApp.app/Info.plist");
  assert.equal(countAtOrAbove([{ severity: "high" }, { severity: "info" }], "high"), 1);
  assert.equal(countAtOrAbove([{ severity: "high" }], "critical"), 0);
  assert.equal(countAtOrAbove([{ severity: "high" }], "none"), 0);
  assert.equal(DEFAULT_LIMITS.maxArchiveBytes, 256 * 1024 * 1024);
  assert.equal(DEFAULT_LIMITS.maxEntryBytes, 16 * 1024 * 1024);
  assert.equal(DEFAULT_LIMITS.maxTotalInspectedBytes, 64 * 1024 * 1024);
  assert.equal(DEFAULT_LIMITS.maxPlistBytes, 2 * 1024 * 1024);
});

test("clean IPA passes with zero findings and parsed Info.plist and provisioning profile", async (t) => {
  const report = await scanIpaBuffer(t, cleanEntries());
  assert.equal(report.experimental, true);
  assert.equal(report.target_kind, "ipa-archive");
  assert.equal(report.root_label, "app.ipa");
  assert.equal(report.schema_version, "1.0");
  assert.equal(report.tool.name, "nrea-ios-ipa-adapter");
  assert.equal(report.archives_found, 1);
  assert.equal(report.archives_scanned, 1);
  assert.deepEqual(report.findings, []);
  assert.deepEqual(report.summary, { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 });
  const archive = report.archives[0];
  assert.equal(archive.entries_total, 6);
  assert.equal(archive.entries_scanned, 6);
  assert.equal(archive.entries_uninspected, 0);
  assert.equal(archive.entries_read_errors, 0);
  assert.deepEqual(archive.app_bundle, {
    detected: true,
    name: "CleanApp.app",
    root: "Payload/CleanApp.app"
  });
  assert.equal(archive.info_plist.present, true);
  assert.equal(archive.info_plist.format, "xml");
  assert.equal(archive.info_plist.parsed, true);
  assert.equal(archive.info_plist.get_task_allow, false);
  assert.equal(archive.info_plist.ui_file_sharing_enabled, false);
  assert.equal(archive.info_plist.app_transport_security_present, true);
  assert.equal(archive.info_plist.allows_arbitrary_loads, false);
  assert.equal(archive.info_plist.bundle_identifier_present, true);
  assert.equal(archive.provisioning_profiles.length, 1);
  const profile = archive.provisioning_profiles[0];
  assert.equal(profile.parsed, true);
  assert.equal(profile.format, "xml");
  assert.equal(profile.get_task_allow, false);
  assert.equal(profile.provisioned_devices_present, false);
  assert.equal(profile.provisioned_devices_count, 0);
  assert.equal(profile.expiration_present, true);
  assert.equal(profile.expired, false);
  assert.equal(archive.frameworks.count, 0);
  assert.equal(archive.plugins.count, 0);
  assert.equal(archive.binaries.count, 1);
  assert.equal(archive.binaries.inspected, 1);
  assert.equal(archive.binaries.macho_magic, 1);
  assert.deepEqual(archive.binaries.debug_markers, []);
  assert.equal(archive.text.files_scanned, 3);
  assert.ok(archive.text.bytes_scanned > 0);
  assert.equal(archive.sha256.length, 64);
});

test("fixture IPA produces expected findings and never echoes secret or profile values", async () => {
  const report = await scanRelease(FIXTURE_IPA);
  assert.equal(report.root_label, "nrea-ios-demo.ipa");
  assert.equal(report.target_kind, "ipa-archive");
  assert.deepEqual(report.summary, { critical: 0, high: 7, medium: 7, low: 0, info: 4, total: 18 });
  const archive = report.archives[0];
  assert.equal(archive.entries_scanned, 12);
  assert.equal(archive.entries_uninspected, 0);
  assert.equal(archive.info_plist.parsed, true);
  assert.equal(archive.info_plist.format, "xml");
  assert.equal(archive.provisioning_profiles[0].parsed, true);
  assert.equal(archive.provisioning_profiles[0].get_task_allow, true);
  assert.equal(archive.provisioning_profiles[0].provisioned_devices_present, true);
  assert.equal(archive.provisioning_profiles[0].provisioned_devices_count, 2);
  assert.equal(archive.provisioning_profiles[0].expired, true);
  assert.equal(archive.frameworks.count, 1);
  assert.deepEqual(archive.frameworks.names, ["Demo.framework"]);
  assert.equal(archive.binaries.count, 2);
  assert.equal(archive.binaries.macho_magic, 2);
  assert.deepEqual(archive.binaries.debug_markers, [
    {
      path: "Payload/DemoApp.app/Frameworks/Demo.framework/Demo",
      markers: [".debug_info", ".debug_line"]
    }
  ]);
  const secretFinding = report.findings.find((finding) => finding.rule_id === "NREA-IOS-007");
  assert.ok(secretFinding);
  assert.equal(secretFinding.severity, "high");
  assert.match(secretFinding.evidence, /secret-like assignment/);
  const serialized = JSON.stringify(report);
  for (const value of [
    DEMO_MARKER,
    secretAssignment(DEMO_MARKER),
    "DEMO_TEAM_ID_NOT_REAL",
    "Synthetic Demo Team (not real)",
    "Synthetic Demo Profile (not real)",
    "U1lOVEhFVElDX0RFVklDRVJfQ0VSVF9CTE9CX05PVF9BX1JFQUxfQ0VSVElGSUNBVEU=",
    "com.example.nreademo",
    REPO_ROOT,
    REPO_ROOT.replace(/\\/g, "/")
  ]) {
    assert.equal(serialized.includes(value), false, `report echoed sensitive value: ${value}`);
  }
});

test("binary plist Info.plist and provisioning profile parse conservatively", async (t) => {
  const devices = Array.from(
    { length: 16 },
    (_, i) => `00000000-0000-0000-0000-${String(i).padStart(12, "0")}`
  );
  const binaryInfo = encodeBinaryPlist({
    CFBundleIdentifier: "com.example.binary-secret-id",
    "get-task-allow": true,
    UIFileSharingEnabled: true,
    NSAppTransportSecurity: { NSAllowsArbitraryLoads: true },
    LongString: "X".repeat(40)
  });
  const binaryProfile = encodeBinaryPlist({
    Name: "Binary Demo Profile",
    ExpirationDate: new Date("2020-01-01T00:00:00Z"),
    ProvisionedDevices: devices,
    DeveloperCertificates: [Buffer.from("SYNTHETIC_CERT_BLOB_NOT_A_REAL_CERT")],
    Entitlements: { "get-task-allow": true }
  });
  let entries = cleanEntries();
  entries = replaceEntry(entries, "Payload/CleanApp.app/Info.plist", binaryInfo);
  entries = replaceEntry(entries, "Payload/CleanApp.app/embedded.mobileprovision", binaryProfile);
  const report = await scanIpaBuffer(t, entries);
  const archive = report.archives[0];
  assert.equal(archive.info_plist.format, "binary");
  assert.equal(archive.info_plist.parsed, true);
  assert.equal(archive.info_plist.get_task_allow, true);
  assert.equal(archive.info_plist.ui_file_sharing_enabled, true);
  assert.equal(archive.info_plist.app_transport_security_present, true);
  assert.equal(archive.info_plist.allows_arbitrary_loads, true);
  assert.equal(archive.info_plist.bundle_identifier_present, true);
  const profile = archive.provisioning_profiles[0];
  assert.equal(profile.format, "binary");
  assert.equal(profile.parsed, true);
  assert.equal(profile.get_task_allow, true);
  assert.equal(profile.provisioned_devices_present, true);
  assert.equal(profile.provisioned_devices_count, 16);
  assert.equal(profile.expiration_present, true);
  assert.equal(profile.expired, true);
  const ruleIds = report.findings.map((finding) => finding.rule_id).sort();
  assert.deepEqual(ruleIds, [
    "NREA-IOS-008",
    "NREA-IOS-009",
    "NREA-IOS-010",
    "NREA-IOS-011",
    "NREA-IOS-012",
    "NREA-IOS-013"
  ]);
  const serialized = JSON.stringify(report);
  assert.equal(serialized.includes("com.example.binary-secret-id"), false);
  assert.equal(serialized.includes("Binary Demo Profile"), false);
  assert.equal(serialized.includes("SYNTHETIC_CERT_BLOB_NOT_A_REAL_CERT"), false);

  // Direct parser checks: XML and binary plist field extraction.
  const xmlInfo = extractInfoPlistFields({ format: "xml", value: parseXmlPlist(CLEAN_INFO_PLIST_XML) });
  assert.equal(xmlInfo.get_task_allow, false);
  const xmlProfile = extractProvisioningFields({
    format: "xml",
    value: parseXmlPlist(CLEAN_PROFILE_XML)
  });
  assert.equal(xmlProfile.expired, false);
  const parsedBinary = parsePlistBuffer(binaryInfo);
  assert.equal(parsedBinary.format, "binary");
  assert.equal(extractInfoPlistFields(parsedBinary).allows_arbitrary_loads, true);
  const parsedBinaryProfile = parseProvisioningProfileBuffer(binaryProfile);
  assert.equal(parsedBinaryProfile.format, "binary");
  assert.equal(extractProvisioningFields(parsedBinaryProfile).provisioned_devices_count, 16);
  assert.equal(parseBinaryPlist(binaryInfo).CFBundleIdentifier, "com.example.binary-secret-id");
});

test("Info.plist and provisioning flags emit the expected individual findings", async (t) => {
  const infoVariants = [
    [
      "Payload/CleanApp.app/Info.plist",
      `<?xml version="1.0"?><plist version="1.0"><dict><key>get-task-allow</key><true/></dict></plist>`,
      "NREA-IOS-011",
      "high"
    ],
    [
      "Payload/CleanApp.app/Info.plist",
      `<?xml version="1.0"?><plist version="1.0"><dict><key>UIFileSharingEnabled</key><true/></dict></plist>`,
      "NREA-IOS-012",
      "medium"
    ],
    [
      "Payload/CleanApp.app/Info.plist",
      `<?xml version="1.0"?><plist version="1.0"><dict><key>NSAppTransportSecurity</key><dict><key>NSAllowsArbitraryLoadsInWebContent</key><true/></dict></dict></plist>`,
      "NREA-IOS-013",
      "medium"
    ],
    [
      "Payload/CleanApp.app/embedded.mobileprovision",
      profileXml({ getTaskAllow: true }),
      "NREA-IOS-008",
      "high"
    ],
    [
      "Payload/CleanApp.app/embedded.mobileprovision",
      profileXml({ devices: ["00000000-0000-0000-0000-000000000001"] }),
      "NREA-IOS-009",
      "medium"
    ],
    [
      "Payload/CleanApp.app/embedded.mobileprovision",
      profileXml({ expiration: "2020-01-01T00:00:00Z" }),
      "NREA-IOS-010",
      "medium"
    ]
  ];
  for (const [entryName, data, ruleId, severity] of infoVariants) {
    const report = await scanIpaBuffer(t, replaceEntry(cleanEntries(), entryName, data));
    assert.deepEqual(
      report.findings.map((finding) => [finding.rule_id, finding.severity]),
      [[ruleId, severity]],
      `${entryName} -> ${ruleId}`
    );
  }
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
  const report = await scanIpaBuffer(t, entries);
  const unsafe = report.findings.filter((finding) => finding.rule_id === "NREA-IOS-014");
  assert.equal(unsafe.length, 5);
  const labels = unsafe.map((finding) => finding.path.replace(/^app\.ipa!/, "")).sort();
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
  const ipa = writeIpa(root, "app.ipa", cleanEntries());
  const report = await scanRelease(ipa, { limits: { maxArchiveBytes: 16 } });
  assert.equal(report.archives[0].sha256, null);
  assert.equal(report.archives[0].error, "archive exceeds maxArchiveBytes limit");
  assert.equal(report.archives[0].entries_scanned, 0);
  assert.equal(report.summary.high, 1);
  assert.equal(report.findings[0].rule_id, "NREA-IOS-018");
  assert.ok(report.notes.some((note) => note.includes("exceeds maxArchiveBytes")));
});

test("entry limit truncates and reports limited coverage", async (t) => {
  const report = await scanIpaBuffer(t, cleanEntries(), { maxEntries: 2 });
  const archive = report.archives[0];
  assert.equal(archive.entries_total, 6);
  assert.equal(archive.entries_scanned, 2);
  assert.equal(archive.entries_truncated, true);
  assert.equal(archive.info_plist.parsed, true);
  const limited = report.findings.filter((finding) => finding.rule_id === "NREA-IOS-017");
  assert.equal(limited.length, 1);
  assert.equal(limited[0].severity, "medium");
  assert.match(limited[0].evidence, /entry limit reached/);
  assert.ok(report.notes.some((note) => note.includes("entry limit reached")));
});

test("per-entry size limit and total inspected byte budget limit coverage", async (t) => {
  const big = `${secretAssignment(FAKE_VALUE)}\n${"A".repeat(4096)}\n`;
  const entries = [
    ...cleanEntries(),
    { name: "Payload/CleanApp.app/res/big.txt", data: big, compress: true }
  ];
  const limited = await scanIpaBuffer(t, entries, { maxEntryBytes: 1024 });
  const archive = limited.archives[0];
  assert.equal(archive.entries_size_limited, 1);
  assert.equal(archive.entries_uninspected, 1);
  assert.equal(archive.info_plist.parsed, true);
  assert.equal(
    limited.findings.some((finding) => finding.rule_id === "NREA-IOS-007"),
    false,
    "size-limited entry content must not be scanned"
  );
  assert.equal(limited.findings.some((finding) => finding.rule_id === "NREA-IOS-017"), true);

  const full = await scanIpaBuffer(t, entries);
  assert.equal(full.archives[0].entries_uninspected, 0);
  assert.equal(full.findings.some((finding) => finding.rule_id === "NREA-IOS-007"), true);
  assert.equal(JSON.stringify(full).includes(FAKE_VALUE), false);

  const infoBytes = Buffer.byteLength(CLEAN_INFO_PLIST_XML, "utf8");
  const profileBudget = await scanIpaBuffer(t, cleanEntries(), {
    maxTotalInspectedBytes: infoBytes + 10
  });
  const profileArchive = profileBudget.archives[0];
  assert.equal(profileArchive.info_plist.parsed, true);
  assert.equal(profileArchive.provisioning_profiles[0].parsed, false);
  assert.ok(profileArchive.entries_budget_limited >= 1);
  assert.equal(profileArchive.entries_uninspected >= 1, true);
  assert.equal(
    profileBudget.findings.some((finding) => finding.rule_id === "NREA-IOS-016"),
    true
  );
  assert.equal(
    profileBudget.findings.some((finding) => finding.rule_id === "NREA-IOS-017"),
    true
  );

  const tinyBudget = await scanIpaBuffer(t, cleanEntries(), { maxTotalInspectedBytes: 1 });
  assert.equal(tinyBudget.archives[0].info_plist.parsed, false);
  assert.ok(tinyBudget.archives[0].entries_budget_limited >= 1);
  assert.ok(tinyBudget.archives[0].entries_uninspected >= 1);
  assert.equal(
    tinyBudget.findings.some((finding) => finding.rule_id === "NREA-IOS-015"),
    true
  );
  assert.equal(
    tinyBudget.findings.some((finding) => finding.rule_id === "NREA-IOS-016"),
    true
  );
});

test("plist size limit and text extraction budgets limit coverage", async (t) => {
  const plistLimited = await scanIpaBuffer(t, cleanEntries(), {
    maxPlistBytes: 32
  });
  assert.equal(plistLimited.archives[0].info_plist.parsed, false);
  assert.match(plistLimited.archives[0].info_plist.error, /parse limit/);
  assert.equal(
    plistLimited.findings.some((finding) => finding.rule_id === "NREA-IOS-015"),
    true
  );
  assert.equal(
    plistLimited.findings.some((finding) => finding.rule_id === "NREA-IOS-016"),
    true
  );

  const bySize = await scanIpaBuffer(t, cleanEntries(), { maxTextBytes: 8 });
  assert.equal(bySize.archives[0].text.files_scanned, 0);
  assert.ok(bySize.archives[0].text.skipped_size_limit >= 1);
  assert.ok(bySize.findings.some((finding) => finding.rule_id === "NREA-IOS-017"));
  assert.ok(bySize.notes.some((note) => note.includes("text extraction bounds skipped")));

  const byFiles = await scanIpaBuffer(t, cleanEntries(), { maxTextFiles: 1 });
  assert.equal(byFiles.archives[0].text.files_scanned, 1);
  assert.ok(byFiles.archives[0].text.skipped_file_budget >= 1);
  assert.ok(byFiles.findings.some((finding) => finding.rule_id === "NREA-IOS-017"));

  const byBytes = await scanIpaBuffer(t, cleanEntries(), { maxTotalTextBytes: 5 });
  assert.equal(byBytes.archives[0].text.files_scanned, 0);
  assert.ok(byBytes.archives[0].text.skipped_byte_budget >= 1);
  assert.ok(byBytes.findings.some((finding) => finding.rule_id === "NREA-IOS-017"));
});

test("compression ratio cap marks entries uninspected with path rules only", async (t) => {
  const entries = [
    ...cleanEntries(),
    {
      name: "Payload/CleanApp.app/config/dev.json",
      data: Buffer.alloc(300000, 0x41),
      compress: true
    }
  ];
  const report = await scanIpaBuffer(t, entries);
  const archive = report.archives[0];
  assert.equal(archive.entries_ratio_limited, 1);
  assert.equal(archive.entries_uninspected, 1);
  assert.equal(archive.text.files_scanned, 3);
  const pathFinding = report.findings.find((finding) => finding.rule_id === "NREA-IOS-005");
  assert.ok(pathFinding, "path rules still apply to ratio-limited entries");
  assert.ok(report.findings.some((finding) => finding.rule_id === "NREA-IOS-017"));
  assert.ok(report.notes.some((note) => note.includes("ratio_limit=1")));
});

test("corrupt, truncated and empty archives fail closed", async (t) => {
  const root = makeTemp(t);
  const valid = buildZipBuffer(cleanEntries());
  const variants = [
    ["truncated.ipa", valid.subarray(0, valid.length - 20)],
    ["tiny.ipa", valid.subarray(0, 50)],
    ["garbage.ipa", Buffer.from("this is not a zip archive at all")],
    ["empty.ipa", Buffer.alloc(0)]
  ];
  for (const [name, bytes] of variants) {
    const ipa = writeFile(root, name, bytes);
    const report = await scanRelease(ipa);
    assert.equal(report.archives[0].entries_scanned, 0, name);
    assert.ok(report.archives[0].error, name);
    assert.equal(report.summary.high, 1, name);
    assert.equal(report.findings[0].rule_id, "NREA-IOS-018", name);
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
  const zip64Report = await scanRelease(writeFile(root, "zip64.ipa", zip64));
  assert.equal(zip64Report.archives[0].error, "ZIP64 archives are not supported");
  assert.equal(zip64Report.findings[0].rule_id, "NREA-IOS-018");

  const multiDisk = Buffer.from(base);
  multiDisk.writeUInt16LE(1, eocd + 4);
  const multiReport = await scanRelease(writeFile(root, "multidisk.ipa", multiDisk));
  assert.equal(multiReport.archives[0].error, "multi-disk ZIP archives are not supported");
  assert.equal(multiReport.findings[0].rule_id, "NREA-IOS-018");

  const cdLimit = await scanRelease(writeFile(root, "cdlimit.ipa", base), {
    limits: { maxCentralDirectoryBytes: 16 }
  });
  assert.equal(cdLimit.archives[0].error, "central directory exceeds maxCentralDirectoryBytes limit");
  assert.equal(cdLimit.findings[0].rule_id, "NREA-IOS-018");
});

test("encrypted entries and unsupported compression are uninspected, not clean", async (t) => {
  const secret = secretAssignment(FAKE_VALUE);
  const entries = [
    ...cleanEntries(),
    {
      name: "Payload/CleanApp.app/Sources/Secret.swift",
      data: `// ${secret}\nstruct Secret {}\n`,
      flags: 0x1,
      compress: false
    },
    {
      name: "Payload/CleanApp.app/config/dev.json",
      data: `{"note":"${secret}"}\n`,
      method: 12,
      compress: false
    }
  ];
  const report = await scanIpaBuffer(t, entries);
  const archive = report.archives[0];
  assert.equal(archive.entries_encrypted, 1);
  assert.equal(archive.entries_unsupported_compression, 1);
  assert.equal(archive.entries_uninspected, 2);
  assert.equal(archive.info_plist.parsed, true);
  assert.equal(report.findings.some((finding) => finding.rule_id === "NREA-IOS-001"), true);
  assert.equal(report.findings.some((finding) => finding.rule_id === "NREA-IOS-005"), true);
  assert.equal(
    report.findings.some((finding) => finding.rule_id === "NREA-IOS-007"),
    false,
    "encrypted/unsupported entry content must not be scanned"
  );
  const limited = report.findings.find((finding) => finding.rule_id === "NREA-IOS-017");
  assert.ok(limited);
  assert.match(limited.evidence, /encrypted=1/);
  assert.match(limited.evidence, /unsupported_compression=1/);
  assert.ok(report.notes.some((note) => note.includes("not inspected")));
  assert.equal(JSON.stringify(report).includes(FAKE_VALUE), false);
});

test("CRC-32 mismatch is a read error and uninspected", async (t) => {
  const badText = cleanEntries().map((entry) =>
    entry.name === "Payload/CleanApp.app/config/prod.json"
      ? { ...entry, crcOverride: 0xdeadbeef }
      : entry
  );
  const report = await scanIpaBuffer(t, badText);
  const archive = report.archives[0];
  assert.equal(archive.entries_read_errors, 1);
  assert.equal(archive.entries_uninspected, 1);
  assert.equal(archive.text.skipped_read_error, 1);
  assert.equal(archive.info_plist.parsed, true);
  assert.ok(report.findings.some((finding) => finding.rule_id === "NREA-IOS-017"));
  assert.ok(report.notes.some((note) => note.includes("CRC-32 mismatch")));

  const badPlist = cleanEntries().map((entry) =>
    entry.name === "Payload/CleanApp.app/Info.plist"
      ? { ...entry, crcOverride: 0xdeadbeef }
      : entry
  );
  const plistReport = await scanIpaBuffer(t, badPlist);
  assert.equal(plistReport.archives[0].info_plist.parsed, false);
  assert.match(plistReport.archives[0].info_plist.error, /CRC-32 mismatch/);
  assert.equal(plistReport.archives[0].entries_read_errors, 1);
  assert.equal(plistReport.archives[0].entries_uninspected, 1);
  assert.ok(plistReport.findings.some((finding) => finding.rule_id === "NREA-IOS-015"));
  assert.ok(plistReport.findings.some((finding) => finding.rule_id === "NREA-IOS-017"));
});

test("duplicate entry names are reported as uninspected", async (t) => {
  const entries = [
    ...cleanEntries(),
    {
      name: "Payload/CleanApp.app/config/prod.json",
      data: '{"demo":false,"duplicate":true}\n',
      compress: true
    }
  ];
  const report = await scanIpaBuffer(t, entries);
  const archive = report.archives[0];
  assert.equal(archive.entries_total, 7);
  assert.equal(archive.entries_scanned, 7);
  assert.equal(archive.entries_duplicate, 1);
  assert.equal(archive.entries_uninspected, 1);
  assert.equal(archive.text.files_scanned, 3);
  const limited = report.findings.find((finding) => finding.rule_id === "NREA-IOS-017");
  assert.ok(limited);
  assert.match(limited.evidence, /duplicate_names=1/);
  assert.ok(report.notes.some((note) => note.includes("duplicate entry name")));
});

test("malformed or missing Info.plist and provisioning profiles produce coverage findings", async (t) => {
  const malformedXml = `<plist version="1.0"><dict><key>broken</key>`;
  const malformed = await scanIpaBuffer(
    t,
    replaceEntry(cleanEntries(), "Payload/CleanApp.app/Info.plist", malformedXml)
  );
  assert.equal(malformed.archives[0].info_plist.present, true);
  assert.equal(malformed.archives[0].info_plist.parsed, false);
  assert.ok(malformed.archives[0].info_plist.error);
  assert.deepEqual(
    malformed.findings.map((finding) => finding.rule_id),
    ["NREA-IOS-015"]
  );
  assert.ok(malformed.notes.some((note) => note.includes("Info.plist could not be audited")));

  const garbage = await scanIpaBuffer(
    t,
    replaceEntry(cleanEntries(), "Payload/CleanApp.app/Info.plist", Buffer.from("not a plist at all"))
  );
  assert.equal(garbage.archives[0].info_plist.parsed, false);
  assert.equal(garbage.findings.some((finding) => finding.rule_id === "NREA-IOS-015"), true);

  const truncatedBinary = Buffer.concat([Buffer.from("bplist00", "latin1"), Buffer.alloc(10)]);
  const truncated = await scanIpaBuffer(
    t,
    replaceEntry(cleanEntries(), "Payload/CleanApp.app/Info.plist", truncatedBinary)
  );
  assert.equal(truncated.archives[0].info_plist.parsed, false);
  assert.equal(truncated.findings.some((finding) => finding.rule_id === "NREA-IOS-015"), true);

  const missingPlist = await scanIpaBuffer(
    t,
    cleanEntries().filter((entry) => entry.name !== "Payload/CleanApp.app/Info.plist")
  );
  assert.equal(missingPlist.archives[0].info_plist.present, false);
  assert.deepEqual(
    missingPlist.findings.map((finding) => finding.rule_id),
    ["NREA-IOS-015"]
  );
  assert.ok(missingPlist.notes.some((note) => note.includes("Info.plist not found")));

  const badProfile = await scanIpaBuffer(
    t,
    replaceEntry(
      cleanEntries(),
      "Payload/CleanApp.app/embedded.mobileprovision",
      Buffer.from("SYNTHETIC_NO_PLIST_HERE")
    )
  );
  assert.equal(badProfile.archives[0].provisioning_profiles[0].parsed, false);
  assert.ok(badProfile.archives[0].provisioning_profiles[0].error);
  assert.deepEqual(
    badProfile.findings.map((finding) => finding.rule_id),
    ["NREA-IOS-016"]
  );
  assert.ok(badProfile.notes.some((note) => note.includes("provisioning profile could not be audited")));

  const missingProfile = await scanIpaBuffer(
    t,
    cleanEntries().filter((entry) => entry.name !== "Payload/CleanApp.app/embedded.mobileprovision")
  );
  assert.equal(missingProfile.archives[0].provisioning_profiles.length, 0);
  assert.deepEqual(missingProfile.findings, []);
  assert.ok(missingProfile.notes.some((note) => note.includes("embedded.mobileprovision not found")));

  const noBundle = await scanIpaBuffer(t, [
    { name: "Info.plist", data: CLEAN_INFO_PLIST_XML, compress: true }
  ]);
  assert.equal(noBundle.archives[0].app_bundle.detected, false);
  const noBundleRules = noBundle.findings.map((finding) => finding.rule_id).sort();
  assert.deepEqual(noBundleRules, ["NREA-IOS-015", "NREA-IOS-022"]);
  assert.ok(noBundle.notes.some((note) => note.includes("no Payload/<App>.app bundle")));

  assert.throws(() => parseXmlPlist("<plist><dict><key>k</key></dict></plist>"), PlistFormatError);
  assert.throws(() => parseBinaryPlist(Buffer.from("bplist00", "latin1")), PlistFormatError);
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
  assert.match(fixtureHigh.stdout, /ios-ipa-adapter \(experimental\): 1\/1 archive\(s\), 18 finding\(s\)/);
  assert.match(fixtureHigh.stderr, /7 finding\(s\) at or above severity "high"/);

  const fixtureCritical = run([FIXTURE_IPA, "--fail-on", "critical"]);
  assert.equal(fixtureCritical.status, 0);

  const root = makeTemp(t);
  const cleanIpa = writeIpa(root, "clean.ipa", cleanEntries());
  const jsonPath = path.join(root, "report.json");
  const cleanRun = run([cleanIpa, "--json", jsonPath, "--fail-on", "high"]);
  assert.equal(cleanRun.status, 0);
  const written = JSON.parse(readFileSync(jsonPath, "utf8"));
  assert.equal(written.root_label, "clean.ipa");
  assert.equal(written.summary.total, 0);
  assert.equal(JSON.stringify(written).includes(root), false);

  assert.equal(run([]).status, 2);
  assert.equal(run([FIXTURE_IPA, "--fail-on", "bogus"]).status, 2);
  assert.equal(run([FIXTURE_IPA, "--unknown-flag"]).status, 2);
  assert.equal(run([path.join(root, "does-not-exist.ipa")]).status, 2);
  const notAnArchive = writeFile(root, "notes.txt", "not an ipa\n");
  assert.equal(run([notAnArchive]).status, 2);
  const help = run(["--help"]);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /Usage: node scan-ipa\.mjs/);
});

test("report path hygiene and directory discovery bounds", async (t) => {
  const root = makeTemp(t);
  const release = path.join(root, "release");
  mkdirSync(path.join(release, "sub"), { recursive: true });
  writeIpa(release, "a.ipa", cleanEntries());
  writeIpa(release, "b.ipa", cleanEntries());
  writeIpa(release, "sub/c.ipa", cleanEntries());
  writeFile(release, "notes.txt", "ignored\n");

  const full = await scanRelease(release);
  assert.equal(full.root_label, "release");
  assert.equal(full.archives_found, 3);
  assert.equal(full.archives_scanned, 3);
  assert.deepEqual(full.archives.map((archive) => archive.path), ["a.ipa", "b.ipa", "sub/c.ipa"]);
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
  assert.deepEqual(shallow.archives.map((archive) => archive.path), ["a.ipa", "b.ipa"]);

  const emptyDir = path.join(root, "empty");
  mkdirSync(emptyDir, { recursive: true });
  const empty = await scanRelease(emptyDir);
  assert.equal(empty.archives_found, 0);
  assert.equal(empty.summary.total, 0);
  assert.ok(empty.notes.some((note) => note.includes("no .ipa archives found")));
});

test("temporary test directories are cleaned up", () => {
  assert.ok(TEMP_DIRS.length > 0);
  for (const dir of TEMP_DIRS) {
    assert.equal(existsSync(dir), false, `temp directory was not removed: ${path.basename(dir)}`);
  }
});
