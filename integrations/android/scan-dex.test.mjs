// Tests for the bounded NREA DEX metadata inspector and its APK adapter wiring.
// Usage (from repo root): node --test integrations/android/scan-dex.test.mjs

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import process from "node:process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  buildDebugDex,
  buildDexBuffer,
  buildManifestAxml,
  buildStrippedDex,
  buildZipBuffer
} from "../../fixtures/android-demo/build-apk.mjs";
import {
  DEX_DEFAULT_LIMITS,
  DexFormatError,
  adler32,
  isDexEntry,
  parseDexBuffer,
  redactAbsolutePath,
  sanitizeSourceFileName
} from "./scan-dex.mjs";
import { scanRelease } from "./scan-apk.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, "..", "..");
const SCAN_SCRIPT = path.join(HERE, "scan-apk.mjs");
const TEMP_DIRS = [];

const CLEAN_MANIFEST = buildManifestAxml({
  packageName: "com.example.dex",
  debuggable: false,
  allowBackup: false,
  usesCleartextTraffic: false,
  components: []
});

function makeTemp(t, prefix = "nrea-dex-test-") {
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

function apkEntries(dexEntries, extra = []) {
  return [
    { name: "AndroidManifest.xml", data: CLEAN_MANIFEST, compress: false },
    ...dexEntries,
    { name: "resources.arsc", data: Buffer.from([0x02, 0x00, 0x0c, 0x00, 0x00, 0x00]), compress: false },
    ...extra
  ];
}

function writeApk(root, rel, entries) {
  return writeFile(root, rel, buildZipBuffer(entries));
}

// Recompute the DEX SHA-1 signature and Adler-32 checksum after a mutation so
// the parser reaches the intended structural validation.
function resignDex(buffer) {
  const out = Buffer.from(buffer);
  const signature = createHash("sha1").update(out.subarray(32)).digest();
  signature.copy(out, 12);
  out.writeUInt32LE(adler32(out.subarray(12)), 8);
  return out;
}

test("isDexEntry recognizes classes*.dex entries only", () => {
  assert.equal(isDexEntry("classes.dex"), true);
  assert.equal(isDexEntry("classes2.dex"), true);
  assert.equal(isDexEntry("base/dex/classes3.dex"), true);
  assert.equal(isDexEntry("classes10.DEX"), true);
  assert.equal(isDexEntry("classes.dex.bak"), false);
  assert.equal(isDexEntry("classesx.dex"), false);
  assert.equal(isDexEntry("assets/classes.dex"), true);
  assert.equal(isDexEntry("lib/arm64-v8a/libdemo.so"), false);
  assert.equal(DEX_DEFAULT_LIMITS.maxDexBytes, 64 * 1024 * 1024);
  assert.equal(DEX_DEFAULT_LIMITS.maxDexStrings, 200000);
  assert.equal(DEX_DEFAULT_LIMITS.maxDexClasses, 100000);
  assert.equal(DEX_DEFAULT_LIMITS.maxDexStringBytes, 4096);
  assert.equal(DEX_DEFAULT_LIMITS.maxDexTotalStringBytes, 4 * 1024 * 1024);
});

test("parseDexBuffer reads debug, source and path metadata from the debug fixture", () => {
  const result = parseDexBuffer(buildDebugDex());
  assert.equal(result.parsed, true);
  assert.equal(result.error, null);
  assert.equal(result.version, "035");
  assert.equal(result.endian, "little");
  assert.equal(result.header_size, 0x70);
  assert.equal(result.checksum_valid, true);
  assert.equal(result.signature_valid, true);
  assert.ok(result.map_list_entries > 0);
  assert.equal(result.class_count, 2);
  assert.equal(result.method_count, 3);
  assert.equal(result.methods_with_code, 3);
  assert.equal(result.methods_with_debug_info, 3);
  assert.equal(result.source_file_classes, 2);
  assert.deepEqual(result.source_files.slice().sort(), ["LicenseGate.kt", "PricingEngine.kt"]);
  assert.equal(result.source_files_truncated, false);
  assert.equal(result.absolute_path_count, 1);
  assert.deepEqual(result.absolute_paths, ["<abs>/.../PricingEngine.kt"]);
  assert.equal(result.absolute_paths_truncated, false);
  assert.equal(result.kotlin_metadata, true);
  assert.equal(result.kotlin_metadata_in_string_table, true);
  assert.equal(result.kotlin_metadata_in_type_table, false);
  assert.equal(result.kotlin_metadata_marker_count, 1);
  assert.deepEqual(result.kotlin_metadata_markers, ["string:kotlin.Metadata"]);
  assert.deepEqual(result.limited_reasons, []);
  assert.equal(result.complete, true);
  assert.equal(JSON.stringify(result).includes("/home/ci/build/nreademo/PricingEngine.kt"), false);
});

test("stripped DEX has no debug, source or absolute-path metadata", () => {
  const result = parseDexBuffer(buildStrippedDex());
  assert.equal(result.parsed, true);
  assert.equal(result.class_count, 1);
  assert.equal(result.method_count, 1);
  assert.equal(result.methods_with_code, 1);
  assert.equal(result.methods_with_debug_info, 0);
  assert.equal(result.source_file_classes, 0);
  assert.deepEqual(result.source_files, []);
  assert.equal(result.absolute_path_count, 0);
  assert.deepEqual(result.absolute_paths, []);
  assert.equal(result.kotlin_metadata, false);
  assert.equal(result.kotlin_metadata_in_string_table, false);
  assert.equal(result.kotlin_metadata_in_type_table, false);
  assert.equal(result.kotlin_metadata_marker_count, 0);
  assert.deepEqual(result.kotlin_metadata_markers, []);
  assert.equal(result.complete, true);
  assert.deepEqual(result.limited_reasons, []);
});

test("Kotlin metadata marker detection is truthful for present, absent and corrupt DEX", async (t) => {
  const stringMarkerDex = buildDexBuffer({
    version: "035",
    strings: ["kotlin.Metadata"],
    classes: [
      {
        descriptor: "Lcom/example/KotlinStringMarker;",
        sourceFile: null,
        methods: [{ name: "run", debugInfo: false }]
      }
    ]
  });
  const stringMarker = parseDexBuffer(stringMarkerDex);
  assert.equal(stringMarker.parsed, true);
  assert.equal(stringMarker.complete, true);
  assert.equal(stringMarker.kotlin_metadata, true);
  assert.equal(stringMarker.kotlin_metadata_in_string_table, true);
  assert.equal(stringMarker.kotlin_metadata_in_type_table, false);
  assert.equal(stringMarker.kotlin_metadata_marker_count, 1);
  assert.deepEqual(stringMarker.kotlin_metadata_markers, ["string:kotlin.Metadata"]);

  const typeMarkerDex = buildDexBuffer({
    version: "035",
    strings: ["Lkotlin/Metadata;"],
    classes: [
      {
        descriptor: "Lcom/example/KotlinTypeMarker;",
        superclass: "Lkotlin/Metadata;",
        sourceFile: null,
        methods: []
      }
    ]
  });
  const typeMarker = parseDexBuffer(typeMarkerDex);
  assert.equal(typeMarker.parsed, true);
  assert.equal(typeMarker.complete, true);
  assert.equal(typeMarker.kotlin_metadata, true);
  assert.equal(typeMarker.kotlin_metadata_in_string_table, true);
  assert.equal(typeMarker.kotlin_metadata_in_type_table, true);
  assert.equal(typeMarker.kotlin_metadata_marker_count, 1);
  assert.deepEqual(typeMarker.kotlin_metadata_markers.slice().sort(), [
    "string:Lkotlin/Metadata;",
    "type:Lkotlin/Metadata;"
  ]);

  const absent = parseDexBuffer(buildStrippedDex());
  assert.equal(absent.parsed, true);
  assert.equal(absent.kotlin_metadata, false);
  assert.equal(absent.kotlin_metadata_in_string_table, false);
  assert.equal(absent.kotlin_metadata_in_type_table, false);
  assert.equal(absent.kotlin_metadata_marker_count, 0);
  assert.deepEqual(absent.kotlin_metadata_markers, []);

  const corrupt = Buffer.from(buildDebugDex());
  corrupt[8] ^= 0xff;
  assert.throws(() => parseDexBuffer(corrupt), /Adler-32 checksum mismatch/);

  const root = makeTemp(t);
  const writeCase = (name, dex) =>
    writeApk(root, `${name}.apk`, apkEntries([{ name: "classes.dex", data: dex, compress: false }]));

  const presentReport = await scanRelease(writeCase("kotlin-present", stringMarkerDex));
  const presentFinding = presentReport.findings.find((finding) => finding.rule_id === "NREA-DEX-005");
  assert.ok(presentFinding);
  assert.equal(presentFinding.severity, "low");
  assert.equal(presentFinding.category, "kotlin-metadata-advisory");
  assert.equal(presentFinding.path, "kotlin-present.apk!classes.dex");
  assert.match(presentFinding.evidence, /string:kotlin\.Metadata/);
  assert.match(presentFinding.evidence, /no bytecode disassembly or decompilation/);
  assert.equal(JSON.stringify(presentReport).includes(root), false);

  const typeReport = await scanRelease(writeCase("kotlin-type", typeMarkerDex));
  const typeFinding = typeReport.findings.find((finding) => finding.rule_id === "NREA-DEX-005");
  assert.ok(typeFinding);
  assert.equal(typeFinding.severity, "low");
  assert.match(typeFinding.evidence, /type:Lkotlin\/Metadata;/);
  assert.match(typeFinding.evidence, /type_ids/);
  assert.equal(JSON.stringify(typeReport).includes(root), false);

  const absentReport = await scanRelease(writeCase("kotlin-absent", buildStrippedDex()));
  assert.equal(absentReport.findings.some((finding) => finding.rule_id === "NREA-DEX-005"), false);

  const corruptReport = await scanRelease(writeCase("kotlin-corrupt", corrupt));
  assert.equal(corruptReport.findings.some((finding) => finding.rule_id === "NREA-DEX-005"), false);
  assert.ok(corruptReport.findings.some((finding) => finding.rule_id === "NREA-DEX-004"));
});

test("DEX 040 is accepted and DEX 041 container fails closed", () => {
  const dex040 = buildDexBuffer({
    version: "040",
    strings: [],
    classes: [
      {
        descriptor: "Lcom/example/V40;",
        sourceFile: "V40.java",
        methods: [{ name: "run", debugInfo: false }]
      }
    ]
  });
  const parsed = parseDexBuffer(dex040);
  assert.equal(parsed.version, "040");
  assert.equal(parsed.parsed, true);
  assert.equal(parsed.source_file_classes, 1);
  assert.equal(parsed.methods_with_debug_info, 0);

  const dex041 = Buffer.from(buildDebugDex());
  dex041.write("041", 4, "latin1");
  assert.throws(() => parseDexBuffer(dex041), /version 041 is not supported \(container format\)/);
});

test("corrupt, truncated, bad-magic and reverse-endian DEX fail closed", () => {
  const valid = buildDebugDex();
  assert.throws(() => parseDexBuffer(null), DexFormatError);
  assert.throws(() => parseDexBuffer("dex"), DexFormatError);
  assert.throws(() => parseDexBuffer(Buffer.alloc(0)), /header is truncated/);
  assert.throws(() => parseDexBuffer(valid.subarray(0, 0x60)), /header is truncated/);
  assert.throws(() => parseDexBuffer(valid.subarray(0, valid.length - 20)), /file_size does not match/);

  const badMagic = Buffer.from(valid);
  badMagic.write("zzz\n", 0, "latin1");
  assert.throws(() => parseDexBuffer(badMagic), /magic is invalid/);

  const badVersion = Buffer.from(valid);
  badVersion.write("0x5", 4, "latin1");
  assert.throws(() => parseDexBuffer(badVersion), /magic version field is invalid/);

  const unsupported = Buffer.from(valid);
  unsupported.write("099", 4, "latin1");
  assert.throws(() => parseDexBuffer(unsupported), /version 099 is not supported/);

  const badEndian = Buffer.from(valid);
  badEndian.writeUInt32LE(0x78563412, 40);
  assert.throws(() => parseDexBuffer(badEndian), /reverse-endian DEX is not supported/);

  const badEndianTag = Buffer.from(valid);
  badEndianTag.writeUInt32LE(0x11111111, 40);
  assert.throws(() => parseDexBuffer(badEndianTag), /endian tag is invalid/);

  const badHeaderSize = resignDex(
    (() => {
      const b = Buffer.from(valid);
      b.writeUInt32LE(0x78, 36);
      return b;
    })()
  );
  assert.throws(() => parseDexBuffer(badHeaderSize), /header size is invalid/);

  const badChecksum = Buffer.from(valid);
  badChecksum[8] ^= 0xff;
  assert.throws(() => parseDexBuffer(badChecksum), /Adler-32 checksum mismatch/);

  const badSignature = Buffer.from(valid);
  badSignature[12] ^= 0xff;
  badSignature.writeUInt32LE(adler32(badSignature.subarray(12)), 8);
  assert.throws(() => parseDexBuffer(badSignature), /SHA-1 signature mismatch/);

  const badMap = Buffer.from(valid);
  badMap.writeUInt32LE(0xfffffff0, 52);
  assert.throws(() => parseDexBuffer(badMap), /Adler-32 checksum mismatch|map list/);
  assert.throws(() => parseDexBuffer(resignDex(badMap)), /map list is outside bounds/);

  const zeroMap = resignDex(
    (() => {
      const b = Buffer.from(valid);
      b.writeUInt32LE(0, 52);
      return b;
    })()
  );
  assert.throws(() => parseDexBuffer(zeroMap), /map list is missing/);
});

test("DEX bounds reject huge counts, offsets, sections and truncated items", () => {
  const valid = buildDebugDex();
  const mapOff = valid.readUInt32LE(52);

  const hugeStrings = resignDex(
    (() => {
      const b = Buffer.from(valid);
      b.writeUInt32LE(0xffffffff, 56);
      return b;
    })()
  );
  assert.throws(() => parseDexBuffer(hugeStrings), /string_ids count exceeds configured limit/);

  const hugeTypes = resignDex(
    (() => {
      const b = Buffer.from(valid);
      b.writeUInt32LE(70000, 64);
      return b;
    })()
  );
  assert.throws(() => parseDexBuffer(hugeTypes), /type_ids count exceeds DEX format limit/);

  const hugeProtos = resignDex(
    (() => {
      const b = Buffer.from(valid);
      b.writeUInt32LE(70000, 72);
      return b;
    })()
  );
  assert.throws(() => parseDexBuffer(hugeProtos), /proto_ids count exceeds DEX format limit/);

  const hugeClasses = resignDex(
    (() => {
      const b = Buffer.from(valid);
      b.writeUInt32LE(0xffffffff, 96);
      return b;
    })()
  );
  assert.throws(() => parseDexBuffer(hugeClasses), /class_defs count exceeds configured limit/);

  const badStringOff = resignDex(
    (() => {
      const b = Buffer.from(valid);
      b.writeUInt32LE(0xfffffff0, 60);
      return b;
    })()
  );
  assert.throws(() => parseDexBuffer(badStringOff), /string_ids offset is outside DEX bounds/);

  const badClassOff = resignDex(
    (() => {
      const b = Buffer.from(valid);
      b.writeUInt32LE(0xfffffff0, 100);
      return b;
    })()
  );
  assert.throws(() => parseDexBuffer(badClassOff), /class_defs offset is outside DEX bounds/);

  const badData = resignDex(
    (() => {
      const b = Buffer.from(valid);
      b.writeUInt32LE(0xfffffff0, 108);
      return b;
    })()
  );
  assert.throws(() => parseDexBuffer(badData), /data section is outside bounds/);

  const badLink = resignDex(
    (() => {
      const b = Buffer.from(valid);
      b.writeUInt32LE(16, 44);
      b.writeUInt32LE(0xfffffff0, 48);
      return b;
    })()
  );
  assert.throws(() => parseDexBuffer(badLink), /link section is outside bounds/);

  const badStringItem = resignDex(
    (() => {
      const b = Buffer.from(valid);
      b.writeUInt32LE(b.length, b.readUInt32LE(60));
      return b;
    })()
  );
  assert.throws(() => parseDexBuffer(badStringItem), /string_id_item offset is outside DEX bounds/);

  const badMapItem = resignDex(
    (() => {
      const b = Buffer.from(valid);
      b.writeUInt32LE(b.length, mapOff + 4 + 8);
      return b;
    })()
  );
  assert.throws(() => parseDexBuffer(badMapItem), /map item offset is outside bounds/);

  const badDescriptor = resignDex(
    (() => {
      const b = Buffer.from(valid);
      const typeIdsOff = b.readUInt32LE(68);
      b.writeUInt32LE(0xffffffff, typeIdsOff);
      return b;
    })()
  );
  assert.throws(() => parseDexBuffer(badDescriptor), /type_id_item descriptor index is out of range/);

  const badMethod = resignDex(
    (() => {
      const b = Buffer.from(valid);
      const methodIdsOff = b.readUInt32LE(92);
      b.writeUInt16LE(0xffff, methodIdsOff + 2);
      return b;
    })()
  );
  assert.throws(() => parseDexBuffer(badMethod), /method_id_item proto index is out of range/);
});

test("DEX parser caps are enforced and bounded scans report limited reasons", () => {
  const valid = buildDebugDex();
  assert.throws(
    () => parseDexBuffer(valid, { limits: { maxDexBytes: 100 } }),
    /exceeds maxDexBytes limit/
  );
  assert.throws(
    () => parseDexBuffer(valid, { limits: { maxDexStrings: 1 } }),
    /string_ids count exceeds configured limit/
  );
  assert.throws(
    () => parseDexBuffer(valid, { limits: { maxDexClasses: 1 } }),
    /class_defs count exceeds configured limit/
  );
  assert.throws(
    () => parseDexBuffer(valid, { limits: { maxDexMethods: 1 } }),
    /method_ids count exceeds configured limit/
  );

  const shortStrings = parseDexBuffer(valid, { limits: { maxDexStringBytes: 4 } });
  assert.equal(shortStrings.parsed, true);
  assert.equal(shortStrings.complete, false);
  assert.ok(shortStrings.strings_skipped_oversized > 0);
  assert.ok(shortStrings.limited_reasons.includes("string length limit reached"));
  assert.ok(shortStrings.limited_reasons.includes("source file names not fully read"));
  assert.equal(shortStrings.absolute_path_count, 0);
  assert.equal(shortStrings.kotlin_metadata, false);
  assert.deepEqual(shortStrings.kotlin_metadata_markers, []);

  const smallBudget = parseDexBuffer(valid, { limits: { maxDexTotalStringBytes: 20 } });
  assert.equal(smallBudget.parsed, true);
  assert.equal(smallBudget.complete, false);
  assert.ok(smallBudget.limited_reasons.includes("string byte budget reached"));
  assert.ok(smallBudget.strings_scanned < smallBudget.string_count);
  assert.equal(smallBudget.kotlin_metadata, false);
  assert.deepEqual(smallBudget.kotlin_metadata_markers, []);

  const oneItem = parseDexBuffer(valid, { limits: { maxDexReportedItems: 1 } });
  assert.equal(oneItem.parsed, true);
  assert.equal(oneItem.source_files.length, 1);
  assert.equal(oneItem.source_files_truncated, true);
  assert.equal(oneItem.complete, true);
});

test("source file names and absolute paths are sanitized and redacted", () => {
  assert.equal(sanitizeSourceFileName("PricingEngine.kt"), "PricingEngine.kt");
  assert.equal(sanitizeSourceFileName("/home/ci/build/PricingEngine.kt"), "PricingEngine.kt");
  assert.equal(sanitizeSourceFileName("C:" + "\\Users\\someone\\proj\\Main.kt"), "Main.kt");
  assert.equal(sanitizeSourceFileName("bad\x01name.kt"), "bad?name.kt");
  assert.equal(sanitizeSourceFileName(""), "(unnamed)");
  assert.equal(sanitizeSourceFileName("x".repeat(120)).length, 80);
  assert.equal(redactAbsolutePath("/home/ci/build/PricingEngine.kt"), "<abs>/.../PricingEngine.kt");
  const windowsPath = ["C:", "Users", "nrea-demo-user", "project", "Main.kt"].join("\\");
  const redacted = redactAbsolutePath(windowsPath);
  assert.equal(redacted, "<abs>/.../Main.kt");
  assert.equal(redacted.includes("nrea-demo-user"), false);
  assert.equal(redacted.includes("Users"), false);

  const dex = buildDexBuffer({
    version: "035",
    strings: [windowsPath, "/home/ci/build/License.kt"],
    classes: [
      {
        descriptor: "Lcom/example/Paths;",
        sourceFile: "Paths.kt",
        methods: [{ name: "check", debugInfo: true }]
      }
    ]
  });
  const result = parseDexBuffer(dex);
  assert.equal(result.absolute_path_count, 2);
  assert.deepEqual(result.absolute_paths.slice().sort(), [
    "<abs>/.../License.kt",
    "<abs>/.../Main.kt"
  ]);
  const serialized = JSON.stringify(result);
  assert.equal(serialized.includes(windowsPath), false);
  assert.equal(serialized.includes("nrea-demo-user"), false);
  assert.equal(serialized.includes("/home/ci/build/License.kt"), false);
});

test("APK adapter reports DEX findings, multi-dex counters and capabilities", async (t) => {
  const root = makeTemp(t);
  const apk = writeApk(
    root,
    "debug.apk",
    apkEntries([
      { name: "classes.dex", data: buildDebugDex(), compress: false },
      { name: "classes2.dex", data: buildStrippedDex(), compress: false }
    ])
  );
  const report = await scanRelease(apk);
  const dexFindings = report.findings.filter((finding) => finding.rule_id.startsWith("NREA-DEX-"));
  assert.deepEqual(
    dexFindings.map((finding) => finding.rule_id).sort(),
    ["NREA-DEX-001", "NREA-DEX-002", "NREA-DEX-003", "NREA-DEX-005"]
  );
  for (const finding of dexFindings) {
    assert.equal(finding.path, "debug.apk!classes.dex");
  }
  const kotlinFinding = dexFindings.find((finding) => finding.rule_id === "NREA-DEX-005");
  assert.equal(kotlinFinding.severity, "low");
  assert.equal(kotlinFinding.category, "kotlin-metadata-advisory");
  assert.match(kotlinFinding.evidence, /string:kotlin\.Metadata/);
  const dex = report.archives[0].dex;
  assert.equal(dex.present, true);
  assert.equal(dex.multi_dex, true);
  assert.equal(dex.files_total, 2);
  assert.equal(dex.files_scanned, 2);
  assert.equal(dex.files_uninspected, 0);
  assert.equal(dex.parse_errors, 0);
  assert.equal(dex.classes, 3);
  assert.equal(dex.methods, 4);
  assert.equal(dex.methods_with_debug_info, 3);
  assert.equal(dex.source_file_classes, 2);
  assert.equal(dex.absolute_path_count, 1);
  assert.equal(dex.kotlin_metadata_files, 1);
  assert.equal(report.findings.some((finding) => finding.path.endsWith("classes2.dex")), false);
  assert.ok(report.notes.some((note) => note.includes("multi-dex archive with 2 classes*.dex")));
  assert.ok(
    report.capabilities.some(
      (capability) => capability.id === "android-dex-metadata" && capability.status === "experimental"
    )
  );
  const serialized = JSON.stringify(report);
  assert.equal(serialized.includes(root), false);
  assert.equal(serialized.includes("/home/ci/build/nreademo/PricingEngine.kt"), false);
  assert.equal(serialized.includes("<abs>/.../PricingEngine.kt"), true);
});

test("APK adapter with stripped DEX only has no DEX findings", async (t) => {
  const root = makeTemp(t);
  const apk = writeApk(
    root,
    "stripped.apk",
    apkEntries([{ name: "classes.dex", data: buildStrippedDex(), compress: false }])
  );
  const report = await scanRelease(apk);
  assert.equal(report.findings.some((finding) => finding.rule_id.startsWith("NREA-DEX-")), false);
  assert.equal(report.summary.total, 0);
  const dex = report.archives[0].dex;
  assert.equal(dex.present, true);
  assert.equal(dex.multi_dex, false);
  assert.equal(dex.files_total, 1);
  assert.equal(dex.files_scanned, 1);
  assert.equal(dex.methods_with_debug_info, 0);
  assert.equal(dex.source_file_classes, 0);
  assert.equal(dex.absolute_path_count, 0);
  assert.equal(dex.parse_errors, 0);
  assert.equal(dex.files[0].complete, true);
});

test("APK adapter fails closed on corrupt, truncated and unsupported DEX entries", async (t) => {
  const root = makeTemp(t);
  const valid = buildDebugDex();
  const variants = [
    ["bad-checksum", (() => { const b = Buffer.from(valid); b[8] ^= 0xff; return b; })()],
    ["truncated", valid.subarray(0, 100)],
    ["bad-magic", (() => { const b = Buffer.from(valid); b.write("zzz\n", 0, "latin1"); return b; })()],
    ["version-041", (() => { const b = Buffer.from(valid); b.write("041", 4, "latin1"); return b; })()],
    ["reverse-endian", (() => { const b = Buffer.from(valid); b.writeUInt32LE(0x78563412, 40); return b; })()],
    ["garbage", Buffer.from("dex\n035\0NOT_A_REAL_DEX")],
    ["huge-strings", resignDex((() => { const b = Buffer.from(valid); b.writeUInt32LE(0xffffffff, 56); return b; })())]
  ];
  for (const [name, bytes] of variants) {
    const apk = writeApk(
      root,
      `${name}.apk`,
      apkEntries([{ name: "classes.dex", data: bytes, compress: false }])
    );
    const report = await scanRelease(apk);
    const finding = report.findings.find((item) => item.rule_id === "NREA-DEX-004");
    assert.ok(finding, name);
    assert.equal(finding.severity, "high", name);
    assert.equal(finding.path, `${name}.apk!classes.dex`, name);
    assert.equal(
      report.findings.some((item) =>
        ["NREA-DEX-001", "NREA-DEX-002", "NREA-DEX-003", "NREA-DEX-005"].includes(item.rule_id)
      ),
      false,
      name
    );
    const dex = report.archives[0].dex;
    assert.equal(dex.parse_errors, 1, name);
    assert.equal(dex.files_uninspected, 0, name);
    assert.equal(dex.files_scanned, 1, name);
    assert.equal(JSON.stringify(report).includes(root), false, name);
    assert.equal(JSON.stringify(report).includes("NOT_A_REAL_DEX"), false, name);
  }
});

test("APK adapter DEX limits bound coverage and report uninspected entries", async (t) => {
  const root = makeTemp(t);
  const twoDex = apkEntries([
    { name: "classes.dex", data: buildDebugDex(), compress: false },
    { name: "classes2.dex", data: buildStrippedDex(), compress: false }
  ]);
  const maxFilesApk = writeApk(root, "maxfiles.apk", twoDex);
  const maxFiles = await scanRelease(maxFilesApk, { limits: { maxDexFiles: 1 } });
  assert.equal(maxFiles.archives[0].dex.files_total, 2);
  assert.equal(maxFiles.archives[0].dex.files_scanned, 1);
  assert.equal(maxFiles.archives[0].dex.files_uninspected, 1);
  assert.equal(maxFiles.archives[0].dex.files_truncated, true);
  assert.equal(maxFiles.archives[0].dex.multi_dex, true);
  const limitedFinding = maxFiles.findings.find(
    (finding) => finding.rule_id === "NREA-DEX-004" && finding.path.endsWith("classes2.dex")
  );
  assert.ok(limitedFinding);
  assert.equal(limitedFinding.severity, "high");
  assert.ok(maxFiles.findings.some((finding) => finding.rule_id === "NREA-APK-011"));

  const smallBytesApk = writeApk(root, "smalldex.apk", twoDex);
  const smallBytes = await scanRelease(smallBytesApk, { limits: { maxDexBytes: 100 } });
  assert.equal(smallBytes.archives[0].dex.files_scanned, 0);
  assert.equal(smallBytes.archives[0].dex.files_uninspected, 2);
  assert.equal(
    smallBytes.findings.filter((finding) => finding.rule_id === "NREA-DEX-004").length,
    2
  );
  assert.equal(smallBytes.archives[0].entries_uninspected, 2);

  const boundedApk = writeApk(
    root,
    "bounded.apk",
    apkEntries([{ name: "classes.dex", data: buildDebugDex(), compress: false }])
  );
  const bounded = await scanRelease(boundedApk, { limits: { maxDexStringBytes: 4 } });
  const boundedFinding = bounded.findings.find((finding) => finding.rule_id === "NREA-DEX-004");
  assert.ok(boundedFinding);
  assert.equal(boundedFinding.severity, "medium");
  assert.match(boundedFinding.evidence, /string length limit reached/);
  assert.equal(bounded.archives[0].dex.parse_errors, 0);
  assert.equal(bounded.archives[0].dex.files[0].complete, false);
  assert.equal(bounded.archives[0].dex.files_uninspected, 0);
});

test("DEX report hygiene redacts dynamic Windows paths and keeps evidence local-path free", async (t) => {
  const root = makeTemp(t);
  const windowsPath = ["C:", "Users", "nrea-demo-user", "proj", "PricingEngine.kt"].join("\\");
  const dex = buildDexBuffer({
    version: "035",
    strings: [windowsPath],
    classes: [
      {
        descriptor: "Lcom/example/Hygiene;",
        sourceFile: "Hygiene.kt",
        methods: [{ name: "check", debugInfo: true }]
      }
    ]
  });
  const apk = writeApk(
    root,
    "hygiene.apk",
    apkEntries([{ name: "classes.dex", data: dex, compress: false }])
  );
  const report = await scanRelease(apk);
  const finding = report.findings.find((item) => item.rule_id === "NREA-DEX-003");
  assert.ok(finding);
  assert.match(finding.evidence, /<abs>\/\.\.\.\/PricingEngine\.kt/);
  const serialized = JSON.stringify(report);
  assert.equal(serialized.includes(windowsPath), false);
  assert.equal(serialized.includes(windowsPath.replace(/\\/g, "\\\\")), false);
  assert.equal(serialized.includes("nrea-demo-user"), false);
  assert.equal(serialized.includes(root), false);
  assert.equal(serialized.includes(root.replace(/\\/g, "/")), false);
  assert.equal(serialized.includes(tmpdir()), false);
  const dexRecord = report.archives[0].dex;
  assert.equal(dexRecord.files[0].absolute_path_count, 1);
  assert.deepEqual(dexRecord.files[0].absolute_paths, ["<abs>/.../PricingEngine.kt"]);
  assert.deepEqual(dexRecord.files[0].source_files, ["Hygiene.kt"]);
});

test("DEX CLI exit codes and JSON report hygiene", (t) => {
  const root = makeTemp(t);
  const run = (args) =>
    spawnSync(process.execPath, [SCAN_SCRIPT, ...args], {
      cwd: REPO_ROOT,
      encoding: "utf8",
      windowsHide: true
    });

  const debugApk = writeApk(
    root,
    "debug.apk",
    apkEntries([{ name: "classes.dex", data: buildDebugDex(), compress: false }])
  );
  const strippedApk = writeApk(
    root,
    "stripped.apk",
    apkEntries([{ name: "classes.dex", data: buildStrippedDex(), compress: false }])
  );
  const corruptApk = writeApk(
    root,
    "corrupt.apk",
    apkEntries([
      {
        name: "classes.dex",
        data: (() => { const b = Buffer.from(buildDebugDex()); b[8] ^= 0xff; return b; })(),
        compress: false
      }
    ])
  );

  assert.equal(run([debugApk, "--fail-on", "high"]).status, 1);
  assert.equal(run([debugApk, "--fail-on", "critical"]).status, 0);
  assert.equal(run([debugApk, "--fail-on", "none"]).status, 0);
  assert.equal(run([strippedApk, "--fail-on", "high"]).status, 0);
  assert.equal(run([corruptApk, "--fail-on", "high"]).status, 1);
  assert.equal(run([corruptApk, "--fail-on", "critical"]).status, 0);

  const bounded = run([debugApk, "--max-dex-string-bytes", "4", "--fail-on", "high"]);
  assert.equal(bounded.status, 0);
  assert.match(bounded.stdout, /NREA-DEX-004/);
  const boundedMedium = run([debugApk, "--max-dex-string-bytes", "4", "--fail-on", "medium"]);
  assert.equal(boundedMedium.status, 1);

  const jsonPath = path.join(root, "dex-report.json");
  const jsonRun = run([debugApk, "--json", jsonPath, "--fail-on", "high"]);
  assert.equal(jsonRun.status, 1);
  const written = JSON.parse(readFileSync(jsonPath, "utf8"));
  assert.equal(written.archives[0].dex.present, true);
  assert.equal(written.archives[0].dex.files_scanned, 1);
  assert.ok(written.findings.some((finding) => finding.rule_id === "NREA-DEX-003"));
  const serialized = JSON.stringify(written);
  assert.equal(serialized.includes(root), false);
  assert.equal(serialized.includes("/home/ci/build/nreademo/PricingEngine.kt"), false);

  const help = run(["--help"]);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /--max-dex-files/);
  assert.match(help.stdout, /--max-dex-bytes/);
  assert.match(help.stdout, /--max-dex-strings/);
  assert.match(help.stdout, /--max-dex-total-string-bytes/);
});

test("temporary DEX test directories are cleaned up", () => {
  assert.ok(TEMP_DIRS.length > 0);
  for (const dir of TEMP_DIRS) {
    assert.equal(existsSync(dir), false, `temp directory was not removed: ${path.basename(dir)}`);
  }
});
