// Tests for the optional NREA Unreal Engine release-audit adapter.
// Usage (from repo root): node --test integrations/unreal/scan-unreal.test.mjs

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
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
  COMPRESSION_NAMES,
  PAK_MAGIC,
  buildPakBuffer
} from "../../fixtures/unreal-demo/build-pak.mjs";
import {
  DEFAULT_LIMITS,
  countAtOrAbove,
  isBuildArtifactEntry,
  isDebugSymbolEntry,
  isDevConfigEntry,
  isInternalDocEntry,
  isMapFileEntry,
  isShippedSourceEntry,
  isTextLikeEntry,
  normalizeEntry,
  scanRelease,
  stagingDirSeverity
} from "./scan-unreal.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, "..", "..");
const FIXTURE_GAME = path.join(REPO_ROOT, "fixtures", "unreal-demo", "release", "Game");
const FIXTURE_PAK = path.join(FIXTURE_GAME, "Content", "Paks", "Game-Windows.pak");
const SCAN_SCRIPT = path.join(HERE, "scan-unreal.mjs");
const MARKER = "DEMO_ONLY_NOT_A_REAL_SECRET_0000";

const TEMP_DIRS = [];

function makeTemp(t, prefix = "nrea-unreal-test-") {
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

function writePak(root, relOut, entries, options = {}) {
  const out = path.join(root, ...relOut.split("/"));
  mkdirSync(path.dirname(out), { recursive: true });
  writeFileSync(out, buildPakBuffer(entries, options));
  return out;
}

const CLEAN_PAK_ENTRIES = [
  { name: "Content/Game/Maps/Main.umap", data: "SYNTHETIC_MAP_PLACEHOLDER\n" },
  { name: "Content/Game/Data/Balance.json", data: '{"demo":true,"startingCredits":500}\n' },
  { name: "Config/DefaultGame.ini", data: "[/Script/Engine.Engine]\nbSmoothFrameRate=True\n" }
];

const CLEAN_LOOSE_FILES = {
  "Config/DefaultGame.ini": "[/Script/Engine.Engine]\nbSmoothFrameRate=True\n",
  "Content/Data/Balance.json": '{"demo":true}\n',
  "Binaries/Win64/Game.exe": "SYNTHETIC_EXE_PLACEHOLDER\n"
};

// Minimal v8B pak writer with per-entry compression/encryption flags, used only
// to exercise the adapter's uninspected-entry accounting.
function buildCustomPak(entries) {
  const u8 = (v) => Buffer.from([v & 0xff]);
  const u32 = (v) => {
    const b = Buffer.alloc(4);
    b.writeUInt32LE(v >>> 0, 0);
    return b;
  };
  const i32 = (v) => {
    const b = Buffer.alloc(4);
    b.writeInt32LE(v | 0, 0);
    return b;
  };
  const u64 = (v) => {
    const b = Buffer.alloc(8);
    b.writeBigUInt64LE(BigInt(v), 0);
    return b;
  };
  const fstring = (value) => {
    const bytes = Buffer.from(value, "utf8");
    return Buffer.concat([i32(bytes.length + 1), bytes, u8(0)]);
  };
  const sha1 = (buf) => createHash("sha1").update(buf).digest();
  const serializeEntry = (meta, offsetValue) => {
    const parts = [
      u64(offsetValue),
      u64(meta.compressed),
      u64(meta.uncompressed),
      u32(meta.compressionIndex),
      meta.hash
    ];
    if (meta.compressionIndex !== 0) {
      parts.push(u32(meta.blocks.length));
      for (const [start, end] of meta.blocks) parts.push(u64(start), u64(end));
    }
    parts.push(u8(meta.flags), u32(meta.blockSize));
    return Buffer.concat(parts);
  };

  const sorted = [...entries].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  const dataParts = [];
  const metas = [];
  let cursor = 0;
  for (const item of sorted) {
    const data = Buffer.from(item.data, "utf8");
    const compressionIndex = item.compressionIndex ?? 0;
    const blocks = compressionIndex !== 0 ? item.blocks ?? [[0, data.length]] : [];
    const meta = {
      offset: cursor,
      compressed: data.length,
      uncompressed: data.length,
      compressionIndex,
      hash: sha1(data),
      flags: item.encrypted ? 1 : 0,
      blockSize: compressionIndex !== 0 ? 65536 : 0,
      blocks
    };
    const header = serializeEntry(meta, 0);
    dataParts.push(header, data);
    cursor += header.length + data.length;
    metas.push({ name: item.name, meta });
  }
  const indexParts = [fstring("../../../"), u32(metas.length)];
  for (const { name, meta } of metas) indexParts.push(fstring(name), serializeEntry(meta, meta.offset));
  const indexBuf = Buffer.concat(indexParts);
  const footerParts = [
    Buffer.alloc(16, 0),
    u8(0),
    u32(PAK_MAGIC),
    u32(8),
    u64(cursor),
    u64(indexBuf.length),
    sha1(indexBuf)
  ];
  for (const name of COMPRESSION_NAMES) {
    const slot = Buffer.alloc(32, 0);
    slot.write(name, 0, "latin1");
    footerParts.push(slot);
  }
  return Buffer.concat([...dataParts, indexBuf, ...footerParts]);
}

// Minimal v8A / v9 (non-frozen) pak writer for layout coverage.
function buildSimpleLayoutPak(entries, { version, layout, frozen = false }) {
  const u8 = (v) => Buffer.from([v & 0xff]);
  const u32 = (v) => {
    const b = Buffer.alloc(4);
    b.writeUInt32LE(v >>> 0, 0);
    return b;
  };
  const i32 = (v) => {
    const b = Buffer.alloc(4);
    b.writeInt32LE(v | 0, 0);
    return b;
  };
  const u64 = (v) => {
    const b = Buffer.alloc(8);
    b.writeBigUInt64LE(BigInt(v), 0);
    return b;
  };
  const fstring = (value) => {
    const bytes = Buffer.from(value, "utf8");
    return Buffer.concat([i32(bytes.length + 1), bytes, u8(0)]);
  };
  const sha1 = (buf) => createHash("sha1").update(buf).digest();
  const serializeEntry = (meta, offsetValue) =>
    Buffer.concat([
      u64(offsetValue),
      u64(meta.compressed),
      u64(meta.uncompressed),
      layout === "8A" ? u8(0) : u32(0),
      meta.hash,
      u8(0),
      u32(0)
    ]);

  const sorted = [...entries].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  const dataParts = [];
  const metas = [];
  let cursor = 0;
  for (const item of sorted) {
    const data = Buffer.from(item.data, "utf8");
    const meta = { offset: cursor, compressed: data.length, uncompressed: data.length, hash: sha1(data) };
    const header = serializeEntry(meta, 0);
    dataParts.push(header, data);
    cursor += header.length + data.length;
    metas.push({ name: item.name, meta });
  }
  const indexParts = [fstring("../../../"), u32(metas.length)];
  for (const { name, meta } of metas) indexParts.push(fstring(name), serializeEntry(meta, meta.offset));
  const indexBuf = Buffer.concat(indexParts);
  const footerParts = [
    Buffer.alloc(16, 0),
    u8(0),
    u32(PAK_MAGIC),
    u32(version),
    u64(cursor),
    u64(indexBuf.length),
    sha1(indexBuf)
  ];
  if (layout === "9") footerParts.push(u8(frozen ? 1 : 0));
  const namesCount = layout === "8A" ? 4 : 5;
  for (let i = 0; i < namesCount; i += 1) {
    const slot = Buffer.alloc(32, 0);
    slot.write(COMPRESSION_NAMES[i], 0, "latin1");
    footerParts.push(slot);
  }
  return Buffer.concat([...dataParts, indexBuf, ...footerParts]);
}

// Minimal v10 / v11 pak writer (path-hash header + full directory index + encoded entries).
function buildPathIndexPak(entries, version) {
  const u8 = (v) => Buffer.from([v & 0xff]);
  const u32 = (v) => {
    const b = Buffer.alloc(4);
    b.writeUInt32LE(v >>> 0, 0);
    return b;
  };
  const i32 = (v) => {
    const b = Buffer.alloc(4);
    b.writeInt32LE(v | 0, 0);
    return b;
  };
  const u64 = (v) => {
    const b = Buffer.alloc(8);
    b.writeBigUInt64LE(BigInt(v), 0);
    return b;
  };
  const fstring = (value) => {
    const bytes = Buffer.from(value, "utf8");
    return Buffer.concat([i32(bytes.length + 1), bytes, u8(0)]);
  };
  const sha1 = (buf) => createHash("sha1").update(buf).digest();

  const sorted = [...entries].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  const dataParts = [];
  const encodedParts = [];
  const dirs = new Map();
  let cursor = 0;
  let encodedOffset = 0;
  for (const item of sorted) {
    const data = Buffer.from(item.data, "utf8");
    const meta = { offset: cursor, compressed: data.length, uncompressed: data.length, hash: sha1(data) };
    const dataHeader = Buffer.concat([
      u64(0),
      u64(meta.compressed),
      u64(meta.uncompressed),
      u32(0),
      meta.hash,
      u8(0),
      u32(0)
    ]);
    dataParts.push(dataHeader, data);
    cursor += dataHeader.length + data.length;

    // Encoded entry: no compression, no encryption, 32-bit offset and size.
    const encoded = Buffer.concat([u32(0xc0000000), u32(meta.offset), u32(meta.uncompressed)]);
    const slash = item.name.lastIndexOf("/");
    const dirName = slash >= 0 ? item.name.slice(0, slash + 1) : "/";
    const fileName = slash >= 0 ? item.name.slice(slash + 1) : item.name;
    if (!dirs.has(dirName)) dirs.set(dirName, []);
    dirs.get(dirName).push({ fileName, encodedOffset });
    encodedParts.push(encoded);
    encodedOffset += encoded.length;
  }
  const encodedBuf = Buffer.concat(encodedParts);
  const fdiParts = [u32(dirs.size)];
  for (const [dirName, files] of dirs) {
    fdiParts.push(fstring(dirName), u32(files.length));
    for (const file of files) fdiParts.push(fstring(file.fileName), i32(file.encodedOffset));
  }
  const fdiBuf = Buffer.concat(fdiParts);
  const indexOffset = cursor;
  const buildHeader = (fdiOffset) =>
    Buffer.concat([
      fstring("../../../"),
      u32(sorted.length),
      u64(0),
      u32(0),
      u32(1),
      u64(fdiOffset),
      u64(fdiBuf.length),
      sha1(fdiBuf),
      u32(encodedBuf.length),
      encodedBuf,
      u32(0)
    ]);
  const headerLength = buildHeader(0).length;
  const fdiOffset = indexOffset + headerLength;
  const header = buildHeader(fdiOffset);
  const footerParts = [
    Buffer.alloc(16, 0),
    u8(0),
    u32(PAK_MAGIC),
    u32(version),
    u64(indexOffset),
    u64(header.length),
    sha1(header)
  ];
  for (const name of COMPRESSION_NAMES) {
    const slot = Buffer.alloc(32, 0);
    slot.write(name, 0, "latin1");
    footerParts.push(slot);
  }
  return Buffer.concat([...dataParts, header, fdiBuf, ...footerParts]);
}

function readFooterFields(buffer) {
  const footerStart = buffer.length - 221;
  return {
    footerStart,
    magic: buffer.readUInt32LE(footerStart + 17),
    version: buffer.readUInt32LE(footerStart + 21),
    indexOffset: Number(buffer.readBigUInt64LE(footerStart + 25)),
    indexSize: Number(buffer.readBigUInt64LE(footerStart + 33))
  };
}

function assertSanitizedPath(value, label) {
  assert.ok(value.length > 0, `${label}: empty path`);
  assert.equal(value.includes(".."), false, `${label}: ${value}`);
  assert.equal(/^[\\/]/.test(value), false, `${label}: ${value}`);
  assert.equal(/[A-Za-z]:/.test(value), false, `${label}: ${value}`);
  assert.equal(value.includes("\\"), false, `${label}: ${value}`);
  assert.equal(/[\x00-\x1f\x7f]/.test(value), false, `${label}: ${value}`);
}

test("entry classifiers match Unreal packaging exposure patterns", () => {
  assert.equal(isDebugSymbolEntry("Binaries/Win64/Game.pdb"), true);
  assert.equal(isDebugSymbolEntry("Binaries/Win64/Game.debug"), true);
  assert.equal(isDebugSymbolEntry("Content/Game.pak"), false);

  assert.equal(isMapFileEntry("Binaries/Win64/Game.map"), true);
  assert.equal(isMapFileEntry("Content/Game/Maps/Main.umap"), false);

  assert.equal(isShippedSourceEntry("Source/Game/Pricing.cpp"), true);
  assert.equal(isShippedSourceEntry("Source/Game/Pricing.h"), true);
  assert.equal(isShippedSourceEntry("Source/Game/Inline.inl"), true);
  assert.equal(isShippedSourceEntry("Content/Game/Data/Pricing.json"), false);

  assert.equal(isBuildArtifactEntry("Intermediate/Game.lib"), true);
  assert.equal(isBuildArtifactEntry("Intermediate/Game.exp"), true);
  assert.equal(isBuildArtifactEntry("Intermediate/Game.pch"), true);
  assert.equal(isBuildArtifactEntry("Binaries/Win64/Game.exe"), false);

  assert.equal(stagingDirSeverity("Game/Intermediate/Build/Win64/Game.pch"), "high");
  assert.equal(stagingDirSeverity("Saved/Logs/Game.log"), "high");
  assert.equal(stagingDirSeverity("DerivedDataCache/Compressed.ddp"), "high");
  assert.equal(stagingDirSeverity("Build/Receipts/build.txt"), "medium");
  assert.equal(stagingDirSeverity("Content/Game/Build/skin.uasset"), "medium");
  assert.equal(stagingDirSeverity("Content/Game/Data/Pricing.json"), null);

  assert.equal(isDevConfigEntry("Config/DefaultEditor.ini"), true);
  assert.equal(isDevConfigEntry("Config/DefaultEditorPerProjectUserSettings.ini"), true);
  assert.equal(isDevConfigEntry("Config/DefaultDev.ini"), true);
  assert.equal(isDevConfigEntry("Config/GameDev.ini"), true);
  assert.equal(isDevConfigEntry("Config/DefaultDeviceProfiles.ini"), false);
  assert.equal(isDevConfigEntry("Config/local.env"), true);
  assert.equal(isDevConfigEntry(".env"), true);
  assert.equal(isDevConfigEntry("Game.uproject"), true);
  assert.equal(isDevConfigEntry("Config/DefaultGame.ini"), false);
  assert.equal(isDevConfigEntry("Config/DefaultEngine.ini"), false);
  assert.equal(isDevConfigEntry("Content/Game/Data/Dev.ini"), false);

  assert.equal(isInternalDocEntry("docs/dev-notes.md"), true);
  assert.equal(isInternalDocEntry("docs/design-notes.md"), true);
  assert.equal(isInternalDocEntry("internal/roadmap.txt"), true);
  assert.equal(isInternalDocEntry("README.md"), false);

  assert.equal(isTextLikeEntry("Config/local.env"), true);
  assert.equal(isTextLikeEntry("Source/Game/Pricing.cpp"), true);
  assert.equal(isTextLikeEntry("Binaries/Win64/Game.exe"), false);

  assert.equal(normalizeEntry("..\\..\\src\\..\\pricing.cpp"), "src/pricing.cpp");
  assert.equal(normalizeEntry("C:" + "\\Users\\attacker\\config\\dev.ini"), "Users/attacker/config/dev.ini");
  assert.equal(normalizeEntry("/etc/evil\x00\x1f:notes.txt"), "etc/evil??_notes.txt");
  assert.equal(normalizeEntry("../../.."), "unknown");
});

test("fixture release directory reports expected pak and loose-file findings", async () => {
  const report = await scanRelease(FIXTURE_GAME);
  assert.equal(report.experimental, true);
  assert.equal(report.root_label, "Game");
  assert.equal(report.target_kind, "release-directory");
  assert.equal(report.archives_found, 1);
  assert.equal(report.archives_scanned, 1);
  assert.equal(report.archives_truncated, false);
  assert.equal(report.tool.name, "nrea-unreal-pak-adapter");
  assert.equal(report.files.files_truncated, false);

  const archive = report.archives[0];
  assert.equal(archive.path, "Content/Paks/Game-Windows.pak");
  assert.equal(archive.pak_version, 8);
  assert.equal(archive.pak_layout, "8B");
  assert.equal(archive.mount_point, "(root)");
  assert.equal(archive.entries_total, 8);
  assert.equal(archive.entries_scanned, 8);
  assert.equal(archive.entries_truncated, false);
  assert.equal(archive.encrypted_index, false);
  assert.equal(archive.text.files_scanned, 6);
  assert.equal(archive.text.skipped_size_limit, 0);
  assert.equal(archive.text.skipped_file_budget, 0);
  assert.equal(archive.text.skipped_byte_budget, 0);
  assert.equal(archive.text.skipped_read_error, 0);

  const byRule = (rule) =>
    report.findings.filter((finding) => finding.rule_id === rule).map((finding) => finding.path);
  assert.deepEqual(byRule("NREA-PAK-001").sort(), [
    "Binaries/Win64/Game.pdb",
    "Content/Paks/Game-Windows.pak!Binaries/Win64/Game.pdb"
  ]);
  assert.deepEqual(byRule("NREA-PAK-002"), []);
  assert.deepEqual(byRule("NREA-PAK-003").sort(), [
    "Content/Paks/Game-Windows.pak!Source/Game/Pricing.cpp",
    "Source/Game/Inventory.cpp"
  ]);
  assert.deepEqual(byRule("NREA-PAK-004"), ["Intermediate/Build/Win64/Game.pch"]);
  assert.deepEqual(byRule("NREA-PAK-005").sort(), [
    "Intermediate/Build/Win64/Game.pch",
    "Saved/Logs/Game.log"
  ]);
  assert.deepEqual(byRule("NREA-PAK-006").sort(), [
    "Config/DefaultEditor.ini",
    "Config/local.env",
    "Content/Paks/Game-Windows.pak!Config/DefaultEditor.ini",
    "Content/Paks/Game-Windows.pak!Config/local.env",
    "Game.uproject"
  ]);
  assert.deepEqual(byRule("NREA-PAK-007").sort(), [
    "Content/Paks/Game-Windows.pak!docs/dev-notes.md",
    "docs/dev-notes.md"
  ]);
  assert.deepEqual(byRule("NREA-PAK-008"), []);
  assert.deepEqual(byRule("NREA-PAK-009"), []);
  assert.deepEqual(byRule("NREA-PAK-010").sort(), [
    "Config/local.env",
    "Content/Paks/Game-Windows.pak!Config/local.env",
    "Content/Paks/Game-Windows.pak!docs/dev-notes.md",
    "Saved/Logs/Game.log",
    "docs/dev-notes.md"
  ]);

  assert.deepEqual(report.summary, { critical: 0, high: 9, medium: 5, low: 0, info: 5, total: 19 });
  assert.equal(countAtOrAbove(report.findings, "high"), 9);
  assert.equal(countAtOrAbove(report.findings, "critical"), 0);
  assert.equal(countAtOrAbove(report.findings, "info"), 19);
  assert.equal(countAtOrAbove(report.findings, "none"), 0);
  for (const finding of report.findings) {
    assert.equal(finding.origin, "nrea-unreal-pak-adapter");
    assertSanitizedPath(finding.path.split("!").pop(), finding.rule_id);
  }

  const serialized = JSON.stringify(report);
  assert.equal(serialized.includes(".."), false);
  assert.equal(/[A-Za-z]:[\\/]/.test(serialized), false);
  assert.equal(/C:[\\/]+Users/i.test(serialized), false);
  assert.equal(serialized.includes(REPO_ROOT), false);
  assert.equal(serialized.includes(REPO_ROOT.replace(/\\/g, "\\\\")), false);
});

test("scanning a single .pak uses the archive basename as label", async () => {
  const report = await scanRelease(FIXTURE_PAK);
  assert.equal(report.target_kind, "pak-archive");
  assert.equal(report.root_label, "Game-Windows.pak");
  assert.equal(report.files.files_found, 0);
  assert.equal(report.archives_found, 1);
  assert.equal(report.archives[0].path, "Game-Windows.pak");
  assert.equal(report.summary.total, 7);
  assert.ok(report.findings.length > 0);
  for (const finding of report.findings) {
    assert.ok(finding.path.startsWith("Game-Windows.pak!"), finding.path);
  }
});

test("clean synthetic pak and clean release directory have zero findings and CLI exits 0", async (t) => {
  const tempRoot = makeTemp(t);
  const cleanDir = path.join(tempRoot, "clean-release");
  writePak(cleanDir, "Content/Paks/clean.pak", CLEAN_PAK_ENTRIES);
  writeFiles(cleanDir, CLEAN_LOOSE_FILES);

  const dirReport = await scanRelease(cleanDir);
  assert.equal(dirReport.archives_scanned, 1);
  assert.equal(dirReport.archives[0].entries_total, 3);
  assert.equal(dirReport.archives[0].entries_scanned, 3);
  assert.equal(dirReport.files.files_scanned, 3);
  assert.deepEqual(dirReport.findings, []);
  assert.equal(dirReport.summary.total, 0);

  const pakReport = await scanRelease(path.join(cleanDir, "Content", "Paks", "clean.pak"));
  assert.deepEqual(pakReport.findings, []);
  assert.equal(pakReport.target_kind, "pak-archive");

  const jsonPath = path.join(tempRoot, "clean-report.json");
  const run = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, cleanDir, "--json", jsonPath],
    { encoding: "utf8", windowsHide: true }
  );
  assert.equal(run.status, 0, run.stderr);
  assert.match(run.stdout, /0 finding\(s\)/);
  const written = JSON.parse(readFileSync(jsonPath, "utf8"));
  assert.deepEqual(written.findings, []);
});

test("hostile entry names are sanitized in report paths, evidence and CLI output", async (t) => {
  const tempRoot = makeTemp(t);
  const releaseDir = path.join(tempRoot, "release");
  const markerContent = `marker: ${MARKER}\n`;
  const pakPath = path.join(releaseDir, "Content", "Paks", "hostile.pak");
  mkdirSync(path.dirname(pakPath), { recursive: true });
  writeFileSync(
    pakPath,
    buildCustomPak([
      { name: "..\\..\\src\\..\\pricing.cpp", data: "// hostile traversal\n" },
      { name: "C:" + "\\Users\\attacker\\config\\dev.ini", data: "[Core]\n" },
      { name: "/etc/evil\x01\x1f\x7f:docs/dev-notes.md", data: markerContent },
      { name: "sub/../bad\x7fname.txt", data: markerContent },
      { name: "D:relative\\plain.txt", data: "plain\n" }
    ])
  );

  const report = await scanRelease(releaseDir);
  assert.equal(report.archives_scanned, 1);
  const archive = report.archives[0];
  assert.equal(archive.entries_total, 5);
  assert.equal(archive.entries_scanned, 5);
  assert.equal(archive.entries_truncated, false);

  const byRule = (rule) =>
    report.findings.filter((finding) => finding.rule_id === rule).map((finding) => finding.path);
  assert.deepEqual(byRule("NREA-PAK-003"), ["Content/Paks/hostile.pak!src/pricing.cpp"]);
  assert.deepEqual(byRule("NREA-PAK-006"), [
    "Content/Paks/hostile.pak!Users/attacker/config/dev.ini"
  ]);
  assert.deepEqual(byRule("NREA-PAK-007"), [
    "Content/Paks/hostile.pak!etc/evil???_docs/dev-notes.md"
  ]);
  assert.deepEqual(byRule("NREA-PAK-010").sort(), [
    "Content/Paks/hostile.pak!etc/evil???_docs/dev-notes.md",
    "Content/Paks/hostile.pak!sub/bad?name.txt"
  ]);

  for (const finding of report.findings) {
    assert.ok(finding.path.startsWith("Content/Paks/hostile.pak!"), finding.path);
    assertSanitizedPath(finding.path.slice("Content/Paks/hostile.pak!".length), finding.rule_id);
    assert.equal(/[\x00-\x1f\x7f]/.test(finding.evidence), false, finding.rule_id);
    assert.equal(/[A-Za-z]:[\\/]/.test(finding.evidence), false, finding.rule_id);
  }

  const serialized = JSON.stringify(report);
  assert.equal(serialized.includes(".."), false);
  assert.equal(/[A-Za-z]:[\\/]/.test(serialized), false);
  assert.equal(/[\x00-\x1f\x7f]/.test(serialized), false);
  assert.equal(serialized.includes("\\u0000"), false);
  assert.equal(serialized.includes("\\u001f"), false);

  const jsonName = "hostile-report.json";
  const run = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, releaseDir, "--json", jsonName],
    { cwd: tempRoot, encoding: "utf8", windowsHide: true }
  );
  assert.equal(run.status, 1, run.stderr);
  const stdout = run.stdout;
  assert.equal(stdout.includes(".."), false);
  assert.equal(/[A-Za-z]:[\\/]/.test(stdout), false);
  assert.equal(/[\x00-\x1f\x7f]/.test(stdout.replace(/\r?\n/g, "")), false);
  assert.match(stdout, /Content\/Paks\/hostile\.pak!Users\/attacker\/config\/dev\.ini/);
  assert.match(stdout, /Content\/Paks\/hostile\.pak!sub\/bad\?name\.txt/);

  const writtenText = readFileSync(path.join(tempRoot, jsonName), "utf8");
  assert.equal(writtenText.includes(".."), false);
  assert.equal(/[A-Za-z]:[\\/]/.test(writtenText), false);
  assert.equal(/[\x00-\x1f\x7f]/.test(writtenText.replace(/\r?\n/g, "")), false);
  assert.equal(writtenText.includes("\\u0000"), false);
  assert.equal(writtenText.includes("\\u001f"), false);
});

test("embedded private key and credential patterns are critical and redacted", async (t) => {
  const tempRoot = makeTemp(t);
  const releaseDir = path.join(tempRoot, "release");
  // Assembled at runtime so synthetic markers never appear verbatim in repo files.
  const pem = ["-----BEGIN ", "RSA PRIVATE KEY-----"].join("");
  const assignment = ['api_key = "', "synthetic_placeholder_value_1234567890", '"'].join("");
  const cloudKey = ["AKIA", "Z7Q2LMN4PRSTUVWX"].join("");
  writeFiles(releaseDir, {
    "Config/prod.txt": `${pem}\n${assignment}\n${cloudKey}\n`,
    "Config/notes.txt": `marker: ${MARKER}\n`,
    "Binaries/Win64/Game.exe": "SYNTHETIC_EXE_PLACEHOLDER\n"
  });
  writePak(releaseDir, "Content/Paks/secret.pak", [
    { name: "Content/Game/Data/secret.txt", data: `${pem}\n${assignment}\n` }
  ]);

  const report = await scanRelease(releaseDir);
  const secretFindings = report.findings.filter((finding) => finding.rule_id === "NREA-PAK-008");
  assert.equal(secretFindings.length, 2);
  const looseFinding = secretFindings.find((finding) => finding.path === "Config/prod.txt");
  assert.ok(looseFinding);
  assert.equal(looseFinding.severity, "critical");
  assert.match(looseFinding.evidence, /value redacted/);
  assert.match(looseFinding.evidence, /PEM private-key header/);
  assert.match(looseFinding.evidence, /cloud access key pattern/);
  assert.match(looseFinding.evidence, /secret-like assignment/);
  const pakFinding = secretFindings.find((finding) =>
    finding.path === "Content/Paks/secret.pak!Content/Game/Data/secret.txt"
  );
  assert.ok(pakFinding);
  assert.equal(pakFinding.severity, "critical");

  const markerFindings = report.findings.filter((finding) => finding.rule_id === "NREA-PAK-010");
  assert.equal(markerFindings.length, 1);
  assert.equal(markerFindings[0].path, "Config/notes.txt");
  assert.equal(markerFindings[0].severity, "info");

  const serialized = JSON.stringify(report);
  assert.equal(serialized.includes("synthetic_placeholder_value_1234567890"), false);
  assert.equal(serialized.includes(pem), false);
  assert.equal(serialized.includes(cloudKey), false);
  assert.equal(countAtOrAbove(report.findings, "critical"), 2);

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

test("archives exceeding maxArchiveBytes are skipped before hashing with a fail-closed finding", async (t) => {
  const tempRoot = makeTemp(t);
  const releaseDir = path.join(tempRoot, "release");
  const pakPath = writePak(releaseDir, "Content/Paks/clean.pak", CLEAN_PAK_ENTRIES);
  assert.ok(statSync(pakPath).size > 100, "synthetic pak should exceed the test limit");
  assert.equal(DEFAULT_LIMITS.maxArchiveBytes, 256 * 1024 * 1024);
  assert.equal(DEFAULT_LIMITS.maxEntries, 50000);
  assert.equal(DEFAULT_LIMITS.maxArchives, 16);

  const report = await scanRelease(releaseDir, { limits: { maxArchiveBytes: 100 } });
  assert.equal(report.archives_found, 1);
  assert.equal(report.archives_scanned, 1);
  const archive = report.archives[0];
  assert.equal(archive.error, "archive exceeds maxArchiveBytes limit");
  assert.equal(archive.sha256, null);
  assert.equal(archive.entries_total, 0);
  assert.equal(archive.entries_scanned, 0);
  assert.equal(archive.entries_truncated, false);
  assert.equal(archive.text.files_scanned, 0);
  assert.equal(archive.text.bytes_scanned, 0);
  const errors = report.findings.filter((finding) => finding.rule_id === "NREA-PAK-009");
  assert.equal(errors.length, 1);
  assert.equal(errors[0].severity, "high");
  assert.equal(errors[0].path, "Content/Paks/clean.pak");
  assert.ok(
    report.notes.some(
      (note) => note.includes("archive skipped") && note.includes("maxArchiveBytes 100")
    )
  );
});

test("entry cap truncates auditing and reports it", async (t) => {
  const tempRoot = makeTemp(t);
  const releaseDir = path.join(tempRoot, "release");
  writePak(releaseDir, "Content/Paks/many.pak", [
    { name: "a.txt", data: "a\n" },
    { name: "b.txt", data: "b\n" },
    { name: "c.cpp", data: "// skipped source\n" },
    { name: "d.txt", data: "d\n" },
    { name: "e.txt", data: "e\n" }
  ]);

  const report = await scanRelease(releaseDir, { limits: { maxEntries: 2 } });
  const archive = report.archives[0];
  assert.equal(archive.entries_total, 5);
  assert.equal(archive.entries_scanned, 2);
  assert.equal(archive.entries_truncated, true);
  assert.deepEqual(report.findings, []);
  assert.ok(
    report.notes.some(
      (note) => note.includes("entry limit reached") && note.includes("audited 2 of 5")
    )
  );
});

test("corrupt, truncated, unsupported and encrypted-index paks fail closed", async (t) => {
  const tempRoot = makeTemp(t);
  const valid = readFileSync(FIXTURE_PAK);
  const footer = readFooterFields(valid);
  assert.equal(footer.magic, PAK_MAGIC);
  assert.equal(footer.version, 8);

  const cases = [
    { name: "truncated", data: valid.subarray(0, 100), message: /magic not found|too small/ },
    { name: "garbage", data: Buffer.from("not a pak file at all\n"), message: /magic not found|too small/ },
    {
      name: "legacy-v7",
      data: (() => {
        const buf = Buffer.alloc(44);
        buf.writeUInt32LE(PAK_MAGIC, 0);
        buf.writeUInt32LE(7, 4);
        return buf;
      })(),
      message: /unsupported Unreal pak version 7 \(legacy footer\)/
    },
    {
      name: "future-v12",
      data: (() => {
        const buf = Buffer.from(valid);
        buf.writeUInt32LE(12, footer.footerStart + 21);
        return buf;
      })(),
      message: /unsupported Unreal pak version 12/
    },
    {
      name: "bad-index-hash",
      data: (() => {
        const buf = Buffer.from(valid);
        buf[footer.indexOffset] ^= 0xff;
        return buf;
      })(),
      message: /index SHA-1 hash mismatch/
    },
    {
      name: "encrypted-index",
      data: (() => {
        const buf = Buffer.from(valid);
        buf[footer.footerStart + 16] = 1;
        return buf;
      })(),
      message: /index is encrypted/
    }
  ];

  for (const item of cases) {
    const releaseDir = path.join(tempRoot, `release-${item.name}`);
    writePak(releaseDir, `Content/Paks/${item.name}.pak`, CLEAN_PAK_ENTRIES);
    const pakAbs = path.join(releaseDir, "Content", "Paks", `${item.name}.pak`);
    writeFileSync(pakAbs, item.data);

    const report = await scanRelease(releaseDir);
    const archive = report.archives[0];
    assert.ok(archive.error, `${item.name}: expected archive.error`);
    assert.match(archive.error, item.message, item.name);
    assert.equal(archive.entries_scanned, 0, item.name);
    assert.equal(archive.entries_total, 0, item.name);
    assert.equal(archive.text.files_scanned, 0, item.name);
    const errors = report.findings.filter((finding) => finding.rule_id === "NREA-PAK-009");
    assert.equal(errors.length, 1, `${item.name}: expected one NREA-PAK-009 finding`);
    assert.equal(errors[0].severity, "high", item.name);
    assert.equal(errors[0].path, `Content/Paks/${item.name}.pak`, item.name);
    assert.ok(
      report.notes.some((note) => note.includes("archive could not be audited")),
      `${item.name}: expected audit note`
    );
    assert.equal(countAtOrAbove(report.findings, "high"), 1, item.name);
    assert.equal(JSON.stringify(report).includes(tempRoot), false, item.name);
    assert.equal(JSON.stringify(report).includes(tempRoot.replace(/\\/g, "\\\\")), false, item.name);
  }

  // CLI must fail closed on a corrupt archive even at the default threshold.
  const corruptDir = path.join(tempRoot, "release-truncated");
  const run = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, corruptDir],
    { encoding: "utf8", windowsHide: true }
  );
  assert.equal(run.status, 1, run.stderr);
  assert.match(run.stdout, /NREA-PAK-009/);
});

test("pak layouts 8A, 9 (non-frozen) and 10/11 parse; frozen v9 fails closed", async (t) => {
  const tempRoot = makeTemp(t);
  const cases = [
    {
      name: "v8a",
      data: buildSimpleLayoutPak(CLEAN_PAK_ENTRIES, { version: 8, layout: "8A" }),
      version: 8,
      layout: "8A"
    },
    {
      name: "v9",
      data: buildSimpleLayoutPak(CLEAN_PAK_ENTRIES, { version: 9, layout: "9" }),
      version: 9,
      layout: "9"
    },
    {
      name: "v10",
      data: buildPathIndexPak(CLEAN_PAK_ENTRIES, 10),
      version: 10,
      layout: "10"
    },
    {
      name: "v11",
      data: buildPathIndexPak(CLEAN_PAK_ENTRIES, 11),
      version: 11,
      layout: "11"
    }
  ];
  for (const item of cases) {
    const releaseDir = path.join(tempRoot, `release-${item.name}`);
    const pakPath = path.join(releaseDir, "Content", "Paks", `${item.name}.pak`);
    mkdirSync(path.dirname(pakPath), { recursive: true });
    writeFileSync(pakPath, item.data);
    const report = await scanRelease(releaseDir);
    const archive = report.archives[0];
    assert.equal(archive.error, undefined, `${item.name}: ${archive.error}`);
    assert.equal(archive.pak_version, item.version, item.name);
    assert.equal(archive.pak_layout, item.layout, item.name);
    assert.equal(archive.entries_total, CLEAN_PAK_ENTRIES.length, item.name);
    assert.equal(archive.entries_scanned, CLEAN_PAK_ENTRIES.length, item.name);
    assert.equal(archive.entries_truncated, false, item.name);
    assert.deepEqual(report.findings, [], item.name);
  }

  const frozenDir = path.join(tempRoot, "release-v9-frozen");
  const frozenPak = path.join(frozenDir, "Content", "Paks", "frozen.pak");
  mkdirSync(path.dirname(frozenPak), { recursive: true });
  writeFileSync(
    frozenPak,
    buildSimpleLayoutPak(CLEAN_PAK_ENTRIES, { version: 9, layout: "9", frozen: true })
  );
  const frozenReport = await scanRelease(frozenDir);
  assert.match(frozenReport.archives[0].error, /frozen index \(pak version 9\) is not supported/);
  const frozenErrors = frozenReport.findings.filter((finding) => finding.rule_id === "NREA-PAK-009");
  assert.equal(frozenErrors.length, 1);
  assert.equal(frozenErrors[0].severity, "high");
});

test("encrypted and compressed pak entries are reported as uninspected, not clean", async (t) => {
  const tempRoot = makeTemp(t);
  const releaseDir = path.join(tempRoot, "release");
  const pakPath = path.join(releaseDir, "Content", "Paks", "mixed.pak");
  mkdirSync(path.dirname(pakPath), { recursive: true });
  writeFileSync(
    pakPath,
    buildCustomPak([
      {
        name: "Content/Game/Data/Compressed.json",
        data: `marker: ${MARKER}\n`,
        compressionIndex: 1,
        blocks: [[0, 25]]
      },
      {
        name: "Content/Game/Data/Encrypted.json",
        data: `marker: ${MARKER}\n`,
        encrypted: true
      },
      {
        name: "Source/Game/Secret.cpp",
        data: "// compressed source still flagged by path\n",
        compressionIndex: 1,
        encrypted: true,
        blocks: [[0, 40]]
      }
    ])
  );

  const report = await scanRelease(releaseDir);
  const archive = report.archives[0];
  assert.equal(archive.error, undefined);
  assert.equal(archive.entries_total, 3);
  assert.equal(archive.entries_scanned, 3);
  assert.equal(archive.entries_compressed, 2);
  assert.equal(archive.entries_encrypted, 2);
  assert.equal(archive.entries_uninspected, 3);
  assert.equal(archive.text.files_scanned, 0);
  assert.ok(
    report.notes.some(
      (note) => note.includes("compressed or encrypted") && note.includes("not inspected")
    )
  );
  // Content of compressed/encrypted entries was not inspected: no marker or secret finding.
  assert.deepEqual(
    report.findings.map((finding) => `${finding.rule_id}:${finding.path}`),
    ["NREA-PAK-003:Content/Paks/mixed.pak!Source/Game/Secret.cpp"]
  );
});

test("index size and path length limits fail closed", async (t) => {
  const tempRoot = makeTemp(t);
  const releaseDir = path.join(tempRoot, "release");
  writePak(releaseDir, "Content/Paks/clean.pak", CLEAN_PAK_ENTRIES);

  const indexLimited = await scanRelease(releaseDir, { limits: { maxIndexBytes: 10 } });
  assert.match(indexLimited.archives[0].error, /exceeds maxIndexBytes 10/);
  assert.equal(
    indexLimited.findings.filter((finding) => finding.rule_id === "NREA-PAK-009").length,
    1
  );

  const pathLimited = await scanRelease(releaseDir, { limits: { maxPathLength: 8 } });
  assert.match(pathLimited.archives[0].error, /exceeds maxPathLength 8/);
  assert.equal(
    pathLimited.findings.filter((finding) => finding.rule_id === "NREA-PAK-009").length,
    1
  );
});

test("CLI writes JSON, gates on --fail-on, and handles usage errors", (t) => {
  const tempRoot = makeTemp(t);
  const reportPath = path.join(tempRoot, "unreal-report.json");

  const gated = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, FIXTURE_GAME, "--json", reportPath, "--fail-on", "high"],
    { encoding: "utf8", windowsHide: true }
  );
  assert.equal(gated.status, 1, gated.stderr);
  assert.match(gated.stdout, /1\/1 archive\(s\), 11 loose file\(s\), 19 finding\(s\)/);
  assert.match(gated.stderr, /at or above severity "high"/);
  assert.equal(existsSync(reportPath), true);
  const reportText = readFileSync(reportPath, "utf8");
  const report = JSON.parse(reportText);
  assert.equal(report.summary.total, 19);
  assert.equal(/C:[\\/]+Users/i.test(reportText), false);
  assert.equal(reportText.includes(REPO_ROOT), false);
  assert.equal(reportText.includes(REPO_ROOT.replace(/\\/g, "\\\\")), false);
  assert.equal(/[A-Za-z]:[\\/]/.test(reportText), false);

  const criticalOnly = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, FIXTURE_GAME, "--fail-on", "critical"],
    { encoding: "utf8", windowsHide: true }
  );
  assert.equal(criticalOnly.status, 0, criticalOnly.stderr);
  assert.match(criticalOnly.stdout, /19 finding\(s\)/);

  const noneThreshold = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, FIXTURE_GAME, "--fail-on", "none"],
    { encoding: "utf8", windowsHide: true }
  );
  assert.equal(noneThreshold.status, 0, noneThreshold.stderr);

  const badThreshold = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, FIXTURE_GAME, "--fail-on", "bogus"],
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

  const nonPakFile = path.join(tempRoot, "not-a-pak.txt");
  writeFileSync(nonPakFile, "plain text\n");
  const wrongFile = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, nonPakFile],
    { encoding: "utf8", windowsHide: true }
  );
  assert.equal(wrongFile.status, 2);
  assert.match(wrongFile.stderr, /release directory or a \.pak file/);

  const help = spawnSync(process.execPath, [SCAN_SCRIPT, "--help"], {
    encoding: "utf8",
    windowsHide: true
  });
  assert.equal(help.status, 0);
  assert.match(help.stdout, /Usage: node scan-unreal\.mjs/);
});

test("directory, depth and archive-count bounds are enforced", async (t) => {
  const tempRoot = makeTemp(t);
  const releaseDir = path.join(tempRoot, "release");
  writePak(releaseDir, "Content/Paks/a.pak", CLEAN_PAK_ENTRIES);
  writePak(releaseDir, "Content/Paks/b.pak", CLEAN_PAK_ENTRIES);
  writeFiles(releaseDir, CLEAN_LOOSE_FILES);

  const fileLimited = await scanRelease(releaseDir, { limits: { maxDirFiles: 2 } });
  assert.equal(fileLimited.files.files_scanned, 2);
  assert.equal(fileLimited.files.files_truncated, true);
  assert.equal(fileLimited.files.files_found, 5); // 3 loose + 2 paks
  assert.ok(
    fileLimited.notes.some(
      (note) => note.includes("directory file limit reached") && note.includes("audited 2 of 5")
    )
  );

  const archiveLimited = await scanRelease(releaseDir, { limits: { maxArchives: 1 } });
  assert.equal(archiveLimited.archives_found, 2);
  assert.equal(archiveLimited.archives_scanned, 1);
  assert.equal(archiveLimited.archives_truncated, true);
  assert.equal(archiveLimited.archives[0].path, "Content/Paks/a.pak");
  assert.ok(archiveLimited.notes.some((note) => note.includes("archive limit reached")));
  assert.equal(JSON.stringify(archiveLimited).includes(tempRoot), false);

  const shallow = await scanRelease(releaseDir, { limits: { maxSearchDepth: 0 } });
  assert.equal(shallow.archives_found, 0);
  assert.equal(shallow.archives_scanned, 0);
  assert.ok(shallow.notes.some((note) => note.includes("no .pak archives found")));
  assert.equal(shallow.files.files_scanned, 0); // loose files live under subdirectories
});

test("temporary test directories are cleaned up", () => {
  assert.ok(TEMP_DIRS.length > 0);
  for (const dir of TEMP_DIRS) {
    assert.equal(existsSync(dir), false, `temp directory was not removed: ${path.basename(dir)}`);
  }
});
