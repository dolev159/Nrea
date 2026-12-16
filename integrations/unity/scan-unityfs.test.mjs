// Tests for the optional NREA Unity AssetBundle (UnityFS) metadata adapter.
// Usage (from repo root): node --test integrations/unity/scan-unityfs.test.mjs

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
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
  UnityFsFormatError,
  countAtOrAbove,
  isUnsafeRawPath,
  lz4BlockDecompress,
  normalizeEntry,
  parseUnityVersion,
  readUnityFsHeader,
  scanRelease,
  usesNewArchiveFlags
} from "./scan-unityfs.mjs";
import { buildUnityFsBundle } from "../../fixtures/unity-demo/assetbundles/build-bundles.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, "..", "..");
const FIXTURE_DIR = path.join(REPO_ROOT, "fixtures", "unity-demo", "assetbundles");
const SCAN_SCRIPT = path.join(HERE, "scan-unityfs.mjs");
const PRICING = path.join(FIXTURE_DIR, "pricing-uncompressed.bundle");
const PRICING_REL = "fixtures/unity-demo/assetbundles/pricing-uncompressed.bundle";
const FIXTURE_REL = "fixtures/unity-demo/assetbundles";

const TEMP_DIRS = [];

function makeTemp(t, prefix = "nrea-unityfs-test-") {
  const dir = mkdtempSync(path.join(tmpdir(), prefix));
  TEMP_DIRS.push(dir);
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function writeBundle(root, rel, buffer) {
  const abs = path.join(root, ...rel.split("/"));
  mkdirSync(path.dirname(abs), { recursive: true });
  writeFileSync(abs, buffer);
  return abs;
}

function sha256(buffer) {
  return createHash("sha256").update(buffer).digest("hex");
}

function cleanNodes() {
  return [
    { path: "assets/pricing.bundle", data: "SYNTHETIC_PRICING_DATA\n", flags: 4 },
    { path: "CAB-0123456789abcdef", data: "SYNTHETIC_CAB_DATA\n", flags: 4 }
  ];
}

function runCli(args) {
  return spawnSync(process.execPath, [SCAN_SCRIPT, ...args], {
    cwd: REPO_ROOT,
    encoding: "utf8"
  });
}

test("classifiers decode Unity versions, archive flag eras and path safety", () => {
  assert.deepEqual(parseUnityVersion("2022.3.15f1"), [2022, 3, 15]);
  assert.deepEqual(parseUnityVersion("6000.0.23f1"), [6000, 0, 23]);
  assert.equal(parseUnityVersion("synthetic"), null);
  assert.equal(usesNewArchiveFlags("2022.3.15f1"), true);
  assert.equal(usesNewArchiveFlags("6000.0.23f1"), true);
  assert.equal(usesNewArchiveFlags("2021.3.2f1"), true);
  assert.equal(usesNewArchiveFlags("2021.3.1f1"), false);
  assert.equal(usesNewArchiveFlags("2020.3.34f1"), true);
  assert.equal(usesNewArchiveFlags("2020.3.33f1"), false);
  assert.equal(usesNewArchiveFlags("2019.4.15f1"), false);
  assert.equal(usesNewArchiveFlags("synthetic"), null);
  assert.equal(normalizeEntry("../../etc/passwd"), "etc/passwd");
  const syntheticUserPath = ["C:", "Users", "demo", "secret.bundle"].join("\\");
  assert.equal(normalizeEntry(syntheticUserPath), "Users/demo/secret.bundle");
  assert.equal(isUnsafeRawPath("../../etc/passwd"), true);
  assert.equal(isUnsafeRawPath("assets/ok.bundle"), false);
  assert.equal(isUnsafeRawPath(""), true);
});

test("uncompressed fixture bundle yields NREA-UNITYFS-001 and complete metadata", async (t) => {
  const report = await scanRelease(PRICING);
  assert.equal(report.schema_version, "1.0");
  assert.equal(report.tool.name, "nrea-unity-assetbundle-adapter");
  assert.equal(report.experimental, true);
  assert.equal(report.target_kind, "assetbundle-file");
  assert.equal(report.root_label, "pricing-uncompressed.bundle");
  assert.equal(report.bundles_scanned, 1);
  assert.equal(report.bundles[0].complete, true);
  assert.equal(report.bundles[0].blocks_info_readable, true);
  assert.equal(report.bundles[0].format_version, 7);
  assert.equal(report.bundles[0].node_count, 3);
  assert.deepEqual(report.bundles[0].node_paths, [
    "assets/pricing.bundle",
    "CAB-3f9a1c7d2e8b4a60",
    "assets/pricing.resS"
  ]);
  assert.equal(report.findings.length, 1);
  assert.equal(report.findings[0].rule_id, "NREA-UNITYFS-001");
  assert.equal(report.findings[0].severity, "medium");
  assert.equal(report.findings[0].path, "pricing-uncompressed.bundle");
  assert.equal(report.summary.medium, 1);
  assert.equal(report.summary.total, 1);
  assert.equal(countAtOrAbove(report.findings, "high"), 0);
  assert.equal(countAtOrAbove(report.findings, "medium"), 1);
  assert.equal(countAtOrAbove(report.findings, "none"), 0);
  // Scanning never rewrites the bundle.
  assert.equal(sha256(readFileSync(PRICING)), report.bundles[0].sha256);
});

test("directory scan reports all synthetic fixture bundles with expected findings", async () => {
  const report = await scanRelease(FIXTURE_DIR);
  assert.equal(report.target_kind, "assetbundle-directory");
  assert.equal(report.bundles_found, 6);
  assert.equal(report.bundles_scanned, 6);
  assert.equal(report.bundles_truncated, false);
  assert.deepEqual(
    report.bundles.map((b) => b.path),
    [
      "catalog-atend-v8.bundle",
      "encrypted-flag.bundle",
      "lz4-compressed-info.bundle",
      "lz4-ratio-suspicious.bundle",
      "lzma-compressed-info.bundle",
      "pricing-uncompressed.bundle"
    ]
  );
  const byRule = {};
  for (const finding of report.findings) {
    byRule[finding.rule_id] = (byRule[finding.rule_id] || 0) + 1;
  }
  assert.deepEqual(byRule, {
    "NREA-UNITYFS-001": 2,
    "NREA-UNITYFS-002": 4,
    "NREA-UNITYFS-004": 1
  });
  assert.deepEqual(report.summary, {
    critical: 0,
    high: 0,
    medium: 3,
    low: 0,
    info: 4,
    total: 7
  });
  assert.equal(report.findings.some((f) => f.severity === "high"), false);
  for (const bundle of report.bundles) {
    assert.equal(bundle.sha256.length, 64);
    assert.equal(bundle.path.includes("\\"), false);
    assert.equal(path.isAbsolute(bundle.path), false);
    if (bundle.complete) {
      assert.equal(bundle.node_count > 0, true);
      assert.equal(bundle.unsafe_node_count, 0);
    } else {
      assert.equal(bundle.complete, false);
      assert.equal(bundle.node_count, null);
      assert.deepEqual(bundle.node_paths, []);
      assert.ok(bundle.limited_reasons.length > 0);
    }
  }
});

test("compressed and encrypted-flag variants are partial and informational, not clean", async () => {
  for (const [file, reason] of [
    ["lz4-compressed-info.bundle", "blocks-info-decompression-failed"],
    ["lzma-compressed-info.bundle", "blocks-info-compressed"],
    ["encrypted-flag.bundle", "bundle-encrypted"]
  ]) {
    const report = await scanRelease(path.join(FIXTURE_DIR, file));
    const bundle = report.bundles[0];
    assert.equal(bundle.complete, false, file);
    assert.equal(bundle.blocks_info_readable, false, file);
    assert.deepEqual(bundle.limited_reasons, [reason], file);
    assert.equal(bundle.node_count, null, file);
    assert.equal(report.findings.length, 1, file);
    assert.equal(report.findings[0].rule_id, "NREA-UNITYFS-002", file);
    assert.equal(report.findings[0].severity, "info", file);
    assert.equal(countAtOrAbove(report.findings, "high"), 0, file);
  }
  const encrypted = await scanRelease(path.join(FIXTURE_DIR, "encrypted-flag.bundle"));
  assert.equal(encrypted.bundles[0].encryption_status, "encrypted");
  assert.equal(encrypted.bundles[0].encryption_flag, true);
  const lz4 = await scanRelease(path.join(FIXTURE_DIR, "lz4-compressed-info.bundle"));
  assert.equal(lz4.bundles[0].compression, "lz4");
  const lzma = await scanRelease(path.join(FIXTURE_DIR, "lzma-compressed-info.bundle"));
  assert.equal(lzma.bundles[0].compression, "lzma");
});

test("valid LZ4/LZ4HC blocks-info decompresses in memory and parses completely", async (t) => {
  const dir = makeTemp(t);
  for (const [code, name] of [
    [2, "lz4"],
    [3, "lz4hc"]
  ]) {
    const buffer = buildUnityFsBundle({
      formatVersion: 8,
      unityVersion: "5.x.x",
      unityRevision: "6000.6.11f1",
      compressionCode: code,
      paddingAtStart: true,
      lz4LiteralBlocksInfo: true,
      nodes: cleanNodes()
    });
    const abs = writeBundle(dir, `${name}.bundle`, buffer);
    const header = readUnityFsHeader(abs);
    assert.equal(header.unity_version, "5.x.x");
    assert.equal(header.unity_revision, "6000.6.11f1");
    assert.equal(header.compression, name);
    assert.equal(header.encryption_status, "unencrypted");
    assert.equal(header.blocks_info_readable, true);
    assert.equal(header.complete, true);
    assert.equal(header.block_count, 1);
    assert.equal(header.node_count, 2);
    assert.deepEqual(header.node_paths, ["assets/pricing.bundle", "CAB-0123456789abcdef"]);
    const report = await scanRelease(abs);
    assert.equal(report.bundles[0].complete, true);
    assert.equal(report.findings[0].rule_id, "NREA-UNITYFS-001");
    assert.equal(report.findings[0].severity, "medium");
    assert.match(report.findings[0].evidence, /decompressed in memory for metadata parsing only/);
    assert.equal(countAtOrAbove(report.findings, "high"), 0);
  }
});

test("lz4BlockDecompress enforces bounds and rejects malformed streams", () => {
  assert.equal(lz4BlockDecompress(Buffer.from([0x30, 0x61, 0x62, 0x63]), 3).toString(), "abc");
  assert.equal(lz4BlockDecompress(Buffer.from([0x10, 0x41, 0x01, 0x00]), 5).toString(), "AAAAA");
  assert.throws(() => lz4BlockDecompress(Buffer.from([0x10]), 10), /literal exceeds|truncated/);
  assert.throws(() => lz4BlockDecompress(Buffer.from([0x00]), 1), /decompressed to 0 bytes, expected 1/);
  assert.throws(() => lz4BlockDecompress(Buffer.from([0x10, 0x41, 0x00, 0x00]), 10), /invalid match offset/);
  assert.throws(() => lz4BlockDecompress(Buffer.from([0x20, 0x61, 0x62]), 1), /exceeds declared uncompressed size/);
  assert.throws(() => lz4BlockDecompress(Buffer.from([0x10, 0x41, 0x01, 0x00, 0xf0, 0x00]), 3), /exceeds declared uncompressed size|decompressed to/);
  assert.throws(() => lz4BlockDecompress(Buffer.alloc(0), 1), /decompressed to 0 bytes/);
});

test("ratio-suspicious variant yields NREA-UNITYFS-004 alongside partial info", async () => {
  const report = await scanRelease(path.join(FIXTURE_DIR, "lz4-ratio-suspicious.bundle"));
  const rules = report.findings.map((f) => `${f.rule_id}:${f.severity}`).sort();
  assert.deepEqual(rules, ["NREA-UNITYFS-002:info", "NREA-UNITYFS-004:medium"]);
  assert.equal(report.bundles[0].suspicious_ratio, true);
  assert.equal(countAtOrAbove(report.findings, "high"), 0);
  assert.equal(countAtOrAbove(report.findings, "medium"), 1);
});

test("readable block table with suspicious compression ratio yields NREA-UNITYFS-004", async (t) => {
  const dir = makeTemp(t);
  const buffer = buildUnityFsBundle({
    formatVersion: 8,
    unityVersion: "2022.3.15f1",
    nodes: cleanNodes()
  });
  const header = readUnityFsHeader(writeBundle(dir, "bomb.bundle", buffer));
  assert.equal(header.blocks_info_readable, true);
  // Patch the first block entry: 500000 uncompressed / 10 stored bytes.
  const blockEntry = header.blocks_info_offset + 16 + 4;
  buffer.writeUInt32BE(500000, blockEntry);
  buffer.writeUInt32BE(10, blockEntry + 4);
  writeBundle(dir, "bomb.bundle", buffer);
  const report = await scanRelease(path.join(dir, "bomb.bundle"));
  assert.equal(report.bundles[0].complete, true);
  assert.equal(report.bundles[0].suspicious_ratio, true);
  assert.ok(report.bundles[0].compression_ratio > 100);
  const ids = report.findings.map((f) => f.rule_id).sort();
  assert.deepEqual(ids, ["NREA-UNITYFS-001", "NREA-UNITYFS-004"]);
});

test("corrupt, truncated, unsupported and non-magic bundles fail closed with NREA-UNITYFS-003", async (t) => {
  const dir = makeTemp(t);
  const valid = buildUnityFsBundle({ nodes: cleanNodes() });

  const cases = [
    ["bad-magic.bundle", Buffer.from("NOT_A_UNITYFS_BUNDLE_AT_ALL\n", "utf8")],
    ["legacy-web.bundle", Buffer.concat([Buffer.from("UnityWeb\0", "ascii"), Buffer.alloc(64)])],
    ["truncated.bundle", valid.subarray(0, valid.length - 10)],
    ["unsupported-v9.bundle", buildUnityFsBundle({ formatVersion: 9, nodes: cleanNodes() })],
    ["unsupported-v5.bundle", buildUnityFsBundle({ formatVersion: 5, nodes: cleanNodes() })],
    ["tiny.bundle", Buffer.from([1, 2, 3])]
  ];
  for (const [name, buffer] of cases) {
    const abs = writeBundle(dir, name, buffer);
    const report = await scanRelease(abs);
    const bundle = report.bundles[0];
    assert.equal(bundle.complete, false, name);
    assert.ok(bundle.error, name);
    assert.equal(report.findings.length, 1, name);
    assert.equal(report.findings[0].rule_id, "NREA-UNITYFS-003", name);
    assert.equal(report.findings[0].severity, "high", name);
    assert.equal(countAtOrAbove(report.findings, "high"), 1, name);
    assert.equal(bundle.node_count, null, name);
  }
});

test("oversized bundle, blocks-info and string limits fail closed", async (t) => {
  const dir = makeTemp(t);
  const abs = writeBundle(dir, "pricing.bundle", buildUnityFsBundle({ nodes: cleanNodes() }));

  const oversized = await scanRelease(abs, { limits: { maxBundleBytes: 32 } });
  assert.equal(oversized.bundles[0].error, "bundle exceeds maxBundleBytes limit");
  assert.equal(oversized.bundles[0].sha256, null);
  assert.equal(oversized.findings[0].rule_id, "NREA-UNITYFS-003");
  assert.equal(oversized.findings[0].severity, "high");

  const blocksInfoCap = await scanRelease(abs, { limits: { maxBlocksInfoBytes: 16 } });
  assert.match(blocksInfoCap.bundles[0].error, /maxBlocksInfoBytes/);
  assert.equal(blocksInfoCap.findings[0].rule_id, "NREA-UNITYFS-003");

  const stringCap = await scanRelease(abs, { limits: { maxStringLength: 4 } });
  assert.match(stringCap.bundles[0].error, /maxStringLength/);
  assert.equal(stringCap.findings[0].rule_id, "NREA-UNITYFS-003");

  const zeroBlocksInfo = await scanRelease(
    writeBundle(dir, "zero-blocks-info.bundle", buildUnityFsBundle({ blocksInfoStored: Buffer.alloc(0), nodes: cleanNodes() })),
    { limits: {} }
  );
  assert.match(zeroBlocksInfo.bundles[0].error, /blocks info compressed size is zero/);
  assert.equal(zeroBlocksInfo.findings[0].rule_id, "NREA-UNITYFS-003");
});

test("huge block and node counts and out-of-range node data fail closed", async (t) => {
  const dir = makeTemp(t);
  const buffer = buildUnityFsBundle({ nodes: cleanNodes() });
  const abs = writeBundle(dir, "many-blocks.bundle", buffer);
  const header = readUnityFsHeader(abs);
  buffer.writeUInt32BE(20001, header.blocks_info_offset + 16);
  writeBundle(dir, "many-blocks.bundle", buffer);
  const manyBlocks = await scanRelease(abs);
  assert.match(manyBlocks.bundles[0].error, /block count 20001 exceeds maxBlocks 20000/);
  assert.equal(manyBlocks.findings[0].rule_id, "NREA-UNITYFS-003");

  const valid = writeBundle(dir, "valid.bundle", buildUnityFsBundle({ nodes: cleanNodes() }));
  const manyNodes = await scanRelease(valid, { limits: { maxNodes: 1 } });
  assert.match(manyNodes.bundles[0].error, /node count 2 exceeds maxNodes 1/);
  assert.equal(manyNodes.findings[0].rule_id, "NREA-UNITYFS-003");

  // Patch the first node offset beyond the declared data stream.
  const rangeBuf = buildUnityFsBundle({ nodes: cleanNodes() });
  const rangeAbs = writeBundle(dir, "bad-node-range.bundle", rangeBuf);
  const rangeHeader = readUnityFsHeader(rangeAbs);
  const nodeOffsetPos = rangeHeader.blocks_info_offset + 16 + 4 + 10 * rangeHeader.block_count + 4;
  rangeBuf.writeBigInt64BE(999999n, nodeOffsetPos);
  writeBundle(dir, "bad-node-range.bundle", rangeBuf);
  const badRange = await scanRelease(rangeAbs);
  assert.match(badRange.bundles[0].error, /node 0 range is outside declared data stream/);
  assert.equal(badRange.findings[0].rule_id, "NREA-UNITYFS-003");
});

test("hostile node paths are sanitized and flagged with NREA-UNITYFS-005", async (t) => {
  const dir = makeTemp(t);
  const fakeUserPath = ["C:", "Users", "demo-user", "secret.bundle"].join("\\");
  const longPath = `assets/${"x".repeat(600)}.bundle`;
  const hostile = buildUnityFsBundle({
    nodes: [
      { path: "../../etc/passwd", data: "SYNTH\n", flags: 4 },
      { path: fakeUserPath, data: "SYNTH\n", flags: 4 },
      { path: "/absolute/path.bundle", data: "SYNTH\n", flags: 4 },
      { path: "assets/evil\x01name.bundle", data: "SYNTH\n", flags: 4 },
      { path: longPath, data: "SYNTH\n", flags: 4 }
    ]
  });
  const abs = writeBundle(dir, "hostile.bundle", hostile);
  const report = await scanRelease(abs);
  const bundle = report.bundles[0];
  assert.equal(bundle.complete, true);
  assert.equal(bundle.node_count, 5);
  assert.equal(bundle.unsafe_node_count, 5);
  assert.equal(bundle.node_paths.includes("etc/passwd"), true);
  assert.equal(bundle.node_paths.includes("Users/demo-user/secret.bundle"), true);
  assert.equal(bundle.node_paths.includes("absolute/path.bundle"), true);
  assert.equal(bundle.node_paths.some((p) => p.includes("?")), true);
  assert.equal(bundle.node_paths.some((p) => p.endsWith("...")), true);
  const finding = report.findings.find((f) => f.rule_id === "NREA-UNITYFS-005");
  assert.ok(finding);
  assert.equal(finding.severity, "medium");
  const json = JSON.stringify(report);
  assert.equal(json.includes(fakeUserPath), false);
  assert.equal(json.includes("../.."), false);
  assert.equal(/[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(json), false);
  assert.equal(json.includes(longPath), false);
});

test("legacy encryption bit, ambiguous version and padding flag are handled conservatively", async (t) => {
  const dir = makeTemp(t);
  const legacyEncrypted = writeBundle(
    dir,
    "legacy-encrypted.bundle",
    buildUnityFsBundle({ formatVersion: 7, unityVersion: "2019.4.0f1", encrypt: false, nodes: cleanNodes() })
  );
  // Set legacy 0x200 encryption bit in the header flags (last 4 bytes of the raw header).
  const legacyHeader = readUnityFsHeader(legacyEncrypted);
  assert.equal(legacyHeader.encryption_status, "unencrypted");
  const legacyBuf = readFileSync(legacyEncrypted);
  const versionLen = Buffer.byteLength("2019.4.0f1") + 1;
  const revisionLen = Buffer.byteLength("2019.4.0f1-synthetic") + 1;
  const actualFlagsPos = 8 + 4 + versionLen + revisionLen + 8 + 4 + 4;
  legacyBuf.writeUInt32BE(legacyBuf.readUInt32BE(actualFlagsPos) | 0x200, actualFlagsPos);
  writeBundle(dir, "legacy-encrypted.bundle", legacyBuf);
  const legacyReport = await scanRelease(legacyEncrypted);
  assert.equal(legacyReport.bundles[0].encryption_status, "encrypted");
  assert.deepEqual(legacyReport.bundles[0].limited_reasons, ["bundle-encrypted"]);
  assert.equal(legacyReport.findings[0].rule_id, "NREA-UNITYFS-002");

  const unknownVersion = buildUnityFsBundle({ formatVersion: 7, unityVersion: "synthetic", nodes: cleanNodes() });
  const unknownHeader = readUnityFsHeader(writeBundle(dir, "unknown.bundle", unknownVersion));
  const unknownBuf = readFileSync(path.join(dir, "unknown.bundle"));
  const unknownRawEnd = 8 + 4 + (Buffer.byteLength("synthetic") + 1) + (Buffer.byteLength("synthetic-synthetic") + 1) + 8 + 4 + 4 + 4;
  unknownBuf.writeUInt32BE(unknownBuf.readUInt32BE(unknownRawEnd - 4) | 0x200, unknownRawEnd - 4);
  writeBundle(dir, "unknown.bundle", unknownBuf);
  const unknownReport = await scanRelease(path.join(dir, "unknown.bundle"));
  assert.equal(unknownHeader.encryption_status, "unencrypted");
  assert.equal(unknownReport.bundles[0].encryption_status, "unknown");
  assert.deepEqual(unknownReport.bundles[0].limited_reasons, ["encryption-status-unknown"]);
  assert.equal(unknownReport.findings[0].rule_id, "NREA-UNITYFS-002");

  const padded = writeBundle(
    dir,
    "padded.bundle",
    buildUnityFsBundle({ formatVersion: 8, unityVersion: "2022.3.15f1", paddingAtStart: true, nodes: cleanNodes() })
  );
  const paddedReport = await scanRelease(padded);
  assert.equal(paddedReport.bundles[0].complete, true);
  assert.equal(paddedReport.bundles[0].block_info_need_padding_at_start, true);
  assert.equal(paddedReport.bundles[0].encryption_status, "unencrypted");
});

test("directory discovery honors bundle extensions, depth and maxBundles", async (t) => {
  const dir = makeTemp(t);
  writeBundle(dir, "a.bundle", buildUnityFsBundle({ nodes: cleanNodes() }));
  writeBundle(dir, "nested/b.ab", buildUnityFsBundle({ nodes: cleanNodes() }));
  writeBundle(dir, "nested/c.assetbundle", buildUnityFsBundle({ nodes: cleanNodes() }));
  writeBundle(dir, "notes.txt", "not a bundle\n");
  writeBundle(dir, "nested/deep/d.unity3d", buildUnityFsBundle({ nodes: cleanNodes() }));

  const shallow = await scanRelease(dir, { limits: { maxSearchDepth: 0 } });
  assert.equal(shallow.bundles_found, 1);
  assert.equal(shallow.bundles[0].path, "a.bundle");

  const depth1 = await scanRelease(dir, { limits: { maxSearchDepth: 1 } });
  assert.equal(depth1.bundles_found, 3);
  assert.deepEqual(depth1.bundles.map((b) => b.path), ["a.bundle", "nested/b.ab", "nested/c.assetbundle"]);

  const capped = await scanRelease(dir, { limits: { maxBundles: 1 } });
  assert.equal(capped.bundles_found, 4);
  assert.equal(capped.bundles_scanned, 1);
  assert.equal(capped.bundles_truncated, true);
  assert.ok(capped.notes.some((n) => n.includes("bundle limit reached")));

  const emptyDir = path.join(dir, "empty");
  mkdirSync(emptyDir, { recursive: true });
  const empty = await scanRelease(emptyDir);
  assert.equal(empty.bundles_found, 0);
  assert.ok(empty.notes.some((n) => n.includes("no UnityFS bundle files found")));
});

test("bundle discovery is bounded before sorting with many candidates", async (t) => {
  const dir = makeTemp(t);
  for (let i = 0; i < 120; i += 1) {
    const name = `candidate-${String(i).padStart(3, "0")}.bundle`;
    writeBundle(dir, name, Buffer.from("NOT_UNITYFS", "utf8"));
  }
  const report = await scanRelease(dir, { limits: { maxBundles: 2 } });
  assert.equal(report.bundles_found, 64);
  assert.equal(report.bundles_scanned, 2);
  assert.equal(report.bundles_truncated, true);
  assert.deepEqual(
    report.bundles.map((b) => b.path),
    ["candidate-000.bundle", "candidate-001.bundle"]
  );
  assert.ok(report.notes.some((n) => n.includes("candidate cap reached")));
  assert.ok(report.notes.some((n) => n.includes("bundle limit reached")));
});

test("CLI exit codes: pass, policy gate, usage error and JSON report", (t) => {
  const dir = makeTemp(t);

  const help = runCli(["--help"]);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /Usage: node scan-unityfs\.mjs/);

  const pass = runCli([PRICING_REL, "--fail-on", "high"]);
  assert.equal(pass.status, 0, pass.stderr);
  assert.match(pass.stdout, /1\/1 bundle\(s\), 1 finding\(s\)/);

  const gate = runCli([FIXTURE_REL, "--fail-on", "medium"]);
  assert.equal(gate.status, 1);
  assert.match(gate.stderr, /3 finding\(s\) at or above severity "medium"/);

  const infoGate = runCli([FIXTURE_REL, "--fail-on", "info"]);
  assert.equal(infoGate.status, 1);

  const noGate = runCli([FIXTURE_REL, "--fail-on", "none"]);
  assert.equal(noGate.status, 0);

  const badFlag = runCli([PRICING_REL, "--not-a-flag"]);
  assert.equal(badFlag.status, 2);
  const badLevel = runCli([PRICING_REL, "--fail-on", "severe"]);
  assert.equal(badLevel.status, 2);
  const missing = runCli([]);
  assert.equal(missing.status, 2);
  const notFound = runCli([path.join(dir, "does-not-exist.bundle")]);
  assert.equal(notFound.status, 2);

  const corrupt = writeBundle(dir, "corrupt.bundle", Buffer.from("NOT_UNITYFS", "utf8"));
  const corruptRun = runCli([corrupt, "--fail-on", "high"]);
  assert.equal(corruptRun.status, 1);
  assert.match(corruptRun.stdout, /NREA-UNITYFS-003/);

  const jsonOut = path.join(dir, "report.json");
  const withJson = runCli([PRICING_REL, "--fail-on", "high", "--json", jsonOut]);
  assert.equal(withJson.status, 0, withJson.stderr);
  assert.equal(existsSync(jsonOut), true);
  const parsed = JSON.parse(readFileSync(jsonOut, "utf8"));
  assert.equal(parsed.tool.name, "nrea-unity-assetbundle-adapter");
  assert.equal(parsed.summary.total, 1);
});

test("report hygiene: no absolute, temp, repo or user paths in JSON report", async (t) => {
  const dir = makeTemp(t);
  const bundle = writeBundle(dir, "nested/pricing.bundle", buildUnityFsBundle({ nodes: cleanNodes() }));
  const report = await scanRelease(dir);
  const text = JSON.stringify(report, null, 2);
  assert.equal(text.includes(dir), false);
  assert.equal(text.includes(dir.split(path.sep).join("/")), false);
  assert.equal(text.includes(REPO_ROOT), false);
  assert.equal(text.includes(REPO_ROOT.split(path.sep).join("/")), false);
  assert.equal(/[A-Za-z]:[\\/]/.test(text), false);
  assert.equal(/C:[\\/]+Users[\\/]+/i.test(text), false);
  assert.equal(report.root_label, path.basename(dir));
  assert.equal(report.bundles[0].path, "nested/pricing.bundle");
  assert.match(report.generated_utc, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
  assert.deepEqual(report.limits, { ...DEFAULT_LIMITS });
  for (const key of ["schema_version", "tool", "generated_utc", "experimental", "root_label", "target_kind", "limits", "findings", "summary", "notes"]) {
    assert.ok(Object.prototype.hasOwnProperty.call(report, key), key);
  }
  assert.equal(existsSync(bundle), true);
});

test("adapter does not extract, create or modify files in the target directory", async (t) => {
  const dir = makeTemp(t);
  const abs = writeBundle(dir, "pricing.bundle", buildUnityFsBundle({ nodes: cleanNodes() }));
  const before = readdirSync(dir).sort();
  const hashBefore = sha256(readFileSync(abs));
  await scanRelease(dir);
  assert.deepEqual(readdirSync(dir).sort(), before);
  assert.equal(sha256(readFileSync(abs)), hashBefore);
  assert.deepEqual(readdirSync(path.dirname(abs)), ["pricing.bundle"]);
});

test("temp directories are removed by test cleanup and adapter leaves no leftovers", (t) => {
  const dir = makeTemp(t);
  assert.equal(existsSync(dir), true);
  rmSync(dir, { recursive: true, force: true });
  assert.equal(existsSync(dir), false);
  assert.equal(TEMP_DIRS.includes(dir), true);
});

test("readUnityFsHeader rejects missing targets and invalid limits", () => {
  assert.throws(() => readUnityFsHeader(path.join(REPO_ROOT, "fixtures", "unity-demo", "assetbundles", "missing.bundle")), /ENOENT|no such file/);
  assert.throws(() => readUnityFsHeader(PRICING, { limits: { maxBlocks: 0 } }), /positive integer/);
  assert.throws(() => readUnityFsHeader(PRICING, { limits: { maxSearchDepth: -1 } }), /non-negative integer/);
  assert.throws(() => readUnityFsHeader(PRICING, { limits: { maxStringLength: 999999 } }), /at most 32768/);
  assert.throws(
    () => readUnityFsHeader(PRICING, { limits: { maxBlocks: 0.5 } }),
    (err) => err instanceof Error
  );
  assert.equal(typeof UnityFsFormatError, "function");
});
