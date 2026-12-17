import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const root = new URL("../../../benchmarks/raw/unity-assetbundle-real/", import.meta.url);
const variants = [
  ["default", "None", "lzma"],
  ["lz4", "ChunkBasedCompression", "lz4hc"],
  ["uncompressed", "UncompressedAssetBundle", "none"]
];

function read(name) {
  return JSON.parse(readFileSync(new URL(`${name}.json`, root), "utf8"));
}

function receipts() {
  return {
    build: read("build-summary"),
    summary: read("summary"),
    directory: read("adapter-real-dir-scan"),
    singles: Object.fromEntries(variants.map(([key]) => [key, read(`adapter-real-single-${key}-scan`)]))
  };
}

function checkScan(report, expected, kind) {
  assert.equal(report.target_kind, kind);
  assert.equal(report.bundles_found, expected.length);
  assert.equal(report.bundles_scanned, expected.length);
  assert.equal(report.bundles_truncated, false);
  assert.deepEqual(report.bundles.map(item => item.path).sort(), expected);
  assert.deepEqual(report.findings.map(item => item.path).sort(), expected);
  for (const finding of report.findings) {
    assert.equal(finding.rule_id, "NREA-UNITYFS-001");
    assert.equal(finding.severity, "medium");
  }
  assert.deepEqual(report.summary, {
    critical: 0, high: 0, medium: expected.length, low: 0, info: 0, total: expected.length
  });
}

function checkReceipts({ build, summary, directory, singles }) {
  assert.equal(build.buildResultOk, true);
  assert.equal(build.unityExitCode, 0);
  assert.equal(build.targetPlatform, "StandaloneWindows64");
  assert.equal(build.bundledAsset, "Assets/Scenes/Demo.unity");
  assert.deepEqual(summary.build, build);
  assert.equal(summary.status, "real-build-validated-complete-metadata");
  assert.deepEqual(summary.adapter_limits, directory.limits);
  assert.deepEqual(summary.adapter_real_dir_scan.summary, directory.summary);
  assert.equal(summary.adapter_real_dir_scan.complete_bundles, variants.length);
  assert.equal(summary.adapter_real_dir_scan.partial_bundles, 0);
  const files = variants.map(([key]) => `nrea-demo-${key}.bundle`).sort();
  for (const list of [build.variants, build.bundles]) {
    assert.deepEqual(list.map(item => item.file).sort(), files);
  }
  assert.deepEqual(summary.real_bundles.map(item => item.path).sort(), files);
  checkScan(directory, files, "assetbundle-directory");

  for (const [key, option, codec] of variants) {
    const file = `nrea-demo-${key}.bundle`;
    const built = build.bundles.find(item => item.file === file);
    assert.equal(build.variants.find(item => item.file === file).buildOptions, option);
    const single = singles[key];
    checkScan(single, [file], "assetbundle-file");
    assert.deepEqual(single.tool, directory.tool);
    assert.deepEqual(single.limits, directory.limits);
    assert.deepEqual(single.findings[0], directory.findings.find(item => item.path === file));
    const record = directory.bundles.find(item => item.path === file);
    assert.deepEqual(single.bundles[0], record, `single/directory mismatch: ${file}`);
    assert.match(built.sha256, /^[0-9a-f]{64}$/);
    assert.equal(record.sha256, built.sha256, `build digest: ${file}`);
    assert.equal(record.bytes, built.bytes);
    assert.equal(record.declared_bundle_size, built.bytes);
    assert.equal(record.unity_revision, build.unityVersion);
    assert.equal(record.signature, "UnityFS");
    assert.equal(record.complete, true);
    assert.deepEqual(record.limited_reasons, []);
    assert.equal(record.node_paths_truncated, false);
    assert.equal(record.node_count, record.node_paths.length);
    assert.equal(record.compression, "lz4hc", `blocks-info codec: ${file}`);
    assert.ok(record.block_count > 0);
    assert.deepEqual(record.block_compression_counts, { [codec]: record.block_count }, `data codec: ${file}`);
    assert.equal(record.data_area_start + record.blocks_total_compressed, built.bytes);
    const combined = summary.real_bundles.find(item => item.path === file);
    const individual = summary[`adapter_real_single_${key}`];
    for (const field of ["path", "sha256", "bytes", "unity_revision", "complete", "compression",
      "block_count", "block_compression_counts", "node_count", "node_paths"]) {
      assert.deepEqual(combined[field], record[field], `directory summary: ${file} ${field}`);
      assert.deepEqual(individual[field], record[field], `single summary: ${file} ${field}`);
    }
    assert.deepEqual(individual.summary, single.summary);
  }
}

test("real Unity receipts agree across the build, directory, individual scans and summary", () => {
  checkReceipts(receipts());
});

test("a duplicate directory entry cannot stand in for another variant", () => {
  const data = receipts();
  data.directory.bundles[1] = data.directory.bundles[0];
  assert.throws(() => checkReceipts(data), assert.AssertionError);
});

test("a stale single scan cannot borrow the directory digest", () => {
  const data = receipts();
  data.singles.default.bundles[0].node_count += 1;
  assert.throws(() => checkReceipts(data), /single\/directory mismatch/);
});

test("the common blocks-info codec is not the data codec", () => {
  const data = receipts();
  const single = data.singles.uncompressed.bundles[0];
  const combined = data.directory.bundles.find(item => item.path === single.path);
  single.block_compression_counts = combined.block_compression_counts = { lz4hc: single.block_count };
  assert.throws(() => checkReceipts(data), /data codec/);
});

test("a changed build digest fails even when copied to the summary", () => {
  const data = receipts();
  data.build.bundles[0].sha256 = "0".repeat(64);
  data.summary.build = data.build;
  assert.throws(() => checkReceipts(data), /build digest/);
});

test("a summary cannot attribute other scene nodes to a real scan", () => {
  const data = receipts();
  data.summary.adapter_real_single_lz4.node_paths = ["OtherScene"];
  assert.throws(() => checkReceipts(data), /single summary/);
});
