// Verifies the committed synthetic UnityFS AssetBundle fixture:
// - every committed *.bundle matches a deterministic rebuild byte-for-byte
// - magic/header fields parse as valid UnityFS (format 6-8)
// - uncompressed bundles expose only clean relative synthetic node paths
// - compressed/encrypted-flag variants are reported as partial/uninspected
// - no local absolute paths or real assets are embedded
//
// Usage (from repo root): node --test fixtures/unity-demo/assetbundles/test-fixture.mjs

import "./real-build-receipts.mjs";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  FIXTURES,
  UNITYFS_MAGIC,
  buildFixtureBuffers,
  buildUnityFsBundle
} from "./build-bundles.mjs";
import { readUnityFsHeader } from "../../../integrations/unity/scan-unityfs.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));

function sha256(buffer) {
  return createHash("sha256").update(buffer).digest("hex");
}

function fixturePath(file) {
  return path.join(HERE, file);
}

test("all committed synthetic bundles exist and match a deterministic rebuild", () => {
  const built = buildFixtureBuffers();
  assert.equal(built.length, FIXTURES.length);
  assert.ok(FIXTURES.length >= 6);
  for (const item of built) {
    const abs = fixturePath(item.file);
    assert.equal(existsSync(abs), true, `${item.file} is missing; run build-bundles.mjs`);
    const committed = readFileSync(abs);
    assert.deepEqual(committed, item.buffer, `${item.file} differs from deterministic rebuild`);
    assert.deepEqual(buildUnityFsBundle(FIXTURES.find((f) => f.file === item.file).options), item.buffer);
    assert.equal(committed.subarray(0, 8).equals(UNITYFS_MAGIC), true, `${item.file} magic`);
  }
});

test("uncompressed pricing bundle parses completely with clean synthetic node paths", () => {
  const parsed = readUnityFsHeader(fixturePath("pricing-uncompressed.bundle"));
  assert.equal(parsed.signature, "UnityFS");
  assert.equal(parsed.format_version, 7);
  assert.equal(parsed.unity_version, "2022.3.15f1");
  assert.equal(parsed.unity_revision, "2022.3.15f1-synthetic");
  assert.equal(parsed.compression, "none");
  assert.equal(parsed.encryption_status, "unencrypted");
  assert.equal(parsed.blocks_info_readable, true);
  assert.equal(parsed.complete, true);
  assert.equal(parsed.block_count, 1);
  assert.equal(parsed.node_count, 3);
  assert.deepEqual(parsed.node_paths, [
    "assets/pricing.bundle",
    "CAB-3f9a1c7d2e8b4a60",
    "assets/pricing.resS"
  ]);
  assert.equal(parsed.unsafe_node_count, 0);
  assert.equal(parsed.trailing_bytes, 0);
  assert.equal(parsed.declared_bundle_size, readFileSync(fixturePath("pricing-uncompressed.bundle")).length);
});

test("format 8 at-end bundle parses completely across multiple blocks", () => {
  const parsed = readUnityFsHeader(fixturePath("catalog-atend-v8.bundle"));
  assert.equal(parsed.format_version, 8);
  assert.equal(parsed.unity_version, "6000.0.23f1");
  assert.equal(parsed.blocks_info_at_end, true);
  assert.equal(parsed.complete, true);
  assert.ok(parsed.block_count > 1, "fixture should split data across multiple blocks");
  assert.equal(parsed.node_count, 2);
  assert.deepEqual(parsed.node_paths, ["assets/catalog.bundle", "CAB-7c2e5b1a9d3f4068"]);
  assert.equal(parsed.unsafe_node_count, 0);
});

test("synthetic LZ4-placeholder and LZMA variants are partial/uninspected, not clean", () => {
  const lz4 = readUnityFsHeader(fixturePath("lz4-compressed-info.bundle"));
  assert.equal(lz4.compression, "lz4");
  assert.equal(lz4.blocks_info_readable, false);
  assert.equal(lz4.complete, false);
  assert.deepEqual(lz4.limited_reasons, ["blocks-info-decompression-failed"]);
  assert.equal(lz4.node_count, null);
  assert.deepEqual(lz4.node_paths, []);

  const lzma = readUnityFsHeader(fixturePath("lzma-compressed-info.bundle"));
  assert.equal(lzma.compression, "lzma");
  assert.equal(lzma.format_version, 7);
  assert.equal(lzma.blocks_info_readable, false);
  assert.deepEqual(lzma.limited_reasons, ["blocks-info-compressed"]);
});

test("encrypted-flag variant reports encrypted status without parsing directory", () => {
  const parsed = readUnityFsHeader(fixturePath("encrypted-flag.bundle"));
  assert.equal(parsed.encryption_status, "encrypted");
  assert.equal(parsed.encryption_flag, true);
  assert.equal(parsed.blocks_info_readable, false);
  assert.deepEqual(parsed.limited_reasons, ["bundle-encrypted"]);
});

test("ratio-suspicious variant is flagged by the header heuristic", () => {
  const parsed = readUnityFsHeader(fixturePath("lz4-ratio-suspicious.bundle"));
  assert.equal(parsed.compression, "lz4");
  assert.equal(parsed.blocks_info_readable, false);
  assert.equal(parsed.suspicious_ratio, true);
  assert.ok(parsed.blocks_info_ratio > 1000);
  assert.equal(parsed.compressed_blocks_info_size, 16);
  assert.equal(parsed.uncompressed_blocks_info_size, 10 * 1024 * 1024);
});

test("committed fixture bytes contain only synthetic markers and no local paths", () => {
  for (const item of buildFixtureBuffers()) {
    const text = item.buffer.toString("latin1");
    assert.equal(/[A-Za-z]:[\\/]/.test(text), false, `${item.file} contains a drive path`);
    assert.equal(/Users[\\/]/.test(text), false, `${item.file} contains a user path`);
    assert.equal(text.includes("SYNTHETIC"), true, `${item.file} should contain synthetic markers`);
    const digest = sha256(item.buffer);
    assert.equal(digest.length, 64);
  }
});
