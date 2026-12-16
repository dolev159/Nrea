#!/usr/bin/env node
// Deterministic synthetic UnityFS AssetBundle fixture builder for NREA.
//
// Creates small first-party synthetic UnityFS containers (no real Unity assets,
// no secrets) used by integrations/unity/scan-unityfs.mjs tests and the
// scripts/unity-assetbundle-e2e.ps1 evidence run. The uncompressed bundles
// contain a valid big-endian UnityFS header, blocks-info table and directory
// node list with synthetic placeholder data. The LZ4/LZMA-flagged, encrypted
// flag and ratio-suspicious variants are header/metadata variants only: their
// blocks-info payloads are synthetic placeholders and are NOT real LZ4/LZMA
// streams or real encryption.
//
// Usage (from repo root): node fixtures/unity-demo/assetbundles/build-bundles.mjs
// The build is deterministic (no timestamps, randomness or absolute paths).

import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));

export const UNITYFS_MAGIC = Buffer.from("UnityFS\0", "ascii");

function u16(value) {
  const b = Buffer.alloc(2);
  b.writeUInt16BE(value & 0xffff, 0);
  return b;
}

function u32(value) {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(value >>> 0, 0);
  return b;
}

function i64(value) {
  const b = Buffer.alloc(8);
  b.writeBigInt64BE(BigInt(value), 0);
  return b;
}

function cstr(value) {
  return Buffer.concat([Buffer.from(String(value), "utf8"), Buffer.from([0])]);
}

function padTo16(buffer) {
  const remainder = buffer.length % 16;
  if (remainder === 0) return buffer;
  return Buffer.concat([buffer, Buffer.alloc(16 - remainder, 0)]);
}

function parseVersionTuple(raw) {
  const match = /^(\d+)\.(\d+)(?:\.(\d+))?/.exec(String(raw));
  if (!match) return null;
  return [Number(match[1]), Number(match[2]), Number(match[3] ?? 0)];
}

function versionAtLeast(a, b) {
  if (!a) return false;
  for (let i = 0; i < 3; i += 1) {
    if ((a[i] ?? 0) !== (b[i] ?? 0)) return (a[i] ?? 0) > (b[i] ?? 0);
  }
  return true;
}

function lz4LiteralOnly(data) {
  // Valid LZ4 block containing one literal-only sequence (no matches).
  const parts = [];
  if (data.length < 15) {
    parts.push(Buffer.from([data.length << 4]));
  } else {
    let remaining = data.length - 15;
    const ext = [0xf0];
    while (remaining >= 255) {
      ext.push(255);
      remaining -= 255;
    }
    ext.push(remaining);
    parts.push(Buffer.from(ext));
  }
  parts.push(data);
  return Buffer.concat(parts);
}

function buildBlocksInfo(blocks, nodes) {
  const parts = [Buffer.alloc(16, 0), u32(blocks.length)];
  for (const block of blocks) {
    parts.push(u32(block.uncompressedSize), u32(block.compressedSize), u16(block.flags));
  }
  parts.push(u32(nodes.length));
  for (const node of nodes) {
    parts.push(i64(node.offset), i64(node.size), u32(node.flags), cstr(node.path));
  }
  return Buffer.concat(parts);
}

// Build a synthetic UnityFS buffer. Nodes are laid out sequentially in the
// virtual data stream; the stream is split into stored blocks of blockSize.
export function buildUnityFsBundle(options = {}) {
  const formatVersion = options.formatVersion ?? 8;
  const unityVersion = options.unityVersion ?? "2022.3.15f1";
  const unityRevision = options.unityRevision ?? `${unityVersion}-synthetic`;
  const compressionCode = options.compressionCode ?? 0;
  const blocksInfoAtEnd = options.blocksInfoAtEnd ?? false;
  const encrypt = options.encrypt ?? false;
  const blockSize = options.blockSize ?? 65536;
  const blockFlags = options.blockFlags ?? 0;
  const paddingAtStart = options.paddingAtStart ?? false;

  const nodeInputs = options.nodes ?? [];
  const dataParts = [];
  const nodes = [];
  let offset = 0;
  for (const node of nodeInputs) {
    const data = Buffer.isBuffer(node.data) ? node.data : Buffer.from(String(node.data ?? ""), "utf8");
    nodes.push({ offset, size: data.length, flags: node.flags ?? 4, path: node.path });
    dataParts.push(data);
    offset += data.length;
  }
  const dataStream = Buffer.concat(dataParts);

  const blocks = [];
  if (dataStream.length === 0 && options.allowEmptyBlocks) {
    // no data blocks
  } else {
    const size = Math.max(1, blockSize);
    for (let start = 0; start < dataStream.length; start += size) {
      const chunk = dataStream.subarray(start, Math.min(dataStream.length, start + size));
      blocks.push({
        uncompressedSize: chunk.length,
        compressedSize: chunk.length,
        flags: blockFlags
      });
    }
  }
  const blocksInfoReal = buildBlocksInfo(blocks, nodes);
  let storedBlocksInfo;
  if (options.blocksInfoStored) {
    storedBlocksInfo = Buffer.from(options.blocksInfoStored);
  } else if (options.lz4LiteralBlocksInfo) {
    if (compressionCode !== 2 && compressionCode !== 3) {
      throw new Error("lz4LiteralBlocksInfo requires compressionCode 2 or 3");
    }
    storedBlocksInfo = lz4LiteralOnly(blocksInfoReal);
  } else if (compressionCode !== 0 || encrypt) {
    storedBlocksInfo = Buffer.from(
      `SYNTHETIC_UNITYFS_BLOCKS_INFO_PLACEHOLDER_${encrypt ? "ENCRYPTED" : `COMPRESSION_${compressionCode}`}`,
      "utf8"
    );
  } else {
    storedBlocksInfo = blocksInfoReal;
  }
  const uncompressedBlocksInfoSize = options.uncompressedBlocksInfoSize ?? blocksInfoReal.length;
  const compressedBlocksInfoSize = storedBlocksInfo.length;

  let flags = (compressionCode & 0x3f) | 0x40;
  if (blocksInfoAtEnd) flags |= 0x80;
  if (paddingAtStart) flags |= 0x200;
  if (encrypt) flags |= 0x400;

  const versionBytes = cstr(unityVersion);
  const revisionBytes = cstr(unityRevision);
  const headerPrefix = Buffer.concat([
    UNITYFS_MAGIC,
    u32(formatVersion),
    versionBytes,
    revisionBytes
  ]);
  const sizeOffset = headerPrefix.length;
  const headerFields = Buffer.concat([
    i64(0),
    u32(compressedBlocksInfoSize),
    u32(uncompressedBlocksInfoSize),
    u32(flags)
  ]);
  const rawHeader = Buffer.concat([headerPrefix, headerFields]);
  const versionTuple = parseVersionTuple(unityVersion);
  const aligned = formatVersion >= 7 || versionAtLeast(versionTuple, [2019, 4, 15]);
  const header = aligned ? padTo16(rawHeader) : rawHeader;

  let body;
  if (blocksInfoAtEnd) {
    body = Buffer.concat([dataStream, storedBlocksInfo]);
  } else {
    const front = Buffer.concat([storedBlocksInfo]);
    const paddedFront = paddingAtStart ? padTo16(Buffer.concat([header, front])).subarray(header.length) : front;
    body = Buffer.concat([paddedFront, dataStream]);
  }
  const bundle = Buffer.concat([header, body]);
  bundle.writeBigInt64BE(BigInt(bundle.length), sizeOffset);
  return bundle;
}

const DATA_PLACEHOLDER = (name) => `SYNTHETIC_UNITYFS_${name}_PLACEHOLDER\n`;

export const FIXTURES = Object.freeze([
  {
    file: "pricing-uncompressed.bundle",
    description: "Format 7 uncompressed front blocks-info with three synthetic nodes.",
    options: {
      formatVersion: 7,
      unityVersion: "2022.3.15f1",
      unityRevision: "2022.3.15f1-synthetic",
      compressionCode: 0,
      blocksInfoAtEnd: false,
      nodes: [
        { path: "assets/pricing.bundle", data: DATA_PLACEHOLDER("PRICING_TABLE"), flags: 4 },
        { path: "CAB-3f9a1c7d2e8b4a60", data: DATA_PLACEHOLDER("SERIALIZED_FILE"), flags: 4 },
        { path: "assets/pricing.resS", data: DATA_PLACEHOLDER("RESOURCE_STREAM"), flags: 0 }
      ]
    }
  },
  {
    file: "catalog-atend-v8.bundle",
    description: "Format 8 uncompressed at-end blocks-info with two nodes split across multiple blocks.",
    options: {
      formatVersion: 8,
      unityVersion: "6000.0.23f1",
      unityRevision: "6000.0.23f1-synthetic",
      compressionCode: 0,
      blocksInfoAtEnd: true,
      blockSize: 32,
      nodes: [
        { path: "assets/catalog.bundle", data: DATA_PLACEHOLDER("CATALOG_MAIN_DATA"), flags: 4 },
        { path: "CAB-7c2e5b1a9d3f4068", data: DATA_PLACEHOLDER("CATALOG_SERIALIZED"), flags: 4 }
      ]
    }
  },
  {
    file: "lz4-compressed-info.bundle",
    description: "Format 8 LZ4-flagged compressed blocks-info placeholder (not a real LZ4 stream).",
    options: {
      formatVersion: 8,
      unityVersion: "2022.3.15f1",
      unityRevision: "2022.3.15f1-synthetic",
      compressionCode: 2,
      blocksInfoAtEnd: true,
      blockFlags: 2,
      nodes: [
        { path: "assets/hotfix.bundle", data: DATA_PLACEHOLDER("LZ4_HOTFIX"), flags: 4 },
        { path: "CAB-9d4b2a6c1e8f7053", data: DATA_PLACEHOLDER("LZ4_CAB"), flags: 4 }
      ]
    }
  },
  {
    file: "lzma-compressed-info.bundle",
    description: "Format 7 LZMA-flagged compressed blocks-info placeholder (not a real LZMA stream).",
    options: {
      formatVersion: 7,
      unityVersion: "2021.3.15f1",
      unityRevision: "2021.3.15f1-synthetic",
      compressionCode: 1,
      blocksInfoAtEnd: true,
      blockFlags: 1,
      nodes: [
        { path: "assets/legacy.bundle", data: DATA_PLACEHOLDER("LZMA_LEGACY"), flags: 4 }
      ]
    }
  },
  {
    file: "encrypted-flag.bundle",
    description: "Format 8 bundle with modern encryption flag 0x400 set (synthetic placeholder, not real encryption).",
    options: {
      formatVersion: 8,
      unityVersion: "2022.3.15f1",
      unityRevision: "2022.3.15f1-synthetic",
      compressionCode: 0,
      blocksInfoAtEnd: true,
      encrypt: true,
      nodes: [
        { path: "assets/vault.bundle", data: DATA_PLACEHOLDER("ENCRYPTED_VAULT"), flags: 4 }
      ]
    }
  },
  {
    file: "lz4-ratio-suspicious.bundle",
    description: "Format 8 LZ4-flagged header declaring a 10 MiB blocks-info from 16 stored bytes (ratio heuristic).",
    options: {
      formatVersion: 8,
      unityVersion: "2022.3.15f1",
      unityRevision: "2022.3.15f1-synthetic",
      compressionCode: 2,
      blocksInfoAtEnd: true,
      allowEmptyBlocks: true,
      nodes: [],
      blocksInfoStored: Buffer.from("SYNTHETIC_RATIO!", "ascii"),
      uncompressedBlocksInfoSize: 10 * 1024 * 1024
    }
  }
]);

export function buildFixtureBuffers() {
  const result = [];
  for (const fixture of FIXTURES) {
    result.push({ file: fixture.file, description: fixture.description, buffer: buildUnityFsBundle(fixture.options) });
  }
  return result;
}

export function writeFixtureBundles(outDir = HERE) {
  mkdirSync(outDir, { recursive: true });
  const written = [];
  for (const fixture of buildFixtureBuffers()) {
    const outPath = path.join(outDir, fixture.file);
    writeFileSync(outPath, fixture.buffer);
    written.push({ file: fixture.file, bytes: fixture.buffer.length });
  }
  return written;
}

function isMainModule() {
  if (!process.argv[1]) return false;
  const invoked = path.resolve(process.argv[1]);
  const self = fileURLToPath(import.meta.url);
  return process.platform === "win32"
    ? invoked.toLowerCase() === self.toLowerCase()
    : invoked === self;
}

if (isMainModule()) {
  const written = writeFixtureBundles(HERE);
  for (const item of written) {
    process.stdout.write(`${item.file}: ${item.bytes} bytes\n`);
  }
}
