#!/usr/bin/env node
// Deterministic builder for the first-party synthetic Unreal Engine .pak and
// IoStore .utoc/.ucas fixtures.
//
// Writes a real (uncompressed, unencrypted) Unreal pak version 8 (UE 4.23-4.24
// layout: 5 compression-name slots, 32-bit compression index) and a synthetic
// minimal Unreal IoStore container pair (.utoc header + metadata tables, .ucas
// synthetic chunk bytes) using Node stdlib only. No Unreal Engine editor,
// runtime, or UnrealPak binary is involved.
//
// Pak layout implemented (little-endian), derived from public Unreal Engine pak
// format documentation:
//   data records: per-file FPakEntry header (offset=0) + raw file bytes
//   index:        FString mount point, uint32 entry count,
//                 [FString path, FPakEntry (offset=real offset)]...
//   footer:       16-byte encryption key GUID (zero), uint8 encrypted index (0),
//                 uint32 magic 0x5A6F12E1, uint32 version (8),
//                 uint64 index offset, uint64 index size,
//                 uint8[20] index SHA-1, 5 x 32-byte compression method names
//
// IoStore layout implemented (little-endian, public Zen Loader/IoStore format):
//   144-byte FIoStoreTocHeader (magic "-==--==--==--==-", version byte,
//   header size 144, chunk/block counts, compression block size, directory
//   index size, partition count, container id, encryption key GUID, container
//   flags, encryption method for version >= 10, perfect-hash/partition fields),
//   then chunk ID table (12 bytes/chunk), chunk offset/length table
//   (10 bytes/chunk), compression block table (12 bytes/block), compression
//   method name table (count x name length), and a placeholder directory index.
//   The paired .ucas holds synthetic chunk bytes. No chunk metas/tooling data.
//
// Usage (from repo root):
//   node fixtures/unreal-demo/build-pak.mjs
//
// The build is idempotent: CRLF/CR line endings in text source files are
// normalized to LF so the committed .pak bytes match across checkouts.

import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

export const PAK_MAGIC = 0x5a6f12e1;
export const PAK_VERSION = 8;
export const COMPRESSION_NAMES = Object.freeze(["Zlib", "Gzip", "Oodle", "Zstd", "LZ4"]);
export const IOSTORE_MAGIC = Buffer.from("-==--==--==--==-", "ascii");
export const IOSTORE_DEFAULT_VERSION = 8;
export const IOSTORE_DEFAULT_COMPRESSION_METHODS = Object.freeze(["Oodle"]);

function u8(value) {
  const b = Buffer.alloc(1);
  b.writeUInt8(value, 0);
  return b;
}

function u16(value) {
  const b = Buffer.alloc(2);
  b.writeUInt16LE(value & 0xffff, 0);
  return b;
}

function u32(value) {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(value >>> 0, 0);
  return b;
}

function i32(value) {
  const b = Buffer.alloc(4);
  b.writeInt32LE(value | 0, 0);
  return b;
}

function u64(value) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(value), 0);
  return b;
}

function fstring(value) {
  const encoded = Buffer.from(String(value), "utf8");
  return Buffer.concat([i32(encoded.length + 1), encoded, u8(0)]);
}

function sha1(buffer) {
  return createHash("sha1").update(buffer).digest();
}

function serializeEntry(meta, offsetValue) {
  // offset, compressed size, uncompressed size, compression index (0 = none),
  // SHA-1 of raw data, flags (bit0 encrypted, bit1 deleted), block size.
  return Buffer.concat([
    u64(offsetValue),
    u64(meta.compressed),
    u64(meta.uncompressed),
    u32(0),
    meta.hash,
    u8(0),
    u32(0)
  ]);
}

export function normalizeTextBuffer(buffer) {
  if (buffer.includes(0)) return buffer;
  const text = buffer.toString("utf8").replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  return Buffer.from(text, "utf8");
}

export function loadPakSourceDir(sourceDir) {
  const entries = [];
  const walk = (dirAbs, relPrefix) => {
    const items = readdirSync(dirAbs, { withFileTypes: true }).sort((a, b) =>
      a.name < b.name ? -1 : a.name > b.name ? 1 : 0
    );
    for (const item of items) {
      const abs = path.join(dirAbs, item.name);
      const rel = relPrefix ? `${relPrefix}/${item.name}` : item.name;
      if (item.isDirectory()) {
        walk(abs, rel);
      } else if (item.isFile()) {
        entries.push({ name: rel, data: normalizeTextBuffer(readFileSync(abs)) });
      }
    }
  };
  walk(sourceDir, "");
  return entries;
}

// entries: [{ name: "Content/Game/Map.umap", data: Buffer | string }]
export function buildPakBuffer(entries, options = {}) {
  const mountPoint = options.mountPoint ?? "../../../";
  const version = options.version ?? PAK_VERSION;
  if (version !== 8) throw new Error("synthetic builder supports pak version 8 only");
  const sorted = [...entries]
    .map((entry) => ({
      name: String(entry.name).replace(/\\/g, "/"),
      data: Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(String(entry.data), "utf8")
    }))
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

  const dataParts = [];
  const metas = [];
  let cursor = 0;
  for (const entry of sorted) {
    const meta = {
      offset: cursor,
      compressed: entry.data.length,
      uncompressed: entry.data.length,
      hash: sha1(entry.data)
    };
    const dataHeader = serializeEntry(meta, 0);
    dataParts.push(dataHeader, entry.data);
    cursor += dataHeader.length + entry.data.length;
    metas.push({ name: entry.name, meta });
  }
  const indexOffset = cursor;

  const indexParts = [fstring(mountPoint), u32(metas.length)];
  for (const { name, meta } of metas) {
    indexParts.push(fstring(name), serializeEntry(meta, meta.offset));
  }
  const indexBuf = Buffer.concat(indexParts);
  const indexHash = sha1(indexBuf);

  const footerParts = [
    Buffer.alloc(16, 0), // encryption key GUID (none)
    u8(0), // encrypted index flag
    u32(PAK_MAGIC),
    u32(version),
    u64(indexOffset),
    u64(indexBuf.length),
    indexHash
  ];
  for (const name of COMPRESSION_NAMES) {
    const slot = Buffer.alloc(32, 0);
    slot.write(name, 0, "latin1");
    footerParts.push(slot);
  }

  return Buffer.concat([...dataParts, indexBuf, ...footerParts]);
}

function writeUInt40BE(value) {
  let v = BigInt(value);
  if (v < 0n || v >= 1n << 40n) throw new Error("40-bit value out of range");
  const out = Buffer.alloc(5);
  for (let i = 4; i >= 0; i -= 1) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

// Builds a synthetic minimal IoStore container pair. Options:
//   version (default 8; 1..11 supported by the fixture writer)
//   chunkCount (default 4)
//   compressionMethods (default ["Oodle"])
//   encrypted (default false), encryptionMethod (default 1 if encrypted else 0, used for version >= 10)
//   indexed (default true), compressed (default true when methods present)
//   directoryIndexSize (default 64), partitionCount (default 1), partitionSize (default ucas length)
//   methodNameLength (default 32), blockEntrySize (default 12)
export function buildIostorePair(options = {}) {
  const version = options.version ?? IOSTORE_DEFAULT_VERSION;
  if (!Number.isInteger(version) || version < 1 || version > 11) {
    throw new Error("synthetic IoStore builder supports versions 1..11 only");
  }
  const chunkCount = options.chunkCount ?? 4;
  if (!Number.isInteger(chunkCount) || chunkCount < 0 || chunkCount > 10000) {
    throw new Error("chunkCount must be an integer between 0 and 10000");
  }
  const compressionMethods = (options.compressionMethods ?? IOSTORE_DEFAULT_COMPRESSION_METHODS).map(
    (name) => String(name)
  );
  const encrypted = options.encrypted ?? false;
  const compressed = options.compressed ?? compressionMethods.length > 0;
  const indexed = options.indexed ?? true;
  const directoryIndexSize = options.directoryIndexSize ?? 64;
  const partitionCount = options.partitionCount ?? 1;
  const methodNameLength = options.methodNameLength ?? 32;
  const blockEntrySize = options.blockEntrySize ?? 12;
  const encryptionMethod = options.encryptionMethod ?? (encrypted ? 1 : 0);
  const blockSize = options.compressionBlockSize ?? 65536;
  const containerId = options.containerId ?? 0x1122334455667788n;
  const encryptionKeyGuid = Buffer.from("00112233445566778899aabbccddeeff", "hex");
  if (encryptionKeyGuid.length !== 16) throw new Error("invalid encryption key GUID");

  const chunkData = [];
  for (let i = 0; i < chunkCount; i += 1) {
    chunkData.push(Buffer.from(`SYNTHETIC_IOSTORE_CHUNK_${String(i).padStart(4, "0")}\n`, "ascii"));
  }
  const ucas = Buffer.concat(chunkData);
  const partitionSize = options.partitionSize ?? BigInt(Math.max(1, ucas.length));

  const flags =
    (compressed ? 1 : 0) |
    (encrypted ? 2 : 0) |
    (indexed ? 8 : 0) |
    (options.signed ? 4 : 0) |
    (options.onDemand ? 16 : 0) |
    (options.patch ? 32 : 0);

  const header = Buffer.concat([
    IOSTORE_MAGIC,
    u8(version),
    u8(0),
    u16(0),
    u32(144), // TocHeaderSize
    u32(chunkCount), // TocEntryCount
    u32(chunkCount), // TocCompressedBlockEntryCount (one block per chunk)
    u32(blockEntrySize),
    u32(compressionMethods.length),
    u32(methodNameLength),
    u32(blockSize),
    u32(directoryIndexSize),
    u32(partitionCount),
    u64(containerId),
    encryptionKeyGuid,
    u8(flags),
    u8(version >= 10 ? encryptionMethod : 0),
    u16(0),
    u32(0), // TocChunkPerfectHashSeedsCount
    u64(partitionSize),
    u32(0), // TocChunksWithoutPerfectHashCount
    u32(0), // reserved7
    Buffer.alloc(40, 0) // reserved8
  ]);
  if (header.length !== 144) throw new Error(`internal: header length ${header.length}`);

  const chunkIds = [];
  const offsetLengths = [];
  const blocks = [];
  const metas = [];
  let offset = 0;
  for (let i = 0; i < chunkCount; i += 1) {
    const data = chunkData[i];
    chunkIds.push(Buffer.concat([u64(0x1000 + i), u16(0), u8(0), u8(1)]));
    offsetLengths.push(
      Buffer.concat([writeUInt40BE(BigInt(offset)), writeUInt40BE(BigInt(data.length))])
    );
    const methodIndex = compressionMethods.length > 0 ? 1 : 0;
    const first = BigInt(offset) | (BigInt(data.length) << 40n);
    const second = ((data.length & 0xffffff) | ((methodIndex & 0xff) << 24)) >>> 0;
    blocks.push(Buffer.concat([u64(first), u32(second)]));
    offset += data.length;
    if (version >= 8) {
      const hash = Buffer.alloc(32, 0);
      sha1(data).copy(hash, 0);
      metas.push(Buffer.concat([hash, u8(0), Buffer.alloc(3, 0)]));
    }
  }

  const nameSlots = compressionMethods.map((name) => {
    const slot = Buffer.alloc(methodNameLength, 0);
    Buffer.from(name, "latin1").copy(slot, 0, 0, Math.min(name.length, methodNameLength));
    return slot;
  });
  const directoryIndex =
    version >= 2 && indexed && directoryIndexSize > 0 ? Buffer.alloc(directoryIndexSize, 0) : Buffer.alloc(0);
  const patchFlags = version >= 11 && options.patch ? Buffer.alloc(chunkCount, 0) : Buffer.alloc(0);

  const utoc = Buffer.concat([
    header,
    ...chunkIds,
    ...offsetLengths,
    ...blocks,
    ...nameSlots,
    patchFlags,
    directoryIndex,
    ...metas
  ]);
  return { utoc, ucas };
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
  const here = path.dirname(fileURLToPath(import.meta.url));
  const sourceDir = path.join(here, "pak-src");
  const paksDir = path.join(here, "release", "Game", "Content", "Paks");
  const outPath = path.join(paksDir, "Game-Windows.pak");
  const entries = loadPakSourceDir(sourceDir);
  const pak = buildPakBuffer(entries);
  mkdirSync(paksDir, { recursive: true });
  writeFileSync(outPath, pak);
  const hash = createHash("sha256").update(pak).digest("hex");
  process.stdout.write(
    `built Game/Content/Paks/Game-Windows.pak (${pak.length} bytes, ${entries.length} entries, sha256 ${hash})\n`
  );

  const { utoc, ucas } = buildIostorePair();
  const utocPath = path.join(paksDir, "Game-Windows.utoc");
  const ucasPath = path.join(paksDir, "Game-Windows.ucas");
  writeFileSync(utocPath, utoc);
  writeFileSync(ucasPath, ucas);
  const utocHash = createHash("sha256").update(utoc).digest("hex");
  const ucasHash = createHash("sha256").update(ucas).digest("hex");
  process.stdout.write(
    `built Game/Content/Paks/Game-Windows.utoc (${utoc.length} bytes, sha256 ${utocHash})\n` +
      `built Game/Content/Paks/Game-Windows.ucas (${ucas.length} bytes, sha256 ${ucasHash})\n`
  );
}
