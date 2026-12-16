#!/usr/bin/env node
// Deterministic builder for the first-party synthetic Unreal Engine .pak fixture.
//
// Writes a real (uncompressed, unencrypted) Unreal pak version 8 (UE 4.23-4.24
// layout: 5 compression-name slots, 32-bit compression index) using Node stdlib
// only. No Unreal Engine editor, runtime, or UnrealPak binary is involved.
//
// Layout implemented (little-endian), derived from public Unreal Engine pak
// format documentation:
//   data records: per-file FPakEntry header (offset=0) + raw file bytes
//   index:        FString mount point, uint32 entry count,
//                 [FString path, FPakEntry (offset=real offset)]...
//   footer:       16-byte encryption key GUID (zero), uint8 encrypted index (0),
//                 uint32 magic 0x5A6F12E1, uint32 version (8),
//                 uint64 index offset, uint64 index size,
//                 uint8[20] index SHA-1, 5 x 32-byte compression method names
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

function u8(value) {
  const b = Buffer.alloc(1);
  b.writeUInt8(value, 0);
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
  const outPath = path.join(here, "release", "Game", "Content", "Paks", "Game-Windows.pak");
  const entries = loadPakSourceDir(sourceDir);
  const pak = buildPakBuffer(entries);
  mkdirSync(path.dirname(outPath), { recursive: true });
  writeFileSync(outPath, pak);
  const hash = createHash("sha256").update(pak).digest("hex");
  process.stdout.write(
    `built Game/Content/Paks/Game-Windows.pak (${pak.length} bytes, ${entries.length} entries, sha256 ${hash})\n`
  );
}
