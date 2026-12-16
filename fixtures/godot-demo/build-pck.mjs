#!/usr/bin/env node
// Deterministic builder for the synthetic NREA Godot PCK fixture.
//
// Writes fixtures/godot-demo/release/game.pck in Godot pack format version 2
// (Godot 4.x). All content is invented for this fixture; no real secrets,
// credentials, or personal paths are present.
//
// Usage (from repo root): node fixtures/godot-demo/build-pck.mjs

import { createHash } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const outPath = join(here, "release", "game.pck");

const MAGIC = "GDPC";
const PACK_FORMAT_VERSION = 2;
const ENGINE_VERSION = [4, 3, 0];
const PACK_FLAGS = 0;
const PACK_FILE_FLAGS = 0;
const HEADER_SIZE = 100; // magic..patch(20) + flags(4) + base(8) + reserved(64) + count(4)

const syntheticMarker = "DEMO_ONLY_NOT_A_REAL_SECRET_0000";

// Entries are sorted by path so output bytes are deterministic.
const entries = [
  {
    path: "res://assets/icon.svg",
    content:
      '<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16"><rect width="16" height="16" fill="#2f6feb"/></svg>\n',
  },
  {
    path: "res://config/application-dev.cfg",
    content: `api_key = "${syntheticMarker}"\nmock_endpoint = "https://dev.invalid.local"\n`,
  },
  {
    path: "res://data/catalog.json",
    content:
      '{"schema":"nrea-godot-demo/1","items":[{"sku":"starter","price_cents":4900},{"sku":"pro","price_cents":12900}]}\n',
  },
  {
    path: "res://data/level_01.scn",
    content: Buffer.from(
      "NREA-GODOT-DEMO-SCENE\nname=level_01\nnodes=3\n",
      "utf8",
    ),
  },
  {
    path: "res://debug/game.pdb",
    content: Buffer.from(
      "NREA-GODOT-DEMO-SYNTHETIC-PDB\nsymbols=pricing_quote,level_load\n",
      "utf8",
    ),
  },
  {
    path: "res://debug/source.map",
    content:
      '{"version":3,"file":"game.gd","sources":["scripts/PricingEngine.gd"],"mappings":"AAAA"}\n',
  },
  {
    path: "res://docs/design-notes.md",
    content:
      "# Internal design notes (synthetic)\n\n- Pricing tiers: 10 seats at 8 percent off, 25 seats at 15 percent off.\n- Release checklist: exclude source, debug symbols, and dev config from the exported pack.\n",
  },
  {
    path: "res://project.binary",
    content: Buffer.from(
      "NREA-GODOT-DEMO-PROJECT-BINARY\nconfig_version=5\n",
      "utf8",
    ),
  },
  {
    path: "res://project.godot",
    content:
      'config_version=5\n\n[application]\nconfig/name="NREA Godot Demo"\nrun/main_scene="res://data/level_01.scn"\n',
  },
  {
    path: "res://scripts/PricingEngine.gd",
    content:
      "extends RefCounted\nclass_name PricingEngine\n\nconst BASE_SEAT_CENTS := 4900\n\nstatic func quote(seats: int) -> int:\n\tvar total := seats * BASE_SEAT_CENTS\n\tif seats >= 25:\n\t\ttotal = int(total * 0.85)\n\telif seats >= 10:\n\t\ttotal = int(total * 0.92)\n\treturn total\n",
  },
];

entries.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));

function paddedPath(path) {
  const raw = Buffer.from(path, "utf8");
  const pad = (4 - (raw.length % 4)) % 4;
  return Buffer.concat([raw, Buffer.alloc(pad, 0)]);
}

function align(value, boundary) {
  const rem = value % boundary;
  return rem === 0 ? value : value + (boundary - rem);
}

const dirBuffers = [];
const dataBuffers = [];
let dataCursor = 0;
const prepared = entries.map((entry) => {
  const content = Buffer.isBuffer(entry.content)
    ? entry.content
    : Buffer.from(entry.content, "utf8");
  const pathPadded = paddedPath(entry.path);
  const md5 = createHash("md5").update(content).digest();
  return { pathPadded, content, md5, offset: 0 };
});

// Data offsets are relative to the file base for pack format version 2.
const dirSize = prepared.reduce(
  (sum, e) => sum + 4 + e.pathPadded.length + 8 + 8 + 16 + 4,
  0,
);
const fileBase = align(HEADER_SIZE + dirSize, 16);

for (const entry of prepared) {
  dataCursor = align(dataCursor, 4);
  entry.offset = dataCursor;
  dataBuffers.push(Buffer.alloc(entry.offset - dataBuffersBytes(dataBuffers)));
  dataBuffers.push(entry.content);
  dataCursor += entry.content.length;
}
// Pad the data area to a 4-byte multiple.
const dataBytesSoFar = dataBuffers.reduce((sum, b) => sum + b.length, 0);
const finalPad = (4 - (dataBytesSoFar % 4)) % 4;
if (finalPad > 0) dataBuffers.push(Buffer.alloc(finalPad, 0));

function dataBuffersBytes(buffers) {
  return buffers.reduce((sum, b) => sum + b.length, 0);
}

const header = Buffer.alloc(HEADER_SIZE, 0);
header.write(MAGIC, 0, "ascii");
header.writeUInt32LE(PACK_FORMAT_VERSION, 4);
header.writeUInt32LE(ENGINE_VERSION[0], 8);
header.writeUInt32LE(ENGINE_VERSION[1], 12);
header.writeUInt32LE(ENGINE_VERSION[2], 16);
header.writeUInt32LE(PACK_FLAGS, 20);
header.writeBigUInt64LE(BigInt(fileBase), 24);
// Bytes 32..96 are reserved (zero).
header.writeUInt32LE(prepared.length, 96);

for (const entry of prepared) {
  const len = Buffer.alloc(4);
  len.writeUInt32LE(entry.pathPadded.length, 0);
  dirBuffers.push(len, entry.pathPadded);
  const ofs = Buffer.alloc(8);
  ofs.writeBigUInt64LE(BigInt(entry.offset), 0);
  dirBuffers.push(ofs);
  const size = Buffer.alloc(8);
  size.writeBigUInt64LE(BigInt(entry.content.length), 0);
  dirBuffers.push(size, entry.md5);
  const flags = Buffer.alloc(4);
  flags.writeUInt32LE(PACK_FILE_FLAGS, 0);
  dirBuffers.push(flags);
}

const dirBytes = Buffer.concat(dirBuffers);
const gap = Buffer.alloc(fileBase - (header.length + dirBytes.length), 0);
const pck = Buffer.concat([header, dirBytes, gap, ...dataBuffers]);
const sha256 = createHash("sha256").update(pck).digest("hex");

mkdirSync(dirname(outPath), { recursive: true });
writeFileSync(outPath, pck);
console.log(
  `built release/game.pck (${prepared.length} entries, ${pck.length} bytes, sha256 ${sha256})`,
);
