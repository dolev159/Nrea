#!/usr/bin/env node
// Independent tiny PCK reader used as the fixture self-test.
//
// Verifies that fixtures/godot-demo/release/game.pck is a readable Godot PCK
// (format version 2) and that the synthetic runtime resource can be read from
// the pack, without requiring a Godot runtime. Also checks that the intentional
// synthetic exposures and their stored MD5 hashes are present.
//
// Usage (from repo root): node fixtures/godot-demo/self-test.mjs

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const pckPath = join(here, "release", "game.pck");
const pck = readFileSync(pckPath);

let checks = 0;
let passed = 0;
function check(name, condition) {
  checks += 1;
  if (condition) {
    passed += 1;
  } else {
    console.error(`FAIL: ${name}`);
  }
}

function parsePck(buf) {
  if (buf.length < 100) throw new Error("PCK too short");
  const magic = buf.toString("ascii", 0, 4);
  if (magic !== "GDPC") throw new Error(`bad magic: ${magic}`);
  const version = buf.readUInt32LE(4);
  const major = buf.readUInt32LE(8);
  const minor = buf.readUInt32LE(12);
  const patch = buf.readUInt32LE(16);
  const packFlags = buf.readUInt32LE(20);
  const fileBase = Number(buf.readBigUInt64LE(24));
  const count = buf.readUInt32LE(96);
  if (version !== 2) throw new Error(`unsupported fixture version ${version}`);
  if (packFlags & 1) throw new Error("unexpected encrypted directory");
  let pos = 100;
  const entries = new Map();
  for (let i = 0; i < count; i++) {
    if (pos + 4 > buf.length) throw new Error("truncated directory");
    const sl = buf.readUInt32LE(pos);
    pos += 4;
    if (pos + sl + 40 > buf.length) throw new Error("truncated entry");
    const rawPath = buf
      .toString("utf8", pos, pos + sl)
      .replace(/\0+$/g, "");
    pos += sl;
    const ofs = Number(buf.readBigUInt64LE(pos));
    pos += 8;
    const size = Number(buf.readBigUInt64LE(pos));
    pos += 8;
    const md5 = buf.subarray(pos, pos + 16);
    pos += 16;
    const flags = buf.readUInt32LE(pos);
    pos += 4;
    if (flags & 1) throw new Error(`unexpected encrypted entry ${rawPath}`);
    const start = fileBase + ofs;
    if (start + size > buf.length) throw new Error(`out-of-bounds entry ${rawPath}`);
    entries.set(rawPath, { data: buf.subarray(start, start + size), md5, flags });
  }
  return { version, major, minor, patch, fileBase, entries };
}

let parsed;
try {
  parsed = parsePck(pck);
} catch (err) {
  console.error(`FAIL: PCK parse error: ${err.message}`);
  process.exit(1);
}

check("magic GDPC and format version 2", parsed.version === 2);
check("engine version 4.3.0", parsed.major === 4 && parsed.minor === 3 && parsed.patch === 0);
check("directory has 10 entries", parsed.entries.size === 10);

const catalog = parsed.entries.get("res://data/catalog.json");
check("runtime resource res://data/catalog.json exists", Boolean(catalog));
const catalogText = catalog ? catalog.data.toString("utf8") : "";
check(
  "runtime resource content is readable and matches expected catalog",
  catalogText.includes('"schema":"nrea-godot-demo/1"') &&
    catalogText.includes('"price_cents":4900') &&
    catalogText.includes('"price_cents":12900'),
);
const catalogMd5 = catalog
  ? createHash("md5").update(catalog.data).digest("hex")
  : "";
check(
  "runtime resource stored MD5 matches content",
  Boolean(catalog) && catalog.md5.toString("hex") === catalogMd5,
);

const projectBinary = parsed.entries.get("res://project.binary");
check(
  "runtime resource res://project.binary exists and reads",
  Boolean(projectBinary) &&
    projectBinary.data.toString("utf8").startsWith("NREA-GODOT-DEMO-PROJECT-BINARY"),
);

const scene = parsed.entries.get("res://data/level_01.scn");
check(
  "runtime resource res://data/level_01.scn exists and reads",
  Boolean(scene) && scene.data.toString("utf8").startsWith("NREA-GODOT-DEMO-SCENE"),
);

for (const expected of [
  "res://scripts/PricingEngine.gd",
  "res://project.godot",
  "res://config/application-dev.cfg",
  "res://debug/game.pdb",
  "res://debug/source.map",
  "res://docs/design-notes.md",
]) {
  const entry = parsed.entries.get(expected);
  const md5 = entry ? createHash("md5").update(entry.data).digest("hex") : "";
  check(
    `synthetic exposure ${expected} exists and reads`,
    Boolean(entry) && entry.data.length > 0 && entry.md5.toString("hex") === md5,
  );
}

check(
  "synthetic dev config carries invented demo marker only",
  (parsed.entries.get("res://config/application-dev.cfg")?.data.toString("utf8") ?? "").includes(
    "DEMO_ONLY_NOT_A_REAL_SECRET_0000",
  ),
);

if (passed !== checks) {
  console.error(`FAIL ${passed}/${checks} checks`);
  process.exit(1);
}
console.log(`PASS ${passed}/${checks} checks`);
