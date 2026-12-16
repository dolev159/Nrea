#!/usr/bin/env node
// Deterministic builder for the first-party synthetic iOS IPA fixture.
//
// Writes a real ZIP archive (stored + deflated entries, CRC-32, fixed DOS
// timestamps) laid out as Payload/DemoApp.app/... with an XML Info.plist, a
// synthetic CMS-wrapped provisioning profile plist (get-task-allow true,
// ProvisionedDevices, synthetic expired date), synthetic Mach-O placeholder
// binaries, and intentional packaging exposures. Uses Node stdlib only; no
// Xcode, codesign, ldid, or npm package is involved. No signing keys,
// certificates, team IDs, device identifiers or personal data are real.
//
// Usage (from repo root):
//   node fixtures/ios-demo/build-ipa.mjs
//
// The build is idempotent: entries are emitted in a fixed order with fixed
// timestamps and fixed zlib level, and text sources have CRLF/CR normalized to
// LF so the committed .ipa bytes match across checkouts.

import { createHash } from "node:crypto";
import { deflateRawSync } from "node:zlib";
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

export const DEMO_MARKER = "DEMO_ONLY_NOT_A_REAL_SECRET_0000";
export const DEMO_TEAM_ID = "DEMO_TEAM_ID_NOT_REAL";
export const DEMO_TEAM_NAME = "Synthetic Demo Team (not real)";
export const DEMO_PROFILE_NAME = "Synthetic Demo Profile (not real)";
export const DEMO_CERT_BLOB_BASE64 =
  "U1lOVEhFVElDX0RFVklDRVJfQ0VSVF9CTE9CX05PVF9BX1JFQUxfQ0VSVElGSUNBVEU=";

// Fixed DOS timestamp: 2026-01-01 00:00:00 (year offset 46, month 1, day 1).
const DOS_TIME = 0;
const DOS_DATE = ((2026 - 1980) << 9) | (1 << 5) | 1;

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n += 1) {
    let c = n;
    for (let k = 0; k < 8; k += 1) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c >>> 0;
  }
  return table;
})();

export function crc32(buffer) {
  let c = 0xffffffff;
  for (let i = 0; i < buffer.length; i += 1) {
    c = CRC_TABLE[(c ^ buffer[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

export function normalizeTextBuffer(buffer) {
  if (buffer.includes(0)) return buffer;
  const text = buffer.toString("utf8").replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  return Buffer.from(text, "utf8");
}

// ---------------------------------------------------------------------------
// Minimal binary plist (bplist00) writer for tests
// ---------------------------------------------------------------------------

function encodeIntObject(value) {
  if (!Number.isInteger(value) || value < 0) {
    throw new Error("binary plist integer must be a non-negative integer");
  }
  if (value < 0x100) return Buffer.from([0x10, value]);
  if (value < 0x10000) {
    const b = Buffer.alloc(3);
    b[0] = 0x11;
    b.writeUInt16BE(value, 1);
    return b;
  }
  if (value < 0x100000000) {
    const b = Buffer.alloc(5);
    b[0] = 0x12;
    b.writeUInt32BE(value, 1);
    return b;
  }
  const b = Buffer.alloc(9);
  b[0] = 0x13;
  b.writeBigUInt64BE(BigInt(value), 1);
  return b;
}

function encodeCountHeader(typeNibble, count) {
  if (count < 15) return Buffer.from([(typeNibble << 4) | count]);
  return Buffer.concat([Buffer.from([(typeNibble << 4) | 0x0f]), encodeIntObject(count)]);
}

function encodePlistNode(node, refSize) {
  const refBuf = (id) => {
    const b = Buffer.alloc(refSize);
    if (refSize === 1) b.writeUInt8(id, 0);
    else if (refSize === 2) b.writeUInt16BE(id, 0);
    else b.writeUInt32BE(id, 0);
    return b;
  };
  switch (node.type) {
    case "bool":
      return Buffer.from([node.value ? 0x09 : 0x08]);
    case "null":
      return Buffer.from([0x00]);
    case "int":
      return encodeIntObject(node.value);
    case "date": {
      const b = Buffer.alloc(9);
      b[0] = 0x33;
      const seconds = (node.ms - Date.UTC(2001, 0, 1)) / 1000;
      b.writeDoubleBE(seconds, 1);
      return b;
    }
    case "data": {
      return Buffer.concat([encodeCountHeader(0x4, node.value.length), node.value]);
    }
    case "string": {
      const value = node.value;
      const isAscii = [...value].every((ch) => ch.codePointAt(0) <= 0x7f);
      if (isAscii) {
        const bytes = Buffer.from(value, "latin1");
        return Buffer.concat([encodeCountHeader(0x5, bytes.length), bytes]);
      }
      const units = value.length;
      const bytes = Buffer.alloc(units * 2);
      for (let i = 0; i < units; i += 1) bytes.writeUInt16BE(value.charCodeAt(i), i * 2);
      return Buffer.concat([encodeCountHeader(0x6, units), bytes]);
    }
    case "array": {
      const parts = [encodeCountHeader(0xa, node.items.length)];
      for (const id of node.items) parts.push(refBuf(id));
      return Buffer.concat(parts);
    }
    case "dict": {
      const parts = [encodeCountHeader(0xd, node.entries.length)];
      for (const [keyId, valId] of node.entries) parts.push(refBuf(keyId), refBuf(valId));
      return Buffer.concat(parts);
    }
    default:
      throw new Error("unsupported binary plist node type");
  }
}

// value: boolean | number | string | Date | Buffer | array | plain object | null
export function encodeBinaryPlist(value) {
  const nodes = [];
  const add = (v) => {
    const id = nodes.length;
    nodes.push(null);
    if (typeof v === "boolean") {
      nodes[id] = { type: "bool", value: v };
      return id;
    }
    if (typeof v === "number") {
      nodes[id] = { type: "int", value: v };
      return id;
    }
    if (typeof v === "string") {
      nodes[id] = { type: "string", value: v };
      return id;
    }
    if (v instanceof Date) {
      nodes[id] = { type: "date", ms: v.getTime() };
      return id;
    }
    if (Buffer.isBuffer(v)) {
      nodes[id] = { type: "data", value: v };
      return id;
    }
    if (Array.isArray(v)) {
      const node = { type: "array", items: [] };
      nodes[id] = node;
      for (const item of v) node.items.push(add(item));
      return id;
    }
    if (v && typeof v === "object") {
      const node = { type: "dict", entries: [] };
      nodes[id] = node;
      for (const [k, val] of Object.entries(v)) {
        const keyId = add(k);
        const valId = add(val);
        node.entries.push([keyId, valId]);
      }
      return id;
    }
    if (v === null) {
      nodes[id] = { type: "null" };
      return id;
    }
    throw new Error("unsupported binary plist value");
  };
  const rootId = add(value);
  const numObjects = nodes.length;
  const refSize = numObjects < 256 ? 1 : numObjects < 65536 ? 2 : 4;
  const offsetIntSize = 4;
  const encoded = nodes.map((node) => encodePlistNode(node, refSize));
  const header = Buffer.from("bplist00", "latin1");
  const offsets = [];
  let cursor = header.length;
  for (const buf of encoded) {
    offsets.push(cursor);
    cursor += buf.length;
  }
  const offsetTableOffset = cursor;
  const offsetTable = Buffer.alloc(numObjects * offsetIntSize);
  offsets.forEach((off, i) => offsetTable.writeUInt32BE(off, i * offsetIntSize));
  const trailer = Buffer.alloc(32);
  trailer[6] = offsetIntSize;
  trailer[7] = refSize;
  trailer.writeBigUInt64BE(BigInt(numObjects), 8);
  trailer.writeBigUInt64BE(BigInt(rootId), 16);
  trailer.writeBigUInt64BE(BigInt(offsetTableOffset), 24);
  return Buffer.concat([header, ...encoded, offsetTable, trailer]);
}

// ---------------------------------------------------------------------------
// ZIP writer (stored and deflated entries, deterministic)
// ---------------------------------------------------------------------------

// entries: [{ name, data: Buffer | string, compress?: boolean, flags?, method?,
//             compressedData?, uncompressedSizeOverride?, crcOverride?,
//             localHeaderOffsetOverride? }]
export function buildZipBuffer(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;
  for (const item of entries) {
    const name = String(item.name);
    const nameBuf = Buffer.from(name, "utf8");
    const raw = Buffer.isBuffer(item.data) ? item.data : Buffer.from(String(item.data), "utf8");
    const method = item.method ?? (item.compress ? 8 : 0);
    let compressed = raw;
    if (item.compressedData) {
      compressed = item.compressedData;
    } else if (method === 8) {
      compressed = deflateRawSync(raw, { level: 9 });
      if (!item.compress && compressed.length >= raw.length) compressed = raw;
    }
    const crc = item.crcOverride ?? crc32(raw);
    const uncompSize = item.uncompressedSizeOverride ?? raw.length;
    const compSize = compressed.length;
    const flags = (item.flags ?? 0) | 0x0800; // UTF-8 names

    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4); // version needed
    local.writeUInt16LE(flags, 6);
    local.writeUInt16LE(method, 8);
    local.writeUInt16LE(DOS_TIME, 10);
    local.writeUInt16LE(DOS_DATE, 12);
    local.writeUInt32LE(crc >>> 0, 14);
    local.writeUInt32LE(compSize >>> 0, 18);
    local.writeUInt32LE(uncompSize >>> 0, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    local.writeUInt16LE(0, 28);
    const localOffset = offset;
    localParts.push(local, nameBuf, compressed);
    offset += 30 + nameBuf.length + compSize;

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4); // version made by
    central.writeUInt16LE(20, 6); // version needed
    central.writeUInt16LE(flags, 8);
    central.writeUInt16LE(method, 10);
    central.writeUInt16LE(DOS_TIME, 12);
    central.writeUInt16LE(DOS_DATE, 14);
    central.writeUInt32LE(crc >>> 0, 16);
    central.writeUInt32LE(compSize >>> 0, 20);
    central.writeUInt32LE(uncompSize >>> 0, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt16LE(0, 30); // extra
    central.writeUInt16LE(0, 32); // comment
    central.writeUInt16LE(0, 34); // disk start
    central.writeUInt16LE(0, 36); // internal attrs
    central.writeUInt32LE(0, 38); // external attrs
    central.writeUInt32LE((item.localHeaderOffsetOverride ?? localOffset) >>> 0, 42);
    centralParts.push(central, nameBuf);
  }
  const cd = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4); // disk number
  eocd.writeUInt16LE(0, 6); // cd start disk
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cd.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20); // comment length
  return Buffer.concat([...localParts, cd, eocd]);
}

// ---------------------------------------------------------------------------
// Fixture source loading and build
// ---------------------------------------------------------------------------

export function loadIpaSourceDir(sourceDir) {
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
        const data = normalizeTextBuffer(readFileSync(abs));
        const isText = !data.includes(0);
        entries.push({ name: rel, data, compress: isText });
      }
    }
  };
  walk(sourceDir, "");
  return entries;
}

export const FIXTURE_INFO_PLIST_XML = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key>
  <string>com.example.nreademo</string>
  <key>CFBundleExecutable</key>
  <string>DemoApp</string>
  <key>CFBundleName</key>
  <string>DemoApp</string>
  <key>CFBundleShortVersionString</key>
  <string>1.0</string>
  <key>get-task-allow</key>
  <true/>
  <key>UIFileSharingEnabled</key>
  <true/>
  <key>NSAppTransportSecurity</key>
  <dict>
    <key>NSAllowsArbitraryLoads</key>
    <true/>
  </dict>
</dict>
</plist>
`;

export const FIXTURE_PROFILE_PLIST_XML = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Name</key>
  <string>${DEMO_PROFILE_NAME}</string>
  <key>TeamIdentifier</key>
  <array>
    <string>${DEMO_TEAM_ID}</string>
  </array>
  <key>TeamName</key>
  <string>${DEMO_TEAM_NAME}</string>
  <key>UUID</key>
  <string>00000000-0000-0000-0000-000000000000</string>
  <key>ExpirationDate</key>
  <date>2020-01-01T00:00:00Z</date>
  <key>ProvisionedDevices</key>
  <array>
    <string>00000000-0000-0000-0000-000000000001</string>
    <string>00000000-0000-0000-0000-000000000002</string>
  </array>
  <key>DeveloperCertificates</key>
  <array>
    <data>${DEMO_CERT_BLOB_BASE64}</data>
  </array>
  <key>Entitlements</key>
  <dict>
    <key>application-identifier</key>
    <string>${DEMO_TEAM_ID}.com.example.nreademo</string>
    <key>get-task-allow</key>
    <true/>
  </dict>
</dict>
</plist>
`;

const FIXTURE_ORDER = [
  "Payload/DemoApp.app/Info.plist",
  "Payload/DemoApp.app/embedded.mobileprovision",
  "Payload/DemoApp.app/DemoApp",
  "Payload/DemoApp.app/Frameworks/Demo.framework/Demo",
  "Payload/DemoApp.app/.env",
  "Payload/DemoApp.app/Sources/Pricing.swift",
  "Payload/DemoApp.app/config/dev.json",
  "Payload/DemoApp.app/config/prod.json",
  "Payload/DemoApp.app/docs/internal-notes.md",
  "Payload/DemoApp.app/res/notice.txt",
  "Payload/DemoApp.app/www/app.js.map",
  "Payload/DemoApp.app/www/app.ts"
];

export function buildFixtureEntries(sourceDir) {
  const infoPlist = Buffer.from(FIXTURE_INFO_PLIST_XML, "utf8");
  // Real .mobileprovision files are CMS-signed; wrap the XML plist in synthetic
  // non-XML prefix/suffix bytes to exercise conservative payload extraction.
  const profile = Buffer.concat([
    Buffer.from("SYNTHETIC_CMS_WRAPPER_NOT_A_REAL_SIGNATURE\n", "utf8"),
    Buffer.from(FIXTURE_PROFILE_PLIST_XML, "utf8"),
    Buffer.from("\nSYNTHETIC_CMS_END\n", "utf8")
  ]);
  const appBinary = Buffer.concat([
    Buffer.from([0xcf, 0xfa, 0xed, 0xfe]),
    Buffer.from("SYNTHETIC_MACHO_PLACEHOLDER_NOT_A_REAL_EXECUTABLE\n", "utf8"),
    Buffer.alloc(128, 0)
  ]);
  const frameworkBinary = Buffer.concat([
    Buffer.from([0xcf, 0xfa, 0xed, 0xfe]),
    Buffer.from("SYNTHETIC_MACHO_PLACEHOLDER_NOT_A_REAL_FRAMEWORK\n", "utf8"),
    Buffer.from(".debug_info\0.debug_line\0.debug_abbrev\0", "latin1"),
    Buffer.alloc(128, 0)
  ]);
  const env = Buffer.from(
    [
      "# Synthetic placeholder configuration for the NREA iOS fixture. Not a credential.",
      `API_KEY="${DEMO_MARKER}"`,
      "INTERNAL_ENDPOINT=http://demo.invalid.local/not-a-real-endpoint",
      ""
    ].join("\n"),
    "utf8"
  );
  const sourceEntries = loadIpaSourceDir(sourceDir);
  const byName = new Map(sourceEntries.map((entry) => [entry.name, entry]));
  const generated = {
    "Payload/DemoApp.app/Info.plist": { data: infoPlist, compress: true },
    "Payload/DemoApp.app/embedded.mobileprovision": { data: profile, compress: true },
    "Payload/DemoApp.app/DemoApp": { data: appBinary, compress: false },
    "Payload/DemoApp.app/Frameworks/Demo.framework/Demo": {
      data: frameworkBinary,
      compress: false
    },
    "Payload/DemoApp.app/.env": { data: env, compress: true }
  };
  const entries = [];
  for (const name of FIXTURE_ORDER) {
    if (generated[name]) {
      entries.push({ name, ...generated[name] });
    } else if (byName.has(name)) {
      const source = byName.get(name);
      entries.push({ name, data: source.data, compress: true });
    } else {
      throw new Error(`fixture source entry missing: ${name}`);
    }
  }
  return entries;
}

export function buildFixtureIpa(sourceDir) {
  return buildZipBuffer(buildFixtureEntries(sourceDir));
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
  const sourceDir = path.join(here, "ipa-src");
  const outPath = path.join(here, "release", "nrea-ios-demo.ipa");
  const entries = buildFixtureEntries(sourceDir);
  const ipa = buildZipBuffer(entries);
  mkdirSync(path.dirname(outPath), { recursive: true });
  writeFileSync(outPath, ipa);
  const hash = createHash("sha256").update(ipa).digest("hex");
  process.stdout.write(
    `built release/nrea-ios-demo.ipa (${ipa.length} bytes, ${entries.length} entries, sha256 ${hash})\n`
  );
}
