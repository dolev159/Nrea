#!/usr/bin/env node
// Deterministic builder for the first-party synthetic Android APK fixture.
//
// Writes a real ZIP archive (stored + deflated entries, CRC-32, fixed DOS
// timestamps) containing a real minimal binary AndroidManifest.xml (AXML
// string pool, resource map, start/end element chunks), synthetic classes.dex
// and resources.arsc placeholders, and intentional packaging exposures. Uses
// Node stdlib only; no Android SDK, Gradle, aapt2, apksigner or npm package is
// involved. No signing keys or certificates exist in this fixture.
//
// Usage (from repo root):
//   node fixtures/android-demo/build-apk.mjs
//
// The build is idempotent: entries are emitted in a fixed order with fixed
// timestamps and fixed zlib level, and text sources have CRLF/CR normalized to
// LF so the committed .apk bytes match across checkouts.

import { createHash } from "node:crypto";
import { deflateRawSync } from "node:zlib";
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

export const DEMO_MARKER = "DEMO_ONLY_NOT_A_REAL_SECRET_0000";
export const ANDROID_NS_URI = "http://schemas.android.com/apk/res/android";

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
// Minimal binary Android XML (AXML) writer
// ---------------------------------------------------------------------------

function chunk(type, headerSize, size, body) {
  const head = Buffer.alloc(headerSize);
  head.writeUInt16LE(type, 0);
  head.writeUInt16LE(headerSize, 2);
  head.writeUInt32LE(size, 4);
  return Buffer.concat([head, body]);
}

function encodeStringPool(strings) {
  const offsets = [];
  const parts = [];
  let cursor = 0;
  for (const value of strings) {
    offsets.push(cursor);
    const bytes = Buffer.from(value, "utf8");
    const lengths = [];
    if (value.length > 0x7f) {
      lengths.push(((value.length >> 8) & 0x7f) | 0x80, value.length & 0xff);
    } else {
      lengths.push(value.length);
    }
    if (bytes.length > 0x7f) {
      lengths.push(((bytes.length >> 8) & 0x7f) | 0x80, bytes.length & 0xff);
    } else {
      lengths.push(bytes.length);
    }
    const part = Buffer.concat([Buffer.from(lengths), bytes, Buffer.from([0])]);
    parts.push(part);
    cursor += part.length;
  }
  let data = Buffer.concat(parts);
  const pad = (4 - (data.length % 4)) % 4;
  if (pad > 0) data = Buffer.concat([data, Buffer.alloc(pad)]);
  const headerSize = 28;
  const stringsStart = headerSize + strings.length * 4;
  const size = stringsStart + data.length;
  const head = Buffer.alloc(headerSize);
  head.writeUInt16LE(0x0001, 0);
  head.writeUInt16LE(headerSize, 2);
  head.writeUInt32LE(size, 4);
  head.writeUInt32LE(strings.length, 8);
  head.writeUInt32LE(0, 12); // styleCount
  head.writeUInt32LE(0x100, 16); // UTF8_FLAG
  head.writeUInt32LE(stringsStart, 20);
  head.writeUInt32LE(0, 24); // stylesStart
  const offsetsBuf = Buffer.alloc(strings.length * 4);
  offsets.forEach((offset, i) => offsetsBuf.writeUInt32LE(offset, i * 4));
  return Buffer.concat([head, offsetsBuf, data]);
}

function encodeResourceMap(ids) {
  const body = Buffer.alloc(ids.length * 4);
  ids.forEach((id, i) => body.writeUInt32LE(id >>> 0, i * 4));
  return chunk(0x0180, 8, 8 + body.length, body);
}

function encodeNamespace(type, prefixIdx, uriIdx) {
  const head = Buffer.alloc(16);
  head.writeUInt16LE(type, 0);
  head.writeUInt16LE(16, 2);
  head.writeUInt32LE(24, 4);
  const body = Buffer.alloc(8);
  body.writeUInt32LE(prefixIdx, 0);
  body.writeUInt32LE(uriIdx, 4);
  return Buffer.concat([head, body]);
}

function encodeStartElement(nsIdx, nameIdx, attrs) {
  const headerSize = 16;
  const extSize = 20;
  const attrSize = 20;
  const size = headerSize + extSize + attrs.length * attrSize;
  const head = Buffer.alloc(headerSize);
  head.writeUInt16LE(0x0102, 0);
  head.writeUInt16LE(headerSize, 2);
  head.writeUInt32LE(size, 4);
  head.writeUInt32LE(1, 8); // lineNumber
  head.writeUInt32LE(0xffffffff, 12); // comment
  const ext = Buffer.alloc(extSize);
  ext.writeUInt32LE(nsIdx >>> 0, 0);
  ext.writeUInt32LE(nameIdx >>> 0, 4);
  ext.writeUInt16LE(extSize, 8); // attributeStart
  ext.writeUInt16LE(attrSize, 10); // attributeSize
  ext.writeUInt16LE(attrs.length, 12); // attributeCount
  ext.writeUInt16LE(0, 14); // idIndex
  ext.writeUInt16LE(0, 16); // classIndex
  ext.writeUInt16LE(0, 18); // styleIndex
  const attrBufs = attrs.map((attr) => {
    const b = Buffer.alloc(attrSize);
    b.writeUInt32LE(attr.ns >>> 0, 0);
    b.writeUInt32LE(attr.nameIdx >>> 0, 4);
    b.writeUInt32LE((attr.rawValue ?? 0xffffffff) >>> 0, 8);
    b.writeUInt16LE(8, 12); // typedValue.size
    b.writeUInt8(0, 14); // res0
    b.writeUInt8(attr.dataType, 15);
    b.writeUInt32LE(attr.data >>> 0, 16);
    return b;
  });
  return Buffer.concat([head, ext, ...attrBufs]);
}

function encodeEndElement(nsIdx, nameIdx) {
  const head = Buffer.alloc(16);
  head.writeUInt16LE(0x0103, 0);
  head.writeUInt16LE(16, 2);
  head.writeUInt32LE(24, 4);
  head.writeUInt32LE(1, 8);
  head.writeUInt32LE(0xffffffff, 12);
  const body = Buffer.alloc(8);
  body.writeUInt32LE(nsIdx >>> 0, 0);
  body.writeUInt32LE(nameIdx >>> 0, 4);
  return Buffer.concat([head, body]);
}

const ANDROID_ATTR_RES_IDS = [
  ["debuggable", 0x0101000f],
  ["allowBackup", 0x01010280],
  ["usesCleartextTraffic", 0x010104ec],
  ["name", 0x01010003],
  ["exported", 0x01010010]
];

// spec: { packageName, debuggable, allowBackup, usesCleartextTraffic,
//         components: [{ type, name, exported }] }
export function buildManifestAxml(spec) {
  const strings = ANDROID_ATTR_RES_IDS.map(([name]) => name);
  const addString = (value) => {
    let idx = strings.indexOf(value);
    if (idx < 0) {
      idx = strings.length;
      strings.push(value);
    }
    return idx;
  };
  const resIds = ANDROID_ATTR_RES_IDS.map(([, id]) => id);
  const idxPackage = addString("package");
  const idxUri = addString(ANDROID_NS_URI);
  const idxPrefix = addString("android");
  const idxManifest = addString("manifest");
  const idxApplication = addString("application");
  const idxTrue = addString("true");
  const idxFalse = addString("false");

  const attr = (name, value) => {
    const nameIdx = ANDROID_ATTR_RES_IDS.findIndex(([n]) => n === name);
    if (typeof value === "boolean") {
      return {
        ns: idxUri,
        nameIdx,
        rawValue: 0xffffffff,
        dataType: 0x12,
        data: value ? 0xffffffff : 0
      };
    }
    const strIdx = addString(value);
    return { ns: idxUri, nameIdx, rawValue: strIdx, dataType: 0x03, data: strIdx };
  };

  const chunks = [];
  const manifestAttrs = [
    {
      ns: 0xffffffff,
      nameIdx: idxPackage,
      rawValue: 0xffffffff,
      dataType: 0x03,
      data: addString(spec.packageName)
    }
  ];
  chunks.push(encodeStartElement(0xffffffff, idxManifest, manifestAttrs));
  const appAttrs = [
    attr("debuggable", Boolean(spec.debuggable)),
    attr("allowBackup", Boolean(spec.allowBackup)),
    attr("usesCleartextTraffic", Boolean(spec.usesCleartextTraffic))
  ];
  chunks.push(encodeStartElement(0xffffffff, idxApplication, appAttrs));
  for (const component of spec.components || []) {
    const typeIdx = addString(component.type);
    const compAttrs = [
      attr("name", component.name),
      attr("exported", Boolean(component.exported))
    ];
    chunks.push(encodeStartElement(0xffffffff, typeIdx, compAttrs));
    chunks.push(encodeEndElement(0xffffffff, typeIdx));
  }
  chunks.push(encodeEndElement(0xffffffff, idxApplication));
  chunks.push(encodeEndElement(0xffffffff, idxManifest));
  // idxTrue/idxFalse are referenced only through the shared string pool.
  void idxTrue;
  void idxFalse;

  const bodyParts = [
    encodeStringPool(strings),
    encodeResourceMap(resIds),
    encodeNamespace(0x0100, idxPrefix, idxUri),
    ...chunks,
    encodeNamespace(0x0101, idxPrefix, idxUri)
  ];
  const body = Buffer.concat(bodyParts);
  const head = Buffer.alloc(8);
  head.writeUInt16LE(0x0003, 0); // RES_XML_TYPE
  head.writeUInt16LE(8, 2); // headerSize
  head.writeUInt32LE(8 + body.length, 4);
  return Buffer.concat([head, body]);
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

export function loadApkSourceDir(sourceDir) {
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
        entries.push({ name: rel, data, compress: isText && !rel.endsWith(".md") ? true : isText });
      }
    }
  };
  walk(sourceDir, "");
  return entries;
}

export const FIXTURE_MANIFEST_SPEC = Object.freeze({
  packageName: "com.example.nreademo",
  debuggable: true,
  allowBackup: true,
  usesCleartextTraffic: true,
  components: [
    { type: "activity", name: "com.example.nreademo.MainActivity", exported: true },
    { type: "service", name: "com.example.nreademo.SyncService", exported: false }
  ]
});

export function buildFixtureEntries(sourceDir) {
  const manifest = buildManifestAxml(FIXTURE_MANIFEST_SPEC);
  const dex = Buffer.concat([
    Buffer.from("dex\n035\0", "latin1"),
    Buffer.from("SYNTHETIC_DEX_PLACEHOLDER_NOT_A_REAL_DALVIK_EXECUTABLE\n", "utf8"),
    Buffer.alloc(64, 0)
  ]);
  const arsc = Buffer.concat([
    Buffer.from([0x02, 0x00, 0x0c, 0x00]),
    Buffer.from("SYNTHETIC_ARSC_PLACEHOLDER_NOT_A_REAL_RESOURCE_TABLE\n", "utf8"),
    Buffer.alloc(64, 0)
  ]);
  const so = Buffer.concat([
    Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]),
    Buffer.from("SYNTHETIC_ELF_PLACEHOLDER_NOT_A_REAL_SHARED_LIBRARY\n", "utf8"),
    Buffer.from(".debug_info\0.debug_line\0.debug_abbrev\0", "latin1"),
    Buffer.alloc(128, 0)
  ]);
  const env = Buffer.from(
    [
      "# Synthetic placeholder configuration for the NREA Android fixture. Not a credential.",
      `API_KEY="${DEMO_MARKER}"`,
      "INTERNAL_ENDPOINT=http://demo.invalid.local/not-a-real-endpoint",
      ""
    ].join("\n"),
    "utf8"
  );
  const sourceEntries = loadApkSourceDir(sourceDir);
  const byName = new Map(sourceEntries.map((entry) => [entry.name, entry]));
  const fixtureOrder = [
    "AndroidManifest.xml",
    "classes.dex",
    "resources.arsc",
    "proguard/mapping.txt",
    "assets/config/dev.json",
    "assets/config/local.env",
    "assets/config/prod.json",
    "assets/docs/internal-notes.md",
    "assets/src/PricingEngine.java",
    "assets/web/app.js",
    "assets/web/app.js.map",
    "lib/arm64-v8a/libdemo.so",
    "res/raw/notice.txt"
  ];
  const generated = {
    "AndroidManifest.xml": { data: manifest, compress: false },
    "classes.dex": { data: dex, compress: false },
    "resources.arsc": { data: arsc, compress: false },
    "assets/config/local.env": { data: env, compress: true },
    "lib/arm64-v8a/libdemo.so": { data: so, compress: false }
  };
  const entries = [];
  for (const name of fixtureOrder) {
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

export function buildFixtureApk(sourceDir) {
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
  const sourceDir = path.join(here, "apk-src");
  const outPath = path.join(here, "release", "nrea-android-demo.apk");
  const entries = buildFixtureEntries(sourceDir);
  const apk = buildZipBuffer(entries);
  mkdirSync(path.dirname(outPath), { recursive: true });
  writeFileSync(outPath, apk);
  const hash = createHash("sha256").update(apk).digest("hex");
  process.stdout.write(
    `built release/nrea-android-demo.apk (${apk.length} bytes, ${entries.length} entries, sha256 ${hash})\n`
  );
}
