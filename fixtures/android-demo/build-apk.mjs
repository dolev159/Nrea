#!/usr/bin/env node
// Deterministic builder for the first-party synthetic Android APK fixture.
//
// Writes a real ZIP archive (stored + deflated entries, CRC-32, fixed DOS
// timestamps) containing a real minimal binary AndroidManifest.xml (AXML
// string pool, resource map, start/end element chunks), a real minimal
// synthetic classes.dex (DEX 035 header/map/string_ids/type_ids/proto_ids/
// method_ids/class_defs/class_data/code/debug_info items with debug info,
// source_file_idx, a synthetic absolute build path string and a Kotlin
// metadata marker) plus a stripped classes2.dex without debug/source metadata,
// a resources.arsc placeholder, and intentional packaging exposures. Uses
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
// Minimal synthetic DEX writer (DEX 035, real header/map/string/class/code/
// debug_info items; invented classes only, no real bytecode behavior)
// ---------------------------------------------------------------------------

function align4(value) {
  return (value + 3) & ~3;
}

function adler32Fixture(buffer) {
  let a = 1;
  let b = 0;
  for (let i = 0; i < buffer.length; i += 1) {
    a = (a + buffer[i]) % 65521;
    b = (b + a) % 65521;
  }
  return ((b << 16) | a) >>> 0;
}

function uleb128(value) {
  const bytes = [];
  let v = value >>> 0;
  do {
    let byte = v & 0x7f;
    v >>>= 7;
    if (v !== 0) byte |= 0x80;
    bytes.push(byte);
  } while (v !== 0);
  return Buffer.from(bytes);
}

function encodeMutf8(value) {
  const bytes = [];
  const text = String(value);
  for (let i = 0; i < text.length; i += 1) {
    const unit = text.charCodeAt(i);
    if (unit >= 0x0001 && unit <= 0x007f) {
      bytes.push(unit);
    } else if (unit === 0 || (unit >= 0x0080 && unit <= 0x07ff)) {
      bytes.push(0xc0 | ((unit >> 6) & 0x1f), 0x80 | (unit & 0x3f));
    } else {
      bytes.push(
        0xe0 | ((unit >> 12) & 0x0f),
        0x80 | ((unit >> 6) & 0x3f),
        0x80 | (unit & 0x3f)
      );
    }
  }
  return Buffer.from(bytes);
}

// spec: { version?: "035", strings?: string[],
//         classes: [{ descriptor, superclass?, sourceFile?,
//                     methods?: [{ name, debugInfo?: boolean, hasCode?: boolean }] }] }
export function buildDexBuffer(spec) {
  const version = spec.version ?? "035";
  if (!/^[0-9]{3}$/.test(version)) throw new Error("DEX version must be three digits");

  const stringList = [];
  const stringIndex = new Map();
  const intern = (value) => {
    const text = String(value);
    if (stringIndex.has(text)) return stringIndex.get(text);
    const idx = stringList.length;
    stringList.push(text);
    stringIndex.set(text, idx);
    return idx;
  };

  for (const extra of spec.strings ?? []) intern(extra);

  const typeList = [];
  const typeIndex = new Map();
  const internType = (descriptor) => {
    const text = String(descriptor);
    if (typeIndex.has(text)) return typeIndex.get(text);
    const idx = typeList.length;
    typeList.push(text);
    typeIndex.set(text, idx);
    return idx;
  };

  const classRecords = [];
  for (const cls of spec.classes ?? []) {
    const descriptor = String(cls.descriptor);
    const superclass = String(cls.superclass ?? "Ljava/lang/Object;");
    const descriptorStrIdx = intern(descriptor);
    const superclassStrIdx = intern(superclass);
    const typeIdx = internType(descriptor);
    const superTypeIdx = internType(superclass);
    const sourceFileIdx =
      cls.sourceFile === null || cls.sourceFile === undefined
        ? 0xffffffff
        : intern(cls.sourceFile);
    classRecords.push({
      descriptor,
      superclass,
      descriptorStrIdx,
      superclassStrIdx,
      typeIdx,
      superTypeIdx,
      sourceFileIdx,
      methods: cls.methods ?? []
    });
  }

  intern("V");
  let returnTypeStrIdx = stringIndex.get("V");
  let returnTypeIdx = internType("V");
  let shortyIdx = returnTypeStrIdx;

  const methodIds = [];
  for (const cls of classRecords) {
    cls.methodRecords = [];
    for (const method of cls.methods) {
      const nameIdx = intern(method.name);
      const methodIdx = methodIds.length;
      methodIds.push({ classIdx: cls.typeIdx, protoIdx: 0, nameIdx });
      cls.methodRecords.push({
        nameIdx,
        methodIdx,
        debugInfo: Boolean(method.debugInfo),
        hasCode: method.hasCode !== false
      });
    }
  }

  // Sort string_ids, type_ids and method_ids as required by the DEX format,
  // remapping all previously assigned indexes (the parser does not require
  // sorting, but the fixture is meant to be a well-formed minimal DEX).
  const oldStringList = stringList.slice();
  const sortedStrings = oldStringList
    .slice()
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  stringList.length = 0;
  stringList.push(...sortedStrings);
  stringIndex.clear();
  stringList.forEach((value, idx) => stringIndex.set(value, idx));
  const remapString = (idx) => (idx === 0xffffffff ? idx : stringIndex.get(oldStringList[idx]));

  const oldTypeList = typeList.slice();
  const sortedTypes = oldTypeList
    .slice()
    .sort((a, b) => stringIndex.get(a) - stringIndex.get(b));
  typeList.length = 0;
  typeList.push(...sortedTypes);
  typeIndex.clear();
  typeList.forEach((value, idx) => typeIndex.set(value, idx));
  const remapType = (idx) => typeIndex.get(oldTypeList[idx]);

  classRecords.forEach((cls) => {
    cls.descriptorStrIdx = remapString(cls.descriptorStrIdx);
    cls.superclassStrIdx = remapString(cls.superclassStrIdx);
    cls.sourceFileIdx = remapString(cls.sourceFileIdx);
    cls.typeIdx = remapType(cls.typeIdx);
    cls.superTypeIdx = remapType(cls.superTypeIdx);
  });
  returnTypeStrIdx = remapString(returnTypeStrIdx);
  shortyIdx = returnTypeStrIdx;
  returnTypeIdx = remapType(returnTypeIdx);

  const oldMethodIds = methodIds.slice();
  const sortedMethods = oldMethodIds
    .map((method, oldIdx) => ({ ...method, oldIdx }))
    .sort(
      (a, b) =>
        a.classIdx - b.classIdx || a.nameIdx - b.nameIdx || a.protoIdx - b.protoIdx
    );
  const methodIndexMap = new Map();
  sortedMethods.forEach((method, newIdx) => methodIndexMap.set(method.oldIdx, newIdx));
  methodIds.length = 0;
  sortedMethods.forEach((method) =>
    methodIds.push({ classIdx: method.classIdx, protoIdx: method.protoIdx, nameIdx: method.nameIdx })
  );
  classRecords.forEach((cls) => {
    cls.methodRecords.forEach((method) => {
      method.methodIdx = methodIndexMap.get(method.methodIdx);
    });
    cls.methodRecords.sort((a, b) => a.methodIdx - b.methodIdx);
  });

  const nStrings = stringList.length;
  const nTypes = typeList.length;
  const nProtos = 1;
  const nMethods = methodIds.length;
  const nClasses = classRecords.length;

  const headerSize = 0x70;
  const stringIdsOff = headerSize;
  const typeIdsOff = stringIdsOff + nStrings * 4;
  const protoIdsOff = typeIdsOff + nTypes * 4;
  const fieldIdsOff = protoIdsOff + nProtos * 12;
  const methodIdsOff = fieldIdsOff;
  const classDefsOff = methodIdsOff + nMethods * 8;
  const dataOff = align4(classDefsOff + nClasses * 32);

  const dataParts = [];
  let cursor = dataOff;
  const pushData = (buf) => {
    const off = cursor;
    dataParts.push(buf);
    cursor += buf.length;
    return off;
  };
  const padTo4 = () => {
    const pad = align4(cursor) - cursor;
    if (pad > 0) pushData(Buffer.alloc(pad, 0));
  };

  const stringDataOff = cursor;
  const stringDataOffsets = [];
  for (const text of stringList) {
    const bytes = encodeMutf8(text);
    const item = Buffer.concat([uleb128(text.length), bytes, Buffer.from([0])]);
    stringDataOffsets.push(pushData(item));
  }

  let debugInfoOff = 0;
  let debugInfoCount = 0;
  for (const cls of classRecords) {
    for (const method of cls.methodRecords) {
      if (!method.debugInfo) continue;
      if (debugInfoCount === 0) debugInfoOff = cursor;
      // Minimal debug_info_item: line_start=1, parameters_size=0, DBG_END_SEQUENCE=0.
      method.debugInfoOffset = pushData(Buffer.from([0x01, 0x00, 0x00]));
      debugInfoCount += 1;
    }
  }

  padTo4();
  let codeOff = 0;
  let codeCount = 0;
  for (const cls of classRecords) {
    for (const method of cls.methodRecords) {
      if (!method.hasCode) {
        method.codeOffset = 0;
        continue;
      }
      if (codeCount === 0) codeOff = cursor;
      const item = Buffer.alloc(20, 0);
      item.writeUInt16LE(1, 0); // registers_size
      item.writeUInt16LE(0, 2); // ins_size
      item.writeUInt16LE(0, 4); // outs_size
      item.writeUInt16LE(0, 6); // tries_size
      item.writeUInt32LE(method.debugInfo ? method.debugInfoOffset : 0, 8);
      item.writeUInt32LE(1, 12); // insns_size
      item.writeUInt16LE(0x000e, 16); // return-void (no real behavior)
      method.codeOffset = pushData(item);
      codeCount += 1;
    }
  }

  padTo4();
  let classDataOff = 0;
  let classDataCount = 0;
  for (const cls of classRecords) {
    if (cls.methodRecords.length === 0) {
      cls.classDataOffset = 0;
      continue;
    }
    if (classDataCount === 0) classDataOff = cursor;
    const parts = [
      uleb128(0), // static_fields_size
      uleb128(0), // instance_fields_size
      uleb128(cls.methodRecords.length), // direct_methods_size
      uleb128(0) // virtual_methods_size
    ];
    let previousIdx = 0;
    for (const method of cls.methodRecords) {
      parts.push(uleb128(method.methodIdx - previousIdx));
      parts.push(uleb128(0x0001)); // ACC_PUBLIC
      parts.push(uleb128(method.codeOffset));
      previousIdx = method.methodIdx;
    }
    cls.classDataOffset = pushData(Buffer.concat(parts));
    classDataCount += 1;
  }

  padTo4();
  const mapOff = cursor;
  const mapItems = [
    { type: 0x0000, count: 1, offset: 0 },
    { type: 0x0001, count: nStrings, offset: stringIdsOff },
    { type: 0x0002, count: nTypes, offset: typeIdsOff },
    { type: 0x0003, count: nProtos, offset: protoIdsOff },
    { type: 0x0005, count: nMethods, offset: methodIdsOff },
    { type: 0x0006, count: nClasses, offset: classDefsOff },
    { type: 0x2002, count: nStrings, offset: stringDataOff },
    { type: 0x2003, count: debugInfoCount, offset: debugInfoOff },
    { type: 0x2001, count: codeCount, offset: codeOff },
    { type: 0x2000, count: classDataCount, offset: classDataOff },
    { type: 0x1000, count: 1, offset: mapOff }
  ]
    .filter((item) => item.count > 0)
    .sort((a, b) => a.offset - b.offset || a.type - b.type);
  const mapBuf = Buffer.alloc(4 + mapItems.length * 12);
  mapBuf.writeUInt32LE(mapItems.length, 0);
  mapItems.forEach((item, i) => {
    const at = 4 + i * 12;
    mapBuf.writeUInt16LE(item.type, at);
    mapBuf.writeUInt16LE(0, at + 2);
    mapBuf.writeUInt32LE(item.count, at + 4);
    mapBuf.writeUInt32LE(item.offset, at + 8);
  });
  pushData(mapBuf);
  const fileSize = cursor;
  const dataSize = fileSize - dataOff;

  const out = Buffer.alloc(fileSize, 0);
  out.write("dex\n", 0, "latin1");
  out.write(version, 4, "latin1");
  out[7] = 0;
  out.writeUInt32LE(fileSize, 32);
  out.writeUInt32LE(headerSize, 36);
  out.writeUInt32LE(0x12345678, 40); // little-endian endian tag
  out.writeUInt32LE(0, 44); // link_size
  out.writeUInt32LE(0, 48); // link_off
  out.writeUInt32LE(mapOff, 52);
  out.writeUInt32LE(nStrings, 56);
  out.writeUInt32LE(stringIdsOff, 60);
  out.writeUInt32LE(nTypes, 64);
  out.writeUInt32LE(typeIdsOff, 68);
  out.writeUInt32LE(nProtos, 72);
  out.writeUInt32LE(protoIdsOff, 76);
  out.writeUInt32LE(0, 80); // field_ids_size
  out.writeUInt32LE(fieldIdsOff, 84); // field_ids_off
  out.writeUInt32LE(nMethods, 88);
  out.writeUInt32LE(methodIdsOff, 92);
  out.writeUInt32LE(nClasses, 96);
  out.writeUInt32LE(classDefsOff, 100);
  out.writeUInt32LE(dataSize, 104);
  out.writeUInt32LE(dataOff, 108);

  for (let i = 0; i < nStrings; i += 1) {
    out.writeUInt32LE(stringDataOffsets[i], stringIdsOff + i * 4);
  }
  for (let i = 0; i < nTypes; i += 1) {
    out.writeUInt32LE(stringIndex.get(typeList[i]), typeIdsOff + i * 4);
  }
  out.writeUInt32LE(shortyIdx, protoIdsOff);
  out.writeUInt32LE(returnTypeIdx, protoIdsOff + 4);
  out.writeUInt32LE(0, protoIdsOff + 8); // parameters_off
  methodIds.forEach((method, i) => {
    const at = methodIdsOff + i * 8;
    out.writeUInt16LE(method.classIdx, at);
    out.writeUInt16LE(method.protoIdx, at + 2);
    out.writeUInt32LE(method.nameIdx, at + 4);
  });
  classRecords.forEach((cls, i) => {
    const at = classDefsOff + i * 32;
    out.writeUInt32LE(cls.typeIdx, at);
    out.writeUInt32LE(0x0001, at + 4); // ACC_PUBLIC
    out.writeUInt32LE(cls.superTypeIdx, at + 8);
    out.writeUInt32LE(0, at + 12); // interfaces_off
    out.writeUInt32LE(cls.sourceFileIdx >>> 0, at + 16);
    out.writeUInt32LE(0, at + 20); // annotations_off
    out.writeUInt32LE(cls.classDataOffset, at + 24);
    out.writeUInt32LE(0, at + 28); // static_values_off
  });

  let writeCursor = dataOff;
  for (const part of dataParts) {
    part.copy(out, writeCursor);
    writeCursor += part.length;
  }
  if (writeCursor !== fileSize) throw new Error("DEX data layout mismatch");

  const signature = createHash("sha1").update(out.subarray(32, fileSize)).digest();
  signature.copy(out, 12);
  out.writeUInt32LE(adler32Fixture(out.subarray(12, fileSize)), 8);
  return out;
}

export const FIXTURE_DEX_SPEC = Object.freeze({
  version: "035",
  // Synthetic build path (clearly invented; not a local machine path) and a
  // Kotlin metadata marker, both stored in the DEX string table.
  strings: ["/home/ci/build/nreademo/PricingEngine.kt", "kotlin.Metadata"],
  classes: [
    {
      descriptor: "Lcom/example/nreademo/PricingEngine;",
      superclass: "Ljava/lang/Object;",
      sourceFile: "PricingEngine.kt",
      methods: [
        { name: "computePrice", debugInfo: true },
        { name: "applyDiscount", debugInfo: true }
      ]
    },
    {
      descriptor: "Lcom/example/nreademo/LicenseGate;",
      superclass: "Ljava/lang/Object;",
      sourceFile: "LicenseGate.kt",
      methods: [{ name: "isEntitled", debugInfo: true }]
    }
  ]
});

export const FIXTURE_STRIPPED_DEX_SPEC = Object.freeze({
  version: "035",
  strings: [],
  classes: [
    {
      descriptor: "Lcom/example/nreademo/StrippedRuntime;",
      superclass: "Ljava/lang/Object;",
      sourceFile: null,
      methods: [{ name: "noop", debugInfo: false }]
    }
  ]
});

export function buildDebugDex() {
  return buildDexBuffer(FIXTURE_DEX_SPEC);
}

export function buildStrippedDex() {
  return buildDexBuffer(FIXTURE_STRIPPED_DEX_SPEC);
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
  const dex = buildDebugDex();
  const strippedDex = buildStrippedDex();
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
    "classes2.dex",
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
    "classes2.dex": { data: strippedDex, compress: false },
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
