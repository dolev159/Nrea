#!/usr/bin/env node
// NREA bounded DEX metadata inspector (experimental, metadata only).
//
// Parses the Dalvik Executable header, map list, string table, type/class
// definitions, class_data_item method lists, code_item debug_info_off pointers
// and source_file_idx metadata in memory with Node stdlib only. It never
// disassembles bytecode, never decompiles, never executes DEX code, and never
// writes anything to disk.
//
// This module is used by integrations/android/scan-apk.mjs for entries named
// classes*.dex inside an APK/AAB. It is intentionally fail-closed: malformed,
// truncated, unsupported or checksum/signature-mismatched DEX files raise
// DexFormatError so the caller can report an incomplete audit instead of a
// silent clean result. Bounded scans (string count/length/total bytes, class
// and method counts, reported item lists) stop early and report
// `complete: false` with `limited_reasons`.
//
// Format reference (fetched 2026-12-16):
//   https://source.android.com/docs/core/runtime/dex-format

import { createHash } from "node:crypto";

export const DEX_DEFAULT_LIMITS = Object.freeze({
  maxDexBytes: 64 * 1024 * 1024,
  maxDexStrings: 200000,
  maxDexTypes: 200000,
  maxDexClasses: 100000,
  maxDexMethods: 500000,
  maxDexStringBytes: 4096,
  maxDexTotalStringBytes: 4 * 1024 * 1024,
  maxDexReportedItems: 16
});

const DEX_HEADER_SIZE = 0x70;
const NO_INDEX = 0xffffffff;
// DEX 041 introduces the container format (0x78-byte header, shared data,
// multiple logical files). This metadata parser does not implement containers
// and fails closed for version 041 instead of misreading it as 0x70-header DEX.
const SUPPORTED_VERSIONS = new Set(["035", "037", "038", "039", "040"]);
const MAX_ID_COUNT = 65535; // type_ids_size / proto_ids_size format limit

export class DexFormatError extends Error {
  constructor(message) {
    super(message);
    this.name = "DexFormatError";
  }
}

// Entries named classes.dex, classes2.dex, ... (also base/dex/classes*.dex in AABs).
export function isDexEntry(entryPath) {
  const base = String(entryPath).split("/").pop() ?? "";
  return /^classes[0-9]*\.dex$/i.test(base);
}

export function adler32(buffer) {
  let a = 1;
  let b = 0;
  for (let i = 0; i < buffer.length; i += 1) {
    a = (a + buffer[i]) % 65521;
    b = (b + a) % 65521;
  }
  return ((b << 16) | a) >>> 0;
}

function readUleb128(buffer, pos, end) {
  let result = 0;
  let shift = 0;
  for (let i = 0; i < 5; i += 1) {
    if (pos >= end) throw new DexFormatError("ULEB128 value is truncated");
    const byte = buffer[pos];
    pos += 1;
    if (i === 4 && (byte & 0x70) !== 0) throw new DexFormatError("ULEB128 value overflows 32 bits");
    result |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) return { value: result >>> 0, next: pos };
    shift += 7;
  }
  throw new DexFormatError("ULEB128 value is too long");
}

function decodeMutf8(buf) {
  const units = [];
  let i = 0;
  while (i < buf.length) {
    const b0 = buf[i];
    if (b0 < 0x80) {
      units.push(b0);
      i += 1;
    } else if ((b0 & 0xe0) === 0xc0 && i + 1 < buf.length && (buf[i + 1] & 0xc0) === 0x80) {
      units.push(((b0 & 0x1f) << 6) | (buf[i + 1] & 0x3f));
      i += 2;
    } else if (
      (b0 & 0xf0) === 0xe0 &&
      i + 2 < buf.length &&
      (buf[i + 1] & 0xc0) === 0x80 &&
      (buf[i + 2] & 0xc0) === 0x80
    ) {
      units.push(((b0 & 0x0f) << 12) | ((buf[i + 1] & 0x3f) << 6) | (buf[i + 2] & 0x3f));
      i += 3;
    } else {
      units.push(0xfffd);
      i += 1;
    }
  }
  let out = "";
  const chunk = 4096;
  for (let k = 0; k < units.length; k += chunk) {
    out += String.fromCharCode(...units.slice(k, k + chunk));
  }
  return out;
}

// Basename only, control characters neutralized, bounded length.
export function sanitizeSourceFileName(raw) {
  const cleaned = String(raw ?? "").replace(/[\x00-\x1f\x7f]/g, "?");
  const segments = cleaned.split(/[\\/]/);
  const base = (segments[segments.length - 1] ?? "").trim();
  if (base.length === 0) return "(unnamed)";
  return base.length > 80 ? `${base.slice(0, 77)}...` : base;
}

// Absolute build/home path shapes. Full paths are never reported; only a
// redacted `<abs>/.../<basename>` label is emitted.
const ABS_PATH_PATTERNS = [
  /(?<![A-Za-z0-9_:/])\/(?:home|Users|root|tmp|var|mnt|opt|workspace|build|usr|etc|private|Volumes)\/[^\s"'<>|\x00-\x1f\x7f]{1,512}/g,
  /(?<![A-Za-z0-9_])[A-Za-z]:[\\/][^\s"'<>|\x00-\x1f\x7f]{1,512}/g,
  /\\\\[A-Za-z0-9._-]+\\[^\s"'<>|\x00-\x1f\x7f]{1,512}/g
];

export function redactAbsolutePath(raw) {
  return `<abs>/.../${sanitizeSourceFileName(raw).slice(0, 64)}`;
}

function findAbsolutePaths(text) {
  const matches = [];
  for (const pattern of ABS_PATH_PATTERNS) {
    pattern.lastIndex = 0;
    let match;
    while ((match = pattern.exec(text)) !== null) {
      matches.push(match[0]);
      if (match[0].length === 0) pattern.lastIndex += 1;
    }
  }
  return matches;
}

function checkSection(name, off, count, itemSize, fileSize, maxCount) {
  if (count === 0) return;
  if (count > maxCount) throw new DexFormatError(`${name} count exceeds configured limit`);
  if (off < DEX_HEADER_SIZE || off > fileSize) {
    throw new DexFormatError(`${name} offset is outside DEX bounds`);
  }
  const bytes = count * itemSize;
  if (!Number.isSafeInteger(bytes) || off + bytes > fileSize) {
    throw new DexFormatError(`${name} is outside DEX bounds`);
  }
}

function validateMapList(buffer, mapOff, fileSize) {
  if (mapOff === 0) throw new DexFormatError("DEX map list is missing");
  if (mapOff < DEX_HEADER_SIZE || mapOff + 4 > fileSize) {
    throw new DexFormatError("DEX map list is outside bounds");
  }
  const mapSize = buffer.readUInt32LE(mapOff);
  if (mapSize === 0) throw new DexFormatError("DEX map list is empty");
  if (mapSize > 4096) throw new DexFormatError("DEX map list has too many entries");
  if (mapOff + 4 + mapSize * 12 > fileSize) throw new DexFormatError("DEX map list is truncated");
  for (let i = 0; i < mapSize; i += 1) {
    const itemOff = mapOff + 4 + i * 12;
    const count = buffer.readUInt32LE(itemOff + 4);
    const offset = buffer.readUInt32LE(itemOff + 8);
    if (count > 0 && (offset >= fileSize || offset < 0)) {
      throw new DexFormatError("DEX map item offset is outside bounds");
    }
  }
  return mapSize;
}

function parseStringData(buffer, offset, fileSize, maxStringBytes) {
  if (offset < DEX_HEADER_SIZE || offset >= fileSize) {
    throw new DexFormatError("string_data_item offset is outside DEX bounds");
  }
  const len = readUleb128(buffer, offset, fileSize);
  let pos = len.next;
  const limit = Math.min(fileSize, pos + maxStringBytes + 1);
  let end = pos;
  while (end < limit && buffer[end] !== 0) end += 1;
  if (end >= limit || buffer[end] !== 0) {
    // No NUL within the bounded window: skip this oversized/unterminated string
    // without decoding or scanning beyond the limit.
    return { oversized: true, bytes: maxStringBytes };
  }
  const length = end - pos;
  if (length > maxStringBytes) return { oversized: true, bytes: length };
  return {
    oversized: false,
    text: decodeMutf8(buffer.subarray(pos, end)),
    bytes: length,
    next: end + 1
  };
}

// Fixed, redacted labels for Kotlin metadata marker detection. Detection
// piggybacks on the bounded string-table scan (no extra buffer pass, no
// annotation payload decoding, no bytecode disassembly or decompilation).
function kotlinMetadataLabels(text, isTypeDescriptor) {
  const labels = [];
  if (text === "kotlin.Metadata") labels.push("string:kotlin.Metadata");
  if (text === "Lkotlin/Metadata;") {
    labels.push("string:Lkotlin/Metadata;");
    if (isTypeDescriptor) labels.push("type:Lkotlin/Metadata;");
  } else if (text.includes("Lkotlin/Metadata;")) {
    labels.push("string:Lkotlin/Metadata;");
  }
  return labels;
}

// Parse a DEX buffer in memory. Returns metadata-only records; throws
// DexFormatError for malformed/unsupported/truncated DEX files.
export function parseDexBuffer(buffer, options = {}) {
  if (!Buffer.isBuffer(buffer)) throw new DexFormatError("DEX input is not a byte buffer");
  const limits = { ...DEX_DEFAULT_LIMITS, ...(options.limits || {}) };
  if (buffer.length > limits.maxDexBytes) {
    throw new DexFormatError("DEX file exceeds maxDexBytes limit");
  }
  if (buffer.length < DEX_HEADER_SIZE) throw new DexFormatError("DEX header is truncated");

  const magicPrefix = buffer.subarray(0, 4).toString("latin1");
  if (magicPrefix !== "dex\n") throw new DexFormatError("DEX magic is invalid");
  const version = buffer.subarray(4, 7).toString("latin1");
  if (!/^[0-9]{3}$/.test(version) || buffer[7] !== 0) {
    throw new DexFormatError("DEX magic version field is invalid");
  }
  if (!SUPPORTED_VERSIONS.has(version)) {
    const suffix = version === "041" ? " (container format)" : "";
    throw new DexFormatError(`DEX version ${version} is not supported${suffix}`);
  }

  const endianTag = buffer.readUInt32LE(40);
  if (endianTag === 0x78563412) throw new DexFormatError("reverse-endian DEX is not supported");
  if (endianTag !== 0x12345678) throw new DexFormatError("DEX endian tag is invalid");

  const headerSize = buffer.readUInt32LE(36);
  if (headerSize !== DEX_HEADER_SIZE) throw new DexFormatError("DEX header size is invalid");
  const fileSize = buffer.readUInt32LE(32);
  if (fileSize < DEX_HEADER_SIZE) throw new DexFormatError("DEX file_size is too small");
  if (fileSize !== buffer.length) {
    throw new DexFormatError("DEX file_size does not match entry size");
  }

  const storedChecksum = buffer.readUInt32LE(8);
  const computedChecksum = adler32(buffer.subarray(12, fileSize));
  if (storedChecksum !== computedChecksum) {
    throw new DexFormatError("DEX Adler-32 checksum mismatch");
  }
  const storedSignature = buffer.subarray(12, 32);
  const computedSignature = createHash("sha1").update(buffer.subarray(32, fileSize)).digest();
  if (!storedSignature.equals(computedSignature)) {
    throw new DexFormatError("DEX SHA-1 signature mismatch");
  }

  const linkSize = buffer.readUInt32LE(44);
  const linkOff = buffer.readUInt32LE(48);
  if (linkSize > 0 && (linkOff < DEX_HEADER_SIZE || linkOff + linkSize > fileSize)) {
    throw new DexFormatError("DEX link section is outside bounds");
  }
  const mapOff = buffer.readUInt32LE(52);
  const mapSize = validateMapList(buffer, mapOff, fileSize);

  const stringIdsSize = buffer.readUInt32LE(56);
  const stringIdsOff = buffer.readUInt32LE(60);
  const typeIdsSize = buffer.readUInt32LE(64);
  const typeIdsOff = buffer.readUInt32LE(68);
  const protoIdsSize = buffer.readUInt32LE(72);
  const protoIdsOff = buffer.readUInt32LE(76);
  const fieldIdsSize = buffer.readUInt32LE(80);
  const fieldIdsOff = buffer.readUInt32LE(84);
  const methodIdsSize = buffer.readUInt32LE(88);
  const methodIdsOff = buffer.readUInt32LE(92);
  const classDefsSize = buffer.readUInt32LE(96);
  const classDefsOff = buffer.readUInt32LE(100);
  const dataSize = buffer.readUInt32LE(104);
  const dataOff = buffer.readUInt32LE(108);

  checkSection("string_ids", stringIdsOff, stringIdsSize, 4, fileSize, limits.maxDexStrings);
  if (typeIdsSize > MAX_ID_COUNT) throw new DexFormatError("type_ids count exceeds DEX format limit");
  if (protoIdsSize > MAX_ID_COUNT) throw new DexFormatError("proto_ids count exceeds DEX format limit");
  checkSection("type_ids", typeIdsOff, typeIdsSize, 4, fileSize, limits.maxDexTypes);
  checkSection("proto_ids", protoIdsOff, protoIdsSize, 12, fileSize, limits.maxDexTypes);
  checkSection("field_ids", fieldIdsOff, fieldIdsSize, 8, fileSize, limits.maxDexMethods);
  checkSection("method_ids", methodIdsOff, methodIdsSize, 8, fileSize, limits.maxDexMethods);
  checkSection("class_defs", classDefsOff, classDefsSize, 32, fileSize, limits.maxDexClasses);
  if (dataSize % 4 !== 0) throw new DexFormatError("DEX data_size is not 4-byte aligned");
  if (dataSize > 0 && (dataOff < DEX_HEADER_SIZE || dataOff + dataSize > fileSize)) {
    throw new DexFormatError("DEX data section is outside bounds");
  }

  const stringOffsets = new Uint32Array(stringIdsSize);
  for (let i = 0; i < stringIdsSize; i += 1) {
    const off = buffer.readUInt32LE(stringIdsOff + i * 4);
    if (off < DEX_HEADER_SIZE || off >= fileSize) {
      throw new DexFormatError("string_id_item offset is outside DEX bounds");
    }
    stringOffsets[i] = off;
  }
  // Mark string_ids indexes that are referenced as type descriptors so the
  // bounded string scan can tell type-table presence from string-table presence
  // without reading any string twice or spending extra budget.
  const typeDescriptorIndexes = new Uint8Array(stringIdsSize);
  for (let i = 0; i < typeIdsSize; i += 1) {
    const descriptorIdx = buffer.readUInt32LE(typeIdsOff + i * 4);
    if (descriptorIdx >= stringIdsSize) {
      throw new DexFormatError("type_id_item descriptor index is out of range");
    }
    typeDescriptorIndexes[descriptorIdx] = 1;
  }
  for (let i = 0; i < protoIdsSize; i += 1) {
    const at = protoIdsOff + i * 12;
    const shortyIdx = buffer.readUInt32LE(at);
    const returnTypeIdx = buffer.readUInt32LE(at + 4);
    const parametersOff = buffer.readUInt32LE(at + 8);
    if (shortyIdx >= stringIdsSize) {
      throw new DexFormatError("proto_id_item shorty index is out of range");
    }
    if (returnTypeIdx >= typeIdsSize) {
      throw new DexFormatError("proto_id_item return type index is out of range");
    }
    if (parametersOff !== 0 && (parametersOff < DEX_HEADER_SIZE || parametersOff + 4 > fileSize)) {
      throw new DexFormatError("proto_id_item parameters offset is outside DEX bounds");
    }
  }
  for (let i = 0; i < fieldIdsSize; i += 1) {
    const at = fieldIdsOff + i * 8;
    if (buffer.readUInt16LE(at) >= typeIdsSize || buffer.readUInt16LE(at + 2) >= typeIdsSize) {
      throw new DexFormatError("field_id_item type index is out of range");
    }
    if (buffer.readUInt32LE(at + 4) >= stringIdsSize) {
      throw new DexFormatError("field_id_item name index is out of range");
    }
  }
  for (let i = 0; i < methodIdsSize; i += 1) {
    const at = methodIdsOff + i * 8;
    if (buffer.readUInt16LE(at) >= typeIdsSize) {
      throw new DexFormatError("method_id_item class index is out of range");
    }
    if (buffer.readUInt16LE(at + 2) >= protoIdsSize) {
      throw new DexFormatError("method_id_item proto index is out of range");
    }
    if (buffer.readUInt32LE(at + 4) >= stringIdsSize) {
      throw new DexFormatError("method_id_item name index is out of range");
    }
  }

  const limitedReasons = [];
  const addLimited = (reason) => {
    if (!limitedReasons.includes(reason)) limitedReasons.push(reason);
  };

  let classCount = 0;
  let methodCount = 0;
  let methodsWithCode = 0;
  let methodsWithDebugInfo = 0;
  let sourceFileClasses = 0;
  let fieldCount = 0;
  const sourceFileIndexes = new Set();
  const seenClassDataOffsets = new Set();

  for (let i = 0; i < classDefsSize; i += 1) {
    const off = classDefsOff + i * 32;
    const classIdx = buffer.readUInt32LE(off);
    const superclassIdx = buffer.readUInt32LE(off + 8);
    const sourceFileIdx = buffer.readUInt32LE(off + 16);
    const classDataOff = buffer.readUInt32LE(off + 24);
    if (classIdx >= typeIdsSize) {
      throw new DexFormatError("class_def_item class index is out of range");
    }
    if (superclassIdx !== NO_INDEX && superclassIdx >= typeIdsSize) {
      throw new DexFormatError("class_def_item superclass index is out of range");
    }
    if (sourceFileIdx !== NO_INDEX) {
      if (sourceFileIdx >= stringIdsSize) {
        throw new DexFormatError("class_def_item source_file_idx is out of range");
      }
      sourceFileClasses += 1;
      sourceFileIndexes.add(sourceFileIdx);
    }
    classCount += 1;

    if (classDataOff === 0) continue;
    if (classDataOff < DEX_HEADER_SIZE || classDataOff >= fileSize) {
      throw new DexFormatError("class_data_item offset is outside DEX bounds");
    }
    if (seenClassDataOffsets.has(classDataOff)) {
      addLimited("duplicate class_data_item offset skipped");
      continue;
    }
    seenClassDataOffsets.add(classDataOff);
    let pos = classDataOff;
    const staticFields = readUleb128(buffer, pos, fileSize);
    pos = staticFields.next;
    const instanceFields = readUleb128(buffer, pos, fileSize);
    pos = instanceFields.next;
    const directMethods = readUleb128(buffer, pos, fileSize);
    pos = directMethods.next;
    const virtualMethods = readUleb128(buffer, pos, fileSize);
    pos = virtualMethods.next;
    const fieldTotal = staticFields.value + instanceFields.value;
    const methodTotal = directMethods.value + virtualMethods.value;
    if (fieldTotal > limits.maxDexMethods || methodTotal > limits.maxDexMethods) {
      throw new DexFormatError("class_data_item member count exceeds configured limit");
    }
    fieldCount += fieldTotal;
    if (fieldCount > limits.maxDexMethods) {
      throw new DexFormatError("field count exceeds maxDexMethods limit");
    }
    let fieldIdx = 0;
    for (let f = 0; f < fieldTotal; f += 1) {
      const diff = readUleb128(buffer, pos, fileSize);
      pos = diff.next;
      const flags = readUleb128(buffer, pos, fileSize);
      pos = flags.next;
      fieldIdx += diff.value;
      if (fieldIdx >= fieldIdsSize) {
        throw new DexFormatError("encoded_field index is out of range");
      }
    }
    for (const listCount of [directMethods.value, virtualMethods.value]) {
      let methodIdx = 0;
      for (let m = 0; m < listCount; m += 1) {
        const diff = readUleb128(buffer, pos, fileSize);
        pos = diff.next;
        const flags = readUleb128(buffer, pos, fileSize);
        pos = flags.next;
        const codeOff = readUleb128(buffer, pos, fileSize);
        pos = codeOff.next;
        methodIdx += diff.value;
        if (methodIdx >= methodIdsSize) {
          throw new DexFormatError("encoded_method index is out of range");
        }
        methodCount += 1;
        if (methodCount > limits.maxDexMethods) {
          throw new DexFormatError("method count exceeds maxDexMethods limit");
        }
        if (codeOff.value === 0) continue;
        if (codeOff.value < DEX_HEADER_SIZE || codeOff.value + 16 > fileSize) {
          throw new DexFormatError("code_item offset is outside DEX bounds");
        }
        const insnsSize = buffer.readUInt32LE(codeOff.value + 12);
        const insnsBytes = insnsSize * 2;
        if (!Number.isSafeInteger(insnsBytes) || codeOff.value + 16 + insnsBytes > fileSize) {
          throw new DexFormatError("code_item instructions are outside DEX bounds");
        }
        methodsWithCode += 1;
        const debugInfoOff = buffer.readUInt32LE(codeOff.value + 8);
        if (debugInfoOff !== 0) {
          if (debugInfoOff < DEX_HEADER_SIZE || debugInfoOff >= fileSize) {
            throw new DexFormatError("debug_info_off is outside DEX bounds");
          }
          readUleb128(buffer, debugInfoOff, fileSize);
          methodsWithDebugInfo += 1;
        }
      }
    }
  }

  let stringsScanned = 0;
  let stringsSkippedOversized = 0;
  let totalStringBytes = 0;
  let kotlinMetadata = false;
  let kotlinMetadataInStringTable = false;
  let kotlinMetadataInTypeTable = false;
  let kotlinMetadataMarkerCount = 0;
  const kotlinMetadataMarkers = [];
  const kotlinMetadataMarkerSet = new Set();
  let absolutePathCount = 0;
  const absolutePaths = [];
  const absolutePathSet = new Set();
  let absolutePathsTruncated = false;
  const sourceFiles = [];
  const sourceFileSet = new Set();
  let sourceFilesTruncated = false;
  const seenSourceIndexes = new Set();

  for (let i = 0; i < stringIdsSize; i += 1) {
    if (totalStringBytes >= limits.maxDexTotalStringBytes) {
      addLimited("string byte budget reached");
      break;
    }
    const parsed = parseStringData(buffer, stringOffsets[i], fileSize, limits.maxDexStringBytes);
    if (parsed.oversized) {
      // Charge the bounded scan window against the shared string budget so
      // many oversized strings cannot amplify CPU work without bound.
      totalStringBytes += Math.min(limits.maxDexStringBytes, parsed.bytes);
      stringsSkippedOversized += 1;
      addLimited("string length limit reached");
      continue;
    }
    if (totalStringBytes + parsed.bytes > limits.maxDexTotalStringBytes) {
      addLimited("string byte budget reached");
      break;
    }
    totalStringBytes += parsed.bytes;
    stringsScanned += 1;
    const text = parsed.text;

    if (sourceFileIndexes.has(i)) {
      seenSourceIndexes.add(i);
      const name = sanitizeSourceFileName(text);
      if (!sourceFileSet.has(name)) {
        sourceFileSet.add(name);
        if (sourceFiles.length < limits.maxDexReportedItems) {
          sourceFiles.push(name);
        } else {
          sourceFilesTruncated = true;
        }
      }
    }

    const markerLabels = kotlinMetadataLabels(text, typeDescriptorIndexes[i] === 1);
    if (markerLabels.length > 0) {
      kotlinMetadata = true;
      kotlinMetadataInStringTable = true;
      kotlinMetadataMarkerCount += 1;
      if (markerLabels.includes("type:Lkotlin/Metadata;")) kotlinMetadataInTypeTable = true;
      for (const label of markerLabels) {
        if (kotlinMetadataMarkerSet.has(label)) continue;
        kotlinMetadataMarkerSet.add(label);
        if (kotlinMetadataMarkers.length < limits.maxDexReportedItems) {
          kotlinMetadataMarkers.push(label);
        }
      }
    }

    for (const match of findAbsolutePaths(text)) {
      absolutePathCount += 1;
      const redacted = redactAbsolutePath(match);
      if (!absolutePathSet.has(redacted)) {
        absolutePathSet.add(redacted);
        if (absolutePaths.length < limits.maxDexReportedItems) {
          absolutePaths.push(redacted);
        } else {
          absolutePathsTruncated = true;
        }
      }
    }
  }
  if (seenSourceIndexes.size < sourceFileIndexes.size) {
    sourceFilesTruncated = true;
    addLimited("source file names not fully read");
  }

  return {
    parsed: true,
    error: null,
    version,
    endian: "little",
    file_size: fileSize,
    header_size: headerSize,
    checksum_valid: true,
    signature_valid: true,
    map_list_entries: mapSize,
    string_count: stringIdsSize,
    strings_scanned: stringsScanned,
    strings_skipped_oversized: stringsSkippedOversized,
    total_string_bytes_scanned: totalStringBytes,
    type_count: typeIdsSize,
    class_count: classCount,
    method_count: methodCount,
    methods_with_code: methodsWithCode,
    methods_with_debug_info: methodsWithDebugInfo,
    source_file_classes: sourceFileClasses,
    source_files: sourceFiles,
    source_files_truncated: sourceFilesTruncated,
    absolute_path_count: absolutePathCount,
    absolute_paths: absolutePaths,
    absolute_paths_truncated: absolutePathsTruncated,
    kotlin_metadata: kotlinMetadata,
    kotlin_metadata_in_string_table: kotlinMetadataInStringTable,
    kotlin_metadata_in_type_table: kotlinMetadataInTypeTable,
    kotlin_metadata_marker_count: kotlinMetadataMarkerCount,
    kotlin_metadata_markers: kotlinMetadataMarkers,
    limited_reasons: limitedReasons,
    complete: limitedReasons.length === 0
  };
}
