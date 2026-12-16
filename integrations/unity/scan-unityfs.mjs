#!/usr/bin/env node
// NREA optional Unity AssetBundle (UnityFS) metadata audit adapter (experimental).
//
// Scans a directory for UnityFS AssetBundle files (*.bundle, *.ab,
// *.assetbundle, *.unity3d, *.unityfs) or a single AssetBundle file. Parses
// only the bounded big-endian UnityFS header and, when the blocks-info table is
// uncompressed or LZ4/LZ4HC-compressed and the bundle is not flagged encrypted,
// the bounded blocks-info table (block table + directory node paths) in pure
// Node stdlib. LZ4/LZ4HC blocks-info bytes are decompressed in memory with
// strict size bounds; no data block is read, decompressed, decrypted, extracted,
// executed or rewritten, and no serialized asset content is parsed.
//
// Format notes were derived from public documentation and format descriptions:
// - Unity Manual, "AssetBundle file format reference" (Unity 6.1):
//   https://docs.unity3d.com/6000.1/Documentation/Manual/assetbundles-file-format.html
// - Unity Manual, "AssetBundle compression formats":
//   https://docs.unity.com/en-us/engine/6000.5/manual/assets-and-media/assets-managing-runtime/assetbundles-section/creating/compression-format
// - imbushuo.net, "Deep dive into UnityFS: structure and implementation":
//   https://imbushuo.net/blog/archives/505/
// - morluto/rea, docs/unityfs.md (public format/limits description):
//   https://github.com/morluto/rea/blob/main/docs/unityfs.md
// No third-party code is vendored or imported.
//
// Supported UnityFS format versions: 6, 7 and 8 (versions >= 7 align the
// header to 16 bytes before the blocks-info table, matching public format
// descriptions). Format version 9+ (different block table) and versions < 6
// are unsupported and fail closed (NREA-UNITYFS-003).
//
// Blocks-info compression modes (flags & 0x3F): 0 none, 1 LZMA, 2 LZ4,
// 3 LZ4HC, 4 LZHAM. Modes 0, 2 and 3 are parsed (LZ4/LZ4HC blocks-info is
// decompressed in memory within the declared uncompressed size and
// maxBlocksInfoBytes bound); modes 1/4 (LZMA/LZHAM), malformed LZ4 streams, or
// an encrypted/ambiguous archive flag leave the blocks-info/node table
// partial/uninspected (NREA-UNITYFS-002) -- never clean. No LZMA/LZHAM
// decompression or any decryption is attempted, and data blocks are never
// read or decompressed.
//
// Usage:
//   node integrations/unity/scan-unityfs.mjs <dir|bundle-file> [options]
//
// Exit codes: 0 pass, 1 findings at/above threshold, 2 usage or IO error.

import { createHash } from "node:crypto";
import {
  closeSync,
  createReadStream,
  existsSync,
  mkdirSync,
  openSync,
  readSync,
  readdirSync,
  statSync,
  writeFileSync
} from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const ADAPTER_NAME = "nrea-unity-assetbundle-adapter";
const ADAPTER_VERSION = "0.1.0";
const DEFAULT_FAIL_ON = "high";

export const UNITYFS_MAGIC = Buffer.from("UnityFS\0", "ascii");
export const UNITYFS_MIN_VERSION = 6;
export const UNITYFS_MAX_VERSION = 8;

export const COMPRESSION_NAMES = Object.freeze({
  0: "none",
  1: "lzma",
  2: "lz4",
  3: "lz4hc",
  4: "lzham"
});

export const DEFAULT_LIMITS = Object.freeze({
  maxBundles: 16,
  maxSearchDepth: 4,
  maxBundleBytes: 512 * 1024 * 1024,
  maxBlocksInfoBytes: 16 * 1024 * 1024,
  maxBlocks: 20000,
  maxNodes: 50000,
  maxStringLength: 4096,
  maxPathLength: 512,
  maxCompressionRatio: 100,
  maxUncompressedBytes: 4 * 1024 * 1024 * 1024,
  maxReportedNodes: 32
});

const SEVERITY_RANK = Object.freeze({ info: 0, low: 1, medium: 2, high: 3, critical: 4 });

const BUNDLE_EXTENSIONS = [".bundle", ".ab", ".assetbundle", ".unity3d", ".unityfs"];

const USAGE = `Usage: node scan-unityfs.mjs <dir|bundle-file> [options]

Options:
  --json <file>                  Write the JSON report to this path
  --fail-on <level>              info | low | medium | high | critical | none (default: ${DEFAULT_FAIL_ON})
  --max-bundles <n>              Maximum UnityFS bundles scanned in a directory (default: ${DEFAULT_LIMITS.maxBundles})
  --max-search-depth <n>         Directory recursion depth when finding bundles (default: ${DEFAULT_LIMITS.maxSearchDepth})
  --max-bundle-bytes <n>         Maximum bundle file size in bytes before skipping (default: ${DEFAULT_LIMITS.maxBundleBytes})
  --max-blocks-info-bytes <n>    Maximum blocks-info bytes read/declared (default: ${DEFAULT_LIMITS.maxBlocksInfoBytes})
  --max-blocks <n>               Maximum data blocks in blocks-info (default: ${DEFAULT_LIMITS.maxBlocks})
  --max-nodes <n>                Maximum directory nodes in blocks-info (default: ${DEFAULT_LIMITS.maxNodes})
  --max-string-length <n>        Maximum header string length in bytes (default: ${DEFAULT_LIMITS.maxStringLength})
  --max-path-length <n>          Maximum characters in a reported node path label (default: ${DEFAULT_LIMITS.maxPathLength})
  --max-compression-ratio <n>    Suspicious uncompressed/compressed ratio threshold (default: ${DEFAULT_LIMITS.maxCompressionRatio})
  --max-uncompressed-bytes <n>   Maximum declared total uncompressed data bytes before suspicion (default: ${DEFAULT_LIMITS.maxUncompressedBytes})
  --max-reported-nodes <n>       Maximum node path samples listed per bundle (default: ${DEFAULT_LIMITS.maxReportedNodes})
  -h, --help                     Show this help

Exit codes: 0 pass, 1 findings at/above threshold, 2 usage or IO error.
`;

export class UnityFsFormatError extends Error {
  constructor(message) {
    super(message);
    this.name = "UnityFsFormatError";
  }
}

function toPosix(value) {
  return String(value).split(path.sep).join("/");
}

export function normalizeEntry(raw) {
  let value = String(raw).replace(/\\/g, "/");
  // Strip drive prefix and control characters; drop traversal/dot segments before reporting.
  value = value.replace(/^[A-Za-z]:/, "").replace(/[\x00-\x1f\x7f]/g, "?");
  const segments = value
    .split("/")
    .filter((seg) => seg !== "" && seg !== "." && seg !== "..")
    .map((seg) => seg.replace(/:/g, "_"));
  return segments.length > 0 ? segments.join("/") : "unknown";
}

export function isUnsafeRawPath(raw) {
  const value = String(raw);
  if (value.length === 0) return true;
  if (/[\x00-\x1f\x7f]/.test(value)) return true;
  if (value.includes("\\")) return true;
  if (value.startsWith("/")) return true;
  if (/^[A-Za-z]:/.test(value)) return true;
  if (value.split("/").includes("..")) return true;
  return false;
}

function sanitizeText(raw, maxLength = 200) {
  const text = String(raw)
    .replace(/[\x00-\x1f\x7f]/g, "?")
    .replace(/\s+/g, " ")
    .trim();
  return text.length > maxLength ? `${text.slice(0, maxLength - 3)}...` : text;
}

export function compressionName(code) {
  return Object.prototype.hasOwnProperty.call(COMPRESSION_NAMES, code)
    ? COMPRESSION_NAMES[code]
    : `unsupported(${code})`;
}

export function parseUnityVersion(raw) {
  const match = /^(\d+)\.(\d+)(?:\.(\d+))?/.exec(String(raw));
  if (!match) return null;
  return [Number(match[1]), Number(match[2]), Number(match[3] ?? 0)];
}

function compareVersion(a, b) {
  for (let i = 0; i < 3; i += 1) {
    if ((a[i] ?? 0) !== (b[i] ?? 0)) return (a[i] ?? 0) - (b[i] ?? 0);
  }
  return 0;
}

// Public format descriptions note that archive flags changed meaning around
// Unity 2020.3.34 / 2021.3.2 / 2022.1.1: bit 0x200 became a padding flag and
// bundle encryption moved to 0x400/0x1000. Older versions used 0x200 for
// bundle encryption. Returns true/false, or null when the version is unknown.
export function usesNewArchiveFlags(versionString) {
  const v = parseUnityVersion(versionString);
  if (!v) return null;
  if (v[0] >= 2023) return true;
  if (v[0] === 2022) return compareVersion(v, [2022, 1, 1]) >= 0;
  if (v[0] === 2021) return compareVersion(v, [2021, 3, 2]) >= 0;
  if (v[0] === 2020) return compareVersion(v, [2020, 3, 34]) >= 0;
  return false;
}

function align16(value) {
  return Math.ceil(value / 16) * 16;
}

// Bounded pure-JS LZ4 block decoder used only for UnityFS blocks-info bytes.
// Output is capped at the header-declared uncompressedBlocksInfoSize (already
// checked against maxBlocksInfoBytes) and must match it exactly.
export function lz4BlockDecompress(src, expectedSize) {
  if (!Buffer.isBuffer(src)) {
    throw new UnityFsFormatError("LZ4 blocks-info input must be a Buffer");
  }
  if (!Number.isSafeInteger(expectedSize) || expectedSize <= 0) {
    throw new UnityFsFormatError("invalid LZ4 blocks-info uncompressed size");
  }
  let capacity = Math.min(expectedSize, 64 * 1024);
  let out = Buffer.allocUnsafe(capacity);
  let outPos = 0;
  const ensureCapacity = (needed) => {
    if (needed <= out.length) return;
    let next = out.length;
    while (next < needed) {
      next = Math.min(expectedSize, Math.max(next * 2, needed));
    }
    const grown = Buffer.allocUnsafe(next);
    out.copy(grown, 0, 0, outPos);
    out = grown;
  };
  let i = 0;
  const n = src.length;
  while (i < n) {
    const token = src[i];
    i += 1;
    let literalLength = token >>> 4;
    if (literalLength === 15) {
      for (;;) {
        if (i >= n) {
          throw new UnityFsFormatError("LZ4 blocks-info stream truncated in literal length");
        }
        const extra = src[i];
        i += 1;
        literalLength += extra;
        if (!Number.isSafeInteger(literalLength) || literalLength > expectedSize) {
          throw new UnityFsFormatError("LZ4 blocks-info literal length exceeds declared uncompressed size");
        }
        if (extra !== 255) break;
      }
    }
    if (i + literalLength > n) {
      throw new UnityFsFormatError("LZ4 blocks-info literal exceeds compressed input bounds");
    }
    if (outPos + literalLength > expectedSize) {
      throw new UnityFsFormatError("LZ4 blocks-info output exceeds declared uncompressed size");
    }
    ensureCapacity(outPos + literalLength);
    src.copy(out, outPos, i, i + literalLength);
    i += literalLength;
    outPos += literalLength;
    if (i >= n) break;
    if (i + 2 > n) {
      throw new UnityFsFormatError("LZ4 blocks-info stream truncated in match offset");
    }
    const offset = src[i] | (src[i + 1] << 8);
    i += 2;
    if (offset === 0 || offset > outPos) {
      throw new UnityFsFormatError("LZ4 blocks-info stream has invalid match offset");
    }
    let matchLength = (token & 0x0f) + 4;
    if ((token & 0x0f) === 15) {
      for (;;) {
        if (i >= n) {
          throw new UnityFsFormatError("LZ4 blocks-info stream truncated in match length");
        }
        const extra = src[i];
        i += 1;
        matchLength += extra;
        if (!Number.isSafeInteger(matchLength) || matchLength > expectedSize) {
          throw new UnityFsFormatError("LZ4 blocks-info match length exceeds declared uncompressed size");
        }
        if (extra !== 255) break;
      }
    }
    if (outPos + matchLength > expectedSize) {
      throw new UnityFsFormatError("LZ4 blocks-info output exceeds declared uncompressed size");
    }
    ensureCapacity(outPos + matchLength);
    for (let j = 0; j < matchLength; j += 1) {
      out[outPos] = out[outPos - offset];
      outPos += 1;
    }
  }
  if (outPos !== expectedSize) {
    throw new UnityFsFormatError(
      `LZ4 blocks-info stream decompressed to ${outPos} bytes, expected ${expectedSize}`
    );
  }
  return out.subarray(0, outPos);
}

class Cursor {
  constructor(buffer, label) {
    this.buf = buffer;
    this.pos = 0;
    this.label = label;
  }

  ensure(n) {
    if (!Number.isSafeInteger(n) || n < 0 || !Number.isSafeInteger(this.pos + n) || this.pos + n > this.buf.length) {
      throw new UnityFsFormatError(`${this.label}: unexpected end of data`);
    }
  }

  u16() {
    this.ensure(2);
    const value = this.buf.readUInt16BE(this.pos);
    this.pos += 2;
    return value;
  }

  u32() {
    this.ensure(4);
    const value = this.buf.readUInt32BE(this.pos);
    this.pos += 4;
    return value;
  }

  i64() {
    this.ensure(8);
    const value = this.buf.readBigInt64BE(this.pos);
    this.pos += 8;
    if (value < 0n || value > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new UnityFsFormatError(`${this.label}: 64-bit value is negative or exceeds safe integer range`);
    }
    return Number(value);
  }

  bytes(n) {
    this.ensure(n);
    const slice = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return slice;
  }

  cstring(maxLength) {
    const limit = Math.min(this.buf.length, this.pos + maxLength + 1);
    const nul = this.buf.indexOf(0, this.pos);
    if (nul < 0 || nul >= limit) {
      throw new UnityFsFormatError(`${this.label}: string exceeds maxStringLength ${maxLength} or is unterminated`);
    }
    const raw = this.buf.subarray(this.pos, nul);
    this.pos = nul + 1;
    return raw.toString("utf8");
  }
}

function readExact(fd, offset, length) {
  if (!Number.isSafeInteger(offset) || offset < 0 || !Number.isSafeInteger(length) || length < 0) {
    throw new UnityFsFormatError("read range is invalid");
  }
  if (length === 0) return Buffer.alloc(0);
  const buf = Buffer.alloc(length);
  let read = 0;
  while (read < length) {
    const n = readSync(fd, buf, read, length - read, offset + read);
    if (n <= 0) break;
    read += n;
  }
  if (read !== length) throw new UnityFsFormatError("unexpected end of bundle");
  return buf;
}

function validateLimits(limits) {
  const positive = [
    "maxBundles",
    "maxBundleBytes",
    "maxBlocksInfoBytes",
    "maxBlocks",
    "maxNodes",
    "maxStringLength",
    "maxPathLength",
    "maxCompressionRatio",
    "maxUncompressedBytes",
    "maxReportedNodes"
  ];
  for (const key of positive) {
    if (!Number.isInteger(limits[key]) || limits[key] <= 0) {
      throw new Error(`limit ${key} must be a positive integer`);
    }
  }
  if (!Number.isInteger(limits.maxSearchDepth) || limits.maxSearchDepth < 0) {
    throw new Error("limit maxSearchDepth must be a non-negative integer");
  }
  if (limits.maxStringLength > 32768) {
    throw new Error("limit maxStringLength must be at most 32768");
  }
  if (limits.maxPathLength > 32768) {
    throw new Error("limit maxPathLength must be at most 32768");
  }
  if (limits.maxReportedNodes > 1024) {
    throw new Error("limit maxReportedNodes must be at most 1024");
  }
}

function decodeArchiveFlags(flagsRaw, unityVersion) {
  const compressionCode = flagsRaw & 0x3f;
  const blocksAndDirectoryCombined = (flagsRaw & 0x40) !== 0;
  const blocksInfoAtEnd = (flagsRaw & 0x80) !== 0;
  const modernEncryptionBits = (flagsRaw & 0x1400) !== 0;
  const legacyBit = (flagsRaw & 0x200) !== 0;
  const newFlags = usesNewArchiveFlags(unityVersion);
  let encryptionFlag;
  let encryptionStatus;
  let blockInfoNeedPaddingAtStart = false;
  if (newFlags === true) {
    encryptionFlag = modernEncryptionBits;
    blockInfoNeedPaddingAtStart = legacyBit && !modernEncryptionBits;
    encryptionStatus = encryptionFlag ? "encrypted" : "unencrypted";
  } else if (newFlags === false) {
    encryptionFlag = legacyBit || modernEncryptionBits;
    encryptionStatus = encryptionFlag ? "encrypted" : "unencrypted";
  } else if (modernEncryptionBits) {
    encryptionFlag = true;
    encryptionStatus = "encrypted";
  } else if (legacyBit) {
    encryptionFlag = null;
    encryptionStatus = "unknown";
  } else {
    encryptionFlag = false;
    encryptionStatus = "unencrypted";
  }
  return {
    compressionCode,
    compression: compressionName(compressionCode),
    blocksAndDirectoryCombined,
    blocksInfoAtEnd,
    blockInfoNeedPaddingAtStart,
    encryptionFlag,
    encryptionStatus,
    legacyFlag0x200: legacyBit,
    modernEncryptionBits
  };
}

function parseBlocksInfo(buffer, limits) {
  const c = new Cursor(buffer, "blocks info");
  c.bytes(16); // uncompressed data hash (not verified; no data blocks are read)

  const blockCount = c.u32();
  if (blockCount > limits.maxBlocks) {
    throw new UnityFsFormatError(`block count ${blockCount} exceeds maxBlocks ${limits.maxBlocks}`);
  }
  if (blockCount === 0) {
    throw new UnityFsFormatError("blocks info declares zero data blocks");
  }
  if (blockCount > Math.floor((buffer.length - c.pos) / 10)) {
    throw new UnityFsFormatError("block table exceeds blocks info bounds");
  }
  const blockCompressionCounts = {};
  let totalUncompressed = 0;
  let totalCompressed = 0;
  let compressedBlocks = 0;
  for (let i = 0; i < blockCount; i += 1) {
    const uncompressedSize = c.u32();
    const compressedSize = c.u32();
    const blockFlags = c.u16();
    if (compressedSize === 0 && uncompressedSize > 0) {
      throw new UnityFsFormatError(`block ${i} declares compressed size 0 with non-zero uncompressed size`);
    }
    const code = blockFlags & 0x3f;
    if (code > 4) {
      throw new UnityFsFormatError(`block ${i} declares unsupported compression type ${code}`);
    }
    if (code !== 0) compressedBlocks += 1;
    const name = compressionName(code);
    blockCompressionCounts[name] = (blockCompressionCounts[name] || 0) + 1;
    totalUncompressed += uncompressedSize;
    totalCompressed += compressedSize;
    if (!Number.isSafeInteger(totalUncompressed) || !Number.isSafeInteger(totalCompressed)) {
      throw new UnityFsFormatError("blocks info sizes exceed safe integer range");
    }
  }

  const nodeCount = c.u32();
  if (nodeCount > limits.maxNodes) {
    throw new UnityFsFormatError(`node count ${nodeCount} exceeds maxNodes ${limits.maxNodes}`);
  }
  if (nodeCount > Math.floor((buffer.length - c.pos) / 21)) {
    throw new UnityFsFormatError("node table exceeds blocks info bounds");
  }
  const nodes = [];
  for (let i = 0; i < nodeCount; i += 1) {
    const offset = c.i64();
    const size = c.i64();
    const flags = c.u32();
    const rawName = c.cstring(limits.maxStringLength);
    if (!Number.isSafeInteger(offset + size) || offset + size > totalUncompressed) {
      throw new UnityFsFormatError(`node ${i} range is outside declared data stream`);
    }
    nodes.push({ offset, size, flags, rawName });
  }
  return {
    blockCount,
    nodeCount,
    totalUncompressed,
    totalCompressed,
    compressedBlocks,
    blockCompressionCounts,
    nodes
  };
}

// Exported for tests and fixture self-tests: parse the bounded UnityFS header
// and (when uncompressed and unencrypted) the blocks-info table. No data block
// is read, decompressed, decrypted, extracted or executed.
export function readUnityFsHeader(filePath, options = {}) {
  const limits = { ...DEFAULT_LIMITS, ...(options.limits || {}) };
  validateLimits(limits);
  const abs = path.resolve(filePath);
  const st = statSync(abs);
  if (st.size > limits.maxBundleBytes) {
    throw new UnityFsFormatError(`bundle size ${st.size} exceeds maxBundleBytes ${limits.maxBundleBytes}`);
  }
  if (st.size < 8) {
    throw new UnityFsFormatError("file is too small to be a UnityFS bundle");
  }
  const headerCap = Math.min(st.size, 2 * limits.maxStringLength + 128);
  const fd = openSync(abs, "r");
  try {
    const head = readExact(fd, 0, headerCap);
    if (!head.subarray(0, 8).equals(UNITYFS_MAGIC)) {
      const preview = head.subarray(0, Math.min(16, head.length)).toString("latin1");
      if (preview.startsWith("UnityWeb") || preview.startsWith("UnityRaw")) {
        throw new UnityFsFormatError("unsupported legacy bundle signature (expected UnityFS)");
      }
      throw new UnityFsFormatError("UnityFS magic not found");
    }
    const c = new Cursor(head, "header");
    c.bytes(8);
    const formatVersion = c.u32();
    if (formatVersion < UNITYFS_MIN_VERSION || formatVersion > UNITYFS_MAX_VERSION) {
      throw new UnityFsFormatError(
        `unsupported UnityFS format version ${formatVersion} (supported: ${UNITYFS_MIN_VERSION}-${UNITYFS_MAX_VERSION})`
      );
    }
    const unityVersion = sanitizeText(c.cstring(limits.maxStringLength));
    const unityRevision = sanitizeText(c.cstring(limits.maxStringLength));
    const declaredBundleSize = c.i64();
    const compressedBlocksInfoSize = c.u32();
    const uncompressedBlocksInfoSize = c.u32();
    const flagsRaw = c.u32();
    const headerEnd = c.pos;

    if (declaredBundleSize < headerEnd) {
      throw new UnityFsFormatError("declared bundle size is smaller than the header");
    }
    if (declaredBundleSize > st.size) {
      throw new UnityFsFormatError(
        `bundle is truncated (declared size ${declaredBundleSize} exceeds file size ${st.size})`
      );
    }

    const versionTuple = parseUnityVersion(unityVersion);
    const revisionTuple = parseUnityVersion(unityRevision);
    // Real Unity 6 bundles keep the legacy header unity_version "5.x.x" and
    // put the actual editor version in unity_revision; fall back to revision
    // for archive-flag semantics when unity_version is not numeric.
    const flagsVersion = versionTuple !== null ? unityVersion : unityRevision;
    const flags = decodeArchiveFlags(flagsRaw, flagsVersion);
    if (flags.compressionCode > 4) {
      throw new UnityFsFormatError(`unsupported UnityFS compression type ${flags.compressionCode}`);
    }
    if (!flags.blocksAndDirectoryCombined) {
      throw new UnityFsFormatError("bundle does not declare blocks-and-directory info (flag 0x40 clear)");
    }
    if (compressedBlocksInfoSize === 0) {
      throw new UnityFsFormatError("blocks info compressed size is zero");
    }
    if (uncompressedBlocksInfoSize === 0) {
      throw new UnityFsFormatError("blocks info uncompressed size is zero");
    }
    if (compressedBlocksInfoSize > limits.maxBlocksInfoBytes) {
      throw new UnityFsFormatError(
        `blocks info compressed size ${compressedBlocksInfoSize} exceeds maxBlocksInfoBytes ${limits.maxBlocksInfoBytes}`
      );
    }
    if (uncompressedBlocksInfoSize > limits.maxBlocksInfoBytes) {
      throw new UnityFsFormatError(
        `blocks info uncompressed size ${uncompressedBlocksInfoSize} exceeds maxBlocksInfoBytes ${limits.maxBlocksInfoBytes}`
      );
    }

    const headerVersionTuple = versionTuple ?? revisionTuple;
    const headerAligned =
      formatVersion >= 7 ||
      (headerVersionTuple !== null && compareVersion(headerVersionTuple, [2019, 4, 15]) >= 0);
    const alignedHeaderEnd = headerAligned ? align16(headerEnd) : headerEnd;
    if (alignedHeaderEnd > declaredBundleSize) {
      throw new UnityFsFormatError("aligned header extends beyond declared bundle size");
    }

    let blocksInfoOffset;
    if (flags.blocksInfoAtEnd) {
      blocksInfoOffset = declaredBundleSize - compressedBlocksInfoSize;
      if (blocksInfoOffset < alignedHeaderEnd) {
        throw new UnityFsFormatError("blocks info range overlaps the header or is outside bundle bounds");
      }
    } else {
      blocksInfoOffset = alignedHeaderEnd;
      if (blocksInfoOffset + compressedBlocksInfoSize > declaredBundleSize) {
        throw new UnityFsFormatError("blocks info range extends beyond declared bundle size (truncated)");
      }
    }
    if (blocksInfoOffset + compressedBlocksInfoSize > st.size) {
      throw new UnityFsFormatError("blocks info range extends beyond file size (truncated)");
    }

    const blocksInfoRatio =
      compressedBlocksInfoSize > 0
        ? uncompressedBlocksInfoSize / compressedBlocksInfoSize
        : uncompressedBlocksInfoSize > 0
          ? Infinity
          : 1;

    const base = {
      signature: "UnityFS",
      format_version: formatVersion,
      unity_version: unityVersion,
      unity_revision: unityRevision,
      declared_bundle_size: declaredBundleSize,
      compressed_blocks_info_size: compressedBlocksInfoSize,
      uncompressed_blocks_info_size: uncompressedBlocksInfoSize,
      flags_raw: flagsRaw,
      compression: flags.compression,
      compression_code: flags.compressionCode,
      blocks_info_at_end: flags.blocksInfoAtEnd,
      blocks_and_directory_combined: flags.blocksAndDirectoryCombined,
      block_info_need_padding_at_start: flags.blockInfoNeedPaddingAtStart,
      encryption_status: flags.encryptionStatus,
      encryption_flag: flags.encryptionFlag,
      blocks_info_offset: blocksInfoOffset,
      blocks_info_ratio: blocksInfoRatio,
      blocks_info_readable: false,
      complete: false,
      limited_reasons: [],
      trailing_bytes: st.size - declaredBundleSize,
      data_area_start: null,
      block_count: null,
      blocks_total_uncompressed: null,
      blocks_total_compressed: null,
      compressed_blocks: null,
      block_compression_counts: null,
      compression_ratio: null,
      node_count: null,
      node_paths: [],
      node_paths_truncated: false,
      unsafe_node_count: 0,
      unsafe_node_paths: [],
      unsafe_node_paths_truncated: false,
      suspicious_ratio: blocksInfoRatio > limits.maxCompressionRatio,
      suspicious_uncompressed_size: false
    };

    const finalizePartial = () => {
      if (flags.blocksInfoAtEnd) {
        base.data_area_start = alignedHeaderEnd;
      } else {
        let dataStart = blocksInfoOffset + compressedBlocksInfoSize;
        if (flags.blockInfoNeedPaddingAtStart) dataStart = align16(dataStart);
        base.data_area_start = dataStart;
      }
      if (base.data_area_start > declaredBundleSize) {
        throw new UnityFsFormatError("data area starts beyond declared bundle size");
      }
      return base;
    };

    const lz4BlocksInfo = flags.compressionCode === 2 || flags.compressionCode === 3;
    const readable =
      flags.encryptionStatus === "unencrypted" && (flags.compressionCode === 0 || lz4BlocksInfo);
    if (!readable) {
      if (flags.compressionCode !== 0) base.limited_reasons.push("blocks-info-compressed");
      if (flags.encryptionStatus === "encrypted") base.limited_reasons.push("bundle-encrypted");
      if (flags.encryptionStatus === "unknown") base.limited_reasons.push("encryption-status-unknown");
      return finalizePartial();
    }

    let blocksInfoBuf;
    if (lz4BlocksInfo) {
      const compressedBuf = readExact(fd, blocksInfoOffset, compressedBlocksInfoSize);
      try {
        blocksInfoBuf = lz4BlockDecompress(compressedBuf, uncompressedBlocksInfoSize);
      } catch (err) {
        if (!(err instanceof UnityFsFormatError)) throw err;
        base.limited_reasons.push("blocks-info-decompression-failed");
        return finalizePartial();
      }
    } else {
      if (compressedBlocksInfoSize !== uncompressedBlocksInfoSize) {
        throw new UnityFsFormatError("uncompressed blocks info declares mismatched compressed/uncompressed sizes");
      }
      blocksInfoBuf = readExact(fd, blocksInfoOffset, compressedBlocksInfoSize);
    }
    const parsed = parseBlocksInfo(blocksInfoBuf, limits);
    let dataStart = flags.blocksInfoAtEnd ? alignedHeaderEnd : blocksInfoOffset + compressedBlocksInfoSize;
    if (flags.blockInfoNeedPaddingAtStart) dataStart = align16(dataStart);
    if (dataStart > declaredBundleSize) {
      throw new UnityFsFormatError("data area starts beyond declared bundle size");
    }
    if (dataStart + parsed.totalCompressed > declaredBundleSize) {
      throw new UnityFsFormatError("data blocks extend beyond declared bundle size (truncated)");
    }

    const compressionRatio =
      parsed.totalCompressed > 0
        ? parsed.totalUncompressed / parsed.totalCompressed
        : parsed.totalUncompressed > 0
          ? Infinity
          : 1;

    base.blocks_info_readable = true;
    base.complete = true;
    base.data_area_start = dataStart;
    base.block_count = parsed.blockCount;
    base.blocks_total_uncompressed = parsed.totalUncompressed;
    base.blocks_total_compressed = parsed.totalCompressed;
    base.compressed_blocks = parsed.compressedBlocks;
    base.block_compression_counts = parsed.blockCompressionCounts;
    base.compression_ratio = compressionRatio;
    base.node_count = parsed.nodeCount;
    base.suspicious_ratio = base.suspicious_ratio || compressionRatio > limits.maxCompressionRatio;
    base.suspicious_uncompressed_size = parsed.totalUncompressed > limits.maxUncompressedBytes;

    let unsafeCount = 0;
    for (const node of parsed.nodes) {
      const raw = node.rawName;
      const tooLong = raw.length > limits.maxPathLength;
      const unsafe = isUnsafeRawPath(raw) || tooLong;
      let label = normalizeEntry(raw);
      if (label.length > limits.maxPathLength) {
        label = `${label.slice(0, Math.max(1, limits.maxPathLength - 3))}...`;
      }
      if (base.node_paths.length < limits.maxReportedNodes) {
        base.node_paths.push(label);
      } else {
        base.node_paths_truncated = true;
      }
      if (unsafe) {
        unsafeCount += 1;
        if (base.unsafe_node_paths.length < limits.maxReportedNodes) {
          base.unsafe_node_paths.push(label);
        } else {
          base.unsafe_node_paths_truncated = true;
        }
      }
    }
    base.unsafe_node_count = unsafeCount;
    return base;
  } finally {
    try {
      closeSync(fd);
    } catch {
      // ignore close errors
    }
  }
}

function sha256File(filePath) {
  return new Promise((resolve, reject) => {
    const hash = createHash("sha256");
    const stream = createReadStream(filePath);
    stream.on("error", reject);
    stream.on("data", (chunk) => hash.update(chunk));
    stream.on("end", () => resolve(hash.digest("hex")));
  });
}

function makeFinding(ruleId, severity, title, category, findingPath, evidence, remediation) {
  return {
    id: `${ruleId}:${findingPath}`,
    rule_id: ruleId,
    title,
    severity,
    category,
    path: findingPath,
    origin: ADAPTER_NAME,
    evidence,
    remediation
  };
}

function emptyBundleRecord(label) {
  return {
    path: label,
    bytes: 0,
    sha256: null,
    signature: null,
    format_version: null,
    unity_version: null,
    unity_revision: null,
    declared_bundle_size: null,
    compressed_blocks_info_size: null,
    uncompressed_blocks_info_size: null,
    flags_raw: null,
    compression: null,
    compression_code: null,
    blocks_info_at_end: null,
    blocks_and_directory_combined: null,
    block_info_need_padding_at_start: null,
    encryption_status: null,
    encryption_flag: null,
    blocks_info_offset: null,
    blocks_info_ratio: null,
    blocks_info_readable: false,
    complete: false,
    limited_reasons: [],
    trailing_bytes: 0,
    data_area_start: null,
    block_count: null,
    blocks_total_uncompressed: null,
    blocks_total_compressed: null,
    compressed_blocks: null,
    block_compression_counts: null,
    compression_ratio: null,
    node_count: null,
    node_paths: [],
    node_paths_truncated: false,
    unsafe_node_count: 0,
    unsafe_node_paths: [],
    unsafe_node_paths_truncated: false,
    suspicious_ratio: false,
    suspicious_uncompressed_size: false,
    error: null
  };
}

async function scanBundle(bundle, limits) {
  const record = emptyBundleRecord(bundle.label);
  const findings = [];
  const notes = [];

  const fail = (message) => {
    record.error = message;
    notes.push(`bundle could not be audited: ${bundle.label} (${message})`);
    findings.push(
      makeFinding(
        "NREA-UNITYFS-003",
        "high",
        "Unity AssetBundle could not be audited",
        "audit-coverage",
        bundle.label,
        `Bundle metadata was not audited (fail-closed): ${message}. No content or exposure claim is made for this bundle.`,
        "Re-run the audit on an intact UnityFS AssetBundle (format version 6-8) within the configured --max-* bounds, or inspect the build pipeline that produced this bundle. Compressed or encrypted bundles are reported as partial/uninspected, not clean."
      )
    );
    return { bundle: record, findings, notes };
  };

  let st;
  try {
    st = statSync(bundle.abs);
  } catch {
    return fail("bundle could not be stat'ed");
  }
  record.bytes = st.size;

  if (st.size > limits.maxBundleBytes) {
    record.error = "bundle exceeds maxBundleBytes limit";
    notes.push(
      `bundle skipped (${st.size} bytes exceeds maxBundleBytes ${limits.maxBundleBytes}): ${bundle.label}`
    );
    findings.push(
      makeFinding(
        "NREA-UNITYFS-003",
        "high",
        "Unity AssetBundle could not be audited",
        "audit-coverage",
        bundle.label,
        `Bundle size ${st.size} bytes exceeds maxBundleBytes ${limits.maxBundleBytes}; it was not hashed or inspected.`,
        "Audit a smaller/repacked bundle or raise --max-bundle-bytes deliberately; the bundle was not inspected."
      )
    );
    return { bundle: record, findings, notes };
  }

  try {
    record.sha256 = await sha256File(bundle.abs);
  } catch {
    return fail("bundle could not be hashed");
  }

  let parsed;
  try {
    parsed = readUnityFsHeader(bundle.abs, { limits });
  } catch (err) {
    if (err instanceof UnityFsFormatError) return fail(err.message);
    return fail("bundle could not be read or parsed");
  }

  for (const key of [
    "signature",
    "format_version",
    "unity_version",
    "unity_revision",
    "declared_bundle_size",
    "compressed_blocks_info_size",
    "uncompressed_blocks_info_size",
    "flags_raw",
    "compression",
    "compression_code",
    "blocks_info_at_end",
    "blocks_and_directory_combined",
    "block_info_need_padding_at_start",
    "encryption_status",
    "encryption_flag",
    "blocks_info_offset",
    "blocks_info_ratio",
    "blocks_info_readable",
    "complete",
    "limited_reasons",
    "trailing_bytes",
    "data_area_start",
    "block_count",
    "blocks_total_uncompressed",
    "blocks_total_compressed",
    "compressed_blocks",
    "block_compression_counts",
    "compression_ratio",
    "node_count",
    "node_paths",
    "node_paths_truncated",
    "unsafe_node_count",
    "unsafe_node_paths",
    "unsafe_node_paths_truncated",
    "suspicious_ratio",
    "suspicious_uncompressed_size"
  ]) {
    record[key] = parsed[key];
  }

  if (record.trailing_bytes > 0) {
    notes.push(
      `bundle ${bundle.label}: ${record.trailing_bytes} trailing byte(s) follow the declared bundle size and were ignored`
    );
  }

  const nodeSample =
    record.node_paths.length > 0
      ? record.node_paths.slice(0, 8).join(", ") + (record.node_count > 8 ? ", ..." : "")
      : "(none)";

  if (record.complete) {
    const compressionNote =
      record.compression === "none"
        ? "blocks-info compression none"
        : `blocks-info compression ${record.compression} (decompressed in memory for metadata parsing only)`;
    findings.push(
      makeFinding(
        "NREA-UNITYFS-001",
        "medium",
        "Unencrypted UnityFS AssetBundle metadata is readable",
        "bundle-exposure",
        bundle.label,
        `UnityFS format ${record.format_version} (Unity ${record.unity_version}, revision ${record.unity_revision}) ` +
          `declares ${record.block_count} block(s), ${record.node_count} node(s), ${record.declared_bundle_size} declared bytes ` +
          `(${record.blocks_total_uncompressed} uncompressed data bytes, ${record.blocks_total_compressed} stored bytes); ` +
          `${compressionNote}, encryption status ${record.encryption_status}, so blocks-info metadata and node paths are readable without a key. ` +
          `Node path sample (sanitized): ${nodeSample}. Data blocks were not read, decompressed, decrypted or extracted.`,
        "Treat every shipped AssetBundle as client-visible: ship only client-safe assets, keep authoritative logic and secrets on a server you control, and do not rely on AssetBundle compression or encryption as DRM."
      )
    );
  } else {
    const reasonLabels = record.limited_reasons.join(", ");
    const compressionLabel = record.compression;
    findings.push(
      makeFinding(
        "NREA-UNITYFS-002",
        "info",
        "UnityFS AssetBundle metadata is compressed or encrypted (partial inspection)",
        "bundle-encryption",
        bundle.label,
        `UnityFS format ${record.format_version} (Unity ${record.unity_version}, revision ${record.unity_revision}) ` +
          `declares blocks-info compression ${compressionLabel} and encryption status ${record.encryption_status} ` +
          `(blocks-info ${record.compressed_blocks_info_size} stored / ${record.uncompressed_blocks_info_size} uncompressed bytes, ` +
          `bundle ${record.declared_bundle_size} bytes); limited reasons: ${reasonLabels}. ` +
          `The blocks-info/node table was not parsed (unsupported compression, failed decompression, or encryption/unknown status) and data blocks were not inspected.`,
        "Informational: AssetBundle compression and bundle encryption are not DRM; client keys and decoders are extractable. Keep authoritative logic and secrets server-side and ship only client-safe assets."
      )
    );
    notes.push(
      `bundle ${bundle.label}: blocks-info/node table was not parsed (${reasonLabels}); header facts only`
    );
  }

  if (record.suspicious_ratio || record.suspicious_uncompressed_size) {
    const ratioText = Number.isFinite(record.blocks_info_ratio)
      ? record.blocks_info_ratio.toFixed(2)
      : "unbounded";
    const dataRatioText =
      record.compression_ratio === null
        ? "not available"
        : Number.isFinite(record.compression_ratio)
          ? record.compression_ratio.toFixed(2)
          : "unbounded";
    const parts = [];
    if (record.suspicious_ratio) {
      parts.push(
        `uncompressed/compressed ratio exceeds maxCompressionRatio ${limits.maxCompressionRatio} ` +
          `(blocks-info ratio ${ratioText}, data ratio ${dataRatioText})`
      );
    }
    if (record.suspicious_uncompressed_size) {
      parts.push(
        `declared uncompressed data ${record.blocks_total_uncompressed} bytes exceeds maxUncompressedBytes ${limits.maxUncompressedBytes}`
      );
    }
    findings.push(
      makeFinding(
        "NREA-UNITYFS-004",
        "medium",
        "Suspicious UnityFS compression ratio or declared uncompressed size",
        "compression-bomb-suspicion",
        bundle.label,
        `UnityFS format ${record.format_version}: ${parts.join("; ")}. Data blocks were not decompressed, so this is a metadata heuristic only.`,
        "Inspect the bundle source and build pipeline; verify the declared sizes are legitimate and not a decompression bomb. Raise --max-compression-ratio or --max-uncompressed-bytes only deliberately."
      )
    );
  }

  if (record.unsafe_node_count > 0) {
    const unsafeSample = record.unsafe_node_paths.slice(0, 8).join(", ");
    findings.push(
      makeFinding(
        "NREA-UNITYFS-005",
        "medium",
        "Unsafe node path in UnityFS AssetBundle directory",
        "unsafe-path",
        bundle.label,
        `${record.unsafe_node_count} node path(s) are absolute, contain traversal/backslashes/control characters or exceed maxPathLength ${limits.maxPathLength}; sanitized sample: ${unsafeSample}${record.unsafe_node_paths_truncated ? " (list truncated)" : ""}.`,
        "Rebuild the AssetBundle with clean relative node paths and audit the build pipeline that produced the directory table."
      )
    );
  }

  return { bundle: record, findings, notes };
}

function discoverBundles(target, maxSearchDepth, maxBundles) {
  const found = [];
  const maxCandidates = Math.max(64, maxBundles * 4);
  let truncated = false;
  const walk = (dirAbs, relPrefix, depth) => {
    if (depth > maxSearchDepth || truncated) return;
    let entries;
    try {
      entries = readdirSync(dirAbs, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name, "en"));
    for (const dirent of entries) {
      if (truncated) return;
      if (dirent.isSymbolicLink()) continue;
      const abs = path.join(dirAbs, dirent.name);
      const rel = relPrefix ? `${relPrefix}/${dirent.name}` : dirent.name;
      if (dirent.isDirectory()) {
        if (dirent.name === ".git") continue;
        if (depth + 1 <= maxSearchDepth) walk(abs, rel, depth + 1);
      } else if (dirent.isFile()) {
        const lower = dirent.name.toLowerCase();
        if (BUNDLE_EXTENSIONS.some((ext) => lower.endsWith(ext))) {
          if (found.length >= maxCandidates) {
            truncated = true;
            return;
          }
          found.push({ abs, label: normalizeEntry(rel) });
        }
      }
    }
  };
  walk(target, "", 0);
  found.sort((a, b) => a.label.localeCompare(b.label, "en"));
  return { found, truncated };
}

export function summarizeFindings(findings) {
  const summary = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: findings.length };
  for (const finding of findings) {
    if (Object.prototype.hasOwnProperty.call(summary, finding.severity)) {
      summary[finding.severity] += 1;
    }
  }
  return summary;
}

export function countAtOrAbove(findings, failOn) {
  if (failOn === "none") return 0;
  const threshold = SEVERITY_RANK[failOn];
  return findings.filter((finding) => SEVERITY_RANK[finding.severity] >= threshold).length;
}

export async function scanRelease(targetInput, options = {}) {
  const limits = { ...DEFAULT_LIMITS, ...(options.limits || {}) };
  validateLimits(limits);
  const target = path.resolve(targetInput);
  if (!existsSync(target)) throw new Error(`target not found: ${targetInput}`);
  const targetStat = statSync(target);
  if (!targetStat.isDirectory() && !targetStat.isFile()) {
    throw new Error("target must be a directory or a UnityFS AssetBundle file");
  }

  let targetKind;
  let bundleFiles;
  const notes = [];
  if (targetStat.isDirectory()) {
    targetKind = "assetbundle-directory";
    const discovered = discoverBundles(target, limits.maxSearchDepth, limits.maxBundles);
    bundleFiles = discovered.found;
    if (discovered.truncated) {
      notes.push(
        `bundle discovery candidate cap reached (${bundleFiles.length} candidates, max-bundles ${limits.maxBundles})`
      );
    }
  } else {
    targetKind = "assetbundle-file";
    bundleFiles = [{ abs: target, label: normalizeEntry(path.basename(target)) }];
  }

  const bundlesFound = bundleFiles.length;
  const selected = bundleFiles.slice(0, limits.maxBundles);
  const bundlesTruncated = bundlesFound > selected.length || notes.some((n) => n.includes("candidate cap reached"));
  const bundles = [];
  const findings = [];

  if (bundlesTruncated) {
    notes.push(
      `bundle limit reached: scanned ${selected.length} of ${bundlesFound} UnityFS bundle files ` +
        `(--max-bundles ${limits.maxBundles})`
    );
  }
  if (bundlesFound === 0 && targetStat.isDirectory()) {
    notes.push("no UnityFS bundle files found under target");
  }

  for (const bundle of selected) {
    const result = await scanBundle(bundle, limits);
    bundles.push(result.bundle);
    findings.push(...result.findings);
    notes.push(...result.notes);
  }

  findings.sort(
    (a, b) => a.path.localeCompare(b.path, "en") || a.rule_id.localeCompare(b.rule_id, "en")
  );

  return {
    schema_version: "1.0",
    tool: { name: ADAPTER_NAME, version: ADAPTER_VERSION },
    generated_utc: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
    experimental: true,
    root_label: path.basename(target),
    target_kind: targetKind,
    limits: { ...limits },
    bundles_found: bundlesFound,
    bundles_scanned: bundles.length,
    bundles_truncated: bundlesTruncated,
    bundles,
    findings,
    summary: summarizeFindings(findings),
    notes
  };
}

function parsePositiveInt(value, flag, allowZero = false) {
  const n = Number(value);
  if (!Number.isInteger(n) || n < 0 || (!allowZero && n === 0)) {
    throw new Error(`${flag} expects a ${allowZero ? "non-negative" : "positive"} integer`);
  }
  return n;
}

function parseCliArgs(argv) {
  const opts = {
    target: null,
    json: null,
    failOn: DEFAULT_FAIL_ON,
    limits: {},
    help: false
  };
  const limitFlags = {
    "--max-bundles": ["maxBundles", false],
    "--max-search-depth": ["maxSearchDepth", true],
    "--max-bundle-bytes": ["maxBundleBytes", false],
    "--max-blocks-info-bytes": ["maxBlocksInfoBytes", false],
    "--max-blocks": ["maxBlocks", false],
    "--max-nodes": ["maxNodes", false],
    "--max-string-length": ["maxStringLength", false],
    "--max-path-length": ["maxPathLength", false],
    "--max-compression-ratio": ["maxCompressionRatio", false],
    "--max-uncompressed-bytes": ["maxUncompressedBytes", false],
    "--max-reported-nodes": ["maxReportedNodes", false]
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const takeValue = () => {
      if (i + 1 >= argv.length) throw new Error(`missing value for ${arg}`);
      i += 1;
      return argv[i];
    };
    if (arg === "-h" || arg === "--help") {
      opts.help = true;
    } else if (arg === "--json") {
      opts.json = takeValue();
    } else if (arg === "--fail-on" || arg === "--fail-on-severity") {
      opts.failOn = takeValue().trim().toLowerCase();
    } else if (Object.prototype.hasOwnProperty.call(limitFlags, arg)) {
      const [key, allowZero] = limitFlags[arg];
      opts.limits[key] = parsePositiveInt(takeValue(), arg, allowZero);
    } else if (arg.startsWith("-")) {
      throw new Error(`unknown option ${arg}`);
    } else if (opts.target === null) {
      opts.target = arg;
    } else {
      throw new Error(`unexpected argument ${arg}`);
    }
  }
  return opts;
}

export async function runCli(argv) {
  let opts;
  try {
    opts = parseCliArgs(argv);
  } catch (err) {
    process.stderr.write(`scan-unityfs: ${err.message}\n\n${USAGE}`);
    return 2;
  }
  if (opts.help) {
    process.stdout.write(USAGE);
    return 0;
  }
  if (!opts.target) {
    process.stderr.write(`scan-unityfs: missing <dir|bundle-file>\n\n${USAGE}`);
    return 2;
  }
  if (opts.failOn !== "none" && !Object.prototype.hasOwnProperty.call(SEVERITY_RANK, opts.failOn)) {
    process.stderr.write(
      "scan-unityfs: unknown --fail-on (expected: info, low, medium, high, critical, none)\n"
    );
    return 2;
  }

  try {
    const report = await scanRelease(opts.target, { limits: opts.limits });
    if (opts.json) {
      const outPath = path.resolve(opts.json);
      mkdirSync(path.dirname(outPath), { recursive: true });
      writeFileSync(outPath, `${JSON.stringify(report, null, 2)}\n`, "utf8");
    }

    const s = report.summary;
    process.stdout.write(
      `unity-assetbundle-adapter (experimental): ${report.bundles_scanned}/${report.bundles_found} bundle(s), ` +
        `${s.total} finding(s) [critical=${s.critical} high=${s.high} medium=${s.medium} low=${s.low} info=${s.info}]\n`
    );
    for (const bundle of report.bundles) {
      const state = bundle.error
        ? `error: ${bundle.error}`
        : bundle.complete
          ? "complete metadata"
          : `partial (${bundle.limited_reasons.join(", ")})`;
      process.stdout.write(
        `  bundle ${bundle.path}: format=${bundle.format_version ?? "?"} compression=${bundle.compression ?? "?"} ` +
          `encryption=${bundle.encryption_status ?? "?"} blocks=${bundle.block_count ?? "?"} nodes=${bundle.node_count ?? "?"} ${state}\n`
      );
    }
    for (const finding of report.findings) {
      process.stdout.write(`  - [${finding.severity}] ${finding.rule_id} ${finding.path}: ${finding.title}\n`);
    }
    for (const note of report.notes) process.stdout.write(`  note: ${note}\n`);
    if (opts.json) process.stdout.write(`report: ${toPosix(opts.json)}\n`);

    const failing = countAtOrAbove(report.findings, opts.failOn);
    if (failing > 0) {
      process.stderr.write(
        `unity-assetbundle-adapter: ${failing} finding(s) at or above severity "${opts.failOn}"\n`
      );
      return 1;
    }
    return 0;
  } catch (err) {
    process.stderr.write(`unity-assetbundle-adapter: ${err.message}\n`);
    return 2;
  }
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
  process.exitCode = await runCli(process.argv.slice(2));
}
