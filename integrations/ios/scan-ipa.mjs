#!/usr/bin/env node
// NREA optional iOS IPA release-audit adapter (experimental).
//
// Scans a release directory for *.ipa files (or a single .ipa file). An IPA is
// a ZIP archive with Payload/<App>.app/... entries. This adapter parses the
// ZIP central directory in memory with Node stdlib only, lists entries bounded,
// verifies CRC-32 for inspected entries, flags shipped sources, source maps,
// debug symbols, .env/dev configs, internal notes, unsafe entry paths and
// credential-like text patterns, conservatively parses Info.plist and embedded
// provisioning profiles (XML and binary plist), and records framework/plugin/
// Mach-O binary metadata. Archive contents are never extracted to disk.
//
// Supported ZIP layout: classic ZIP (single disk, stored and deflated entries,
// CRC-32 checked). ZIP64, multi-disk archives, encrypted entries, unsupported
// compression methods, entries above the size/ratio/byte budgets, duplicate
// entry names and CRC mismatches are reported as uninspected/limited (never as
// clean). Corrupt/truncated archives fail closed with NREA-IOS-018.
//
// Usage:
//   node integrations/ios/scan-ipa.mjs <release-dir|app.ipa> [options]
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
import { inflateRawSync } from "node:zlib";

const ADAPTER_NAME = "nrea-ios-ipa-adapter";
const ADAPTER_VERSION = "0.1.0";
const DEFAULT_FAIL_ON = "high";

export const DEFAULT_LIMITS = Object.freeze({
  maxArchives: 16,
  maxSearchDepth: 4,
  maxEntries: 50000,
  maxEntryBytes: 16 * 1024 * 1024,
  maxTotalInspectedBytes: 64 * 1024 * 1024,
  maxCompressionRatio: 100,
  maxTextFiles: 200,
  maxTextBytes: 256 * 1024,
  maxTotalTextBytes: 2 * 1024 * 1024,
  maxPlistBytes: 2 * 1024 * 1024,
  maxArchiveBytes: 256 * 1024 * 1024,
  maxCentralDirectoryBytes: 64 * 1024 * 1024,
  maxPathLength: 512
});

const SEVERITY_RANK = Object.freeze({ info: 0, low: 1, medium: 2, high: 3, critical: 4 });

const TEXT_EXTENSIONS = new Set([
  ".txt", ".md", ".json", ".xml", ".config", ".conf", ".js", ".mjs", ".cjs", ".ts", ".tsx",
  ".jsx", ".swift", ".m", ".mm", ".h", ".cpp", ".cc", ".c", ".py", ".html", ".css", ".yml",
  ".yaml", ".toml", ".ini", ".properties", ".env", ".log", ".map", ".plist", ".strings"
]);

const SHIPPED_SOURCE_EXTENSIONS = [
  ".swift", ".m", ".mm", ".h", ".hpp", ".hh", ".hxx", ".c", ".cc", ".cpp", ".cxx", ".js",
  ".mjs", ".cjs", ".jsx", ".ts", ".tsx"
];

// Content patterns are reported with the matched value redacted; never echo the value.
const CONTENT_PATTERNS = [
  {
    key: "private-key",
    label: "PEM private-key header",
    severity: "critical",
    re: /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----/
  },
  {
    key: "cloud-key",
    label: "cloud access key pattern",
    severity: "critical",
    re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/
  },
  {
    key: "google-api-key",
    label: "Google API key pattern",
    severity: "high",
    re: /\bAIza[0-9A-Za-z_-]{30,}\b/
  },
  {
    key: "secret-assignment",
    label: "secret-like assignment",
    severity: "high",
    re: /\b(?:api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token)\b\s*[:=]\s*["'][^"'\s<>{}$]{12,}["']/i
  }
];

// Known synthetic placeholder used by the NREA fixtures; informational only.
const DEMO_MARKER_RE = /DEMO_ONLY_NOT_A_REAL_SECRET_\d{4}/;

const USAGE = `Usage: node scan-ipa.mjs <release-dir|app.ipa> [options]

Options:
  --json <file>                    Write the JSON report to this path
  --fail-on <level>                info | low | medium | high | critical | none (default: ${DEFAULT_FAIL_ON})
  --max-archives <n>               Maximum .ipa archives to scan (default: ${DEFAULT_LIMITS.maxArchives})
  --max-search-depth <n>           Directory recursion depth when finding .ipa files (default: ${DEFAULT_LIMITS.maxSearchDepth})
  --max-entries <n>                Maximum ZIP entries audited per archive (default: ${DEFAULT_LIMITS.maxEntries})
  --max-entry-bytes <n>            Maximum uncompressed bytes per inspected entry (default: ${DEFAULT_LIMITS.maxEntryBytes})
  --max-total-inspected-bytes <n>  Maximum uncompressed bytes decompressed per archive (default: ${DEFAULT_LIMITS.maxTotalInspectedBytes})
  --max-compression-ratio <n>      Maximum uncompressed/compressed ratio for inspected entries (default: ${DEFAULT_LIMITS.maxCompressionRatio})
  --max-text-files <n>             Maximum text entries extracted in memory (default: ${DEFAULT_LIMITS.maxTextFiles})
  --max-text-bytes <n>             Maximum bytes extracted per text entry (default: ${DEFAULT_LIMITS.maxTextBytes})
  --max-total-text-bytes <n>       Maximum text bytes extracted per archive (default: ${DEFAULT_LIMITS.maxTotalTextBytes})
  --max-plist-bytes <n>            Maximum Info.plist / provisioning profile bytes parsed (default: ${DEFAULT_LIMITS.maxPlistBytes})
  --max-archive-bytes <n>          Maximum archive file size in bytes before skipping (default: ${DEFAULT_LIMITS.maxArchiveBytes})
  --max-central-directory-bytes <n> Maximum ZIP central directory bytes read (default: ${DEFAULT_LIMITS.maxCentralDirectoryBytes})
  --max-path-length <n>            Maximum characters in an entry path label (default: ${DEFAULT_LIMITS.maxPathLength})
  -h, --help                       Show this help

Exit codes: 0 pass, 1 findings at/above threshold, 2 usage or IO error.
`;

export class ZipFormatError extends Error {
  constructor(message) {
    super(message);
    this.name = "ZipFormatError";
  }
}

export class PlistFormatError extends Error {
  constructor(message) {
    super(message);
    this.name = "PlistFormatError";
  }
}

function emptyTextStats() {
  return {
    files_scanned: 0,
    bytes_scanned: 0,
    skipped_size_limit: 0,
    skipped_file_budget: 0,
    skipped_byte_budget: 0,
    skipped_read_error: 0
  };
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

function basenameOf(entry) {
  const parts = String(entry).split("/");
  return parts[parts.length - 1].toLowerCase();
}

export function isSourceMapEntry(entry) {
  return String(entry).toLowerCase().endsWith(".map");
}

export function isShippedSourceEntry(entry) {
  const lower = String(entry).toLowerCase();
  if (lower.endsWith(".map")) return false;
  return SHIPPED_SOURCE_EXTENSIONS.some((ext) => lower.endsWith(ext));
}

export function debugSymbolInfo(entry) {
  const lower = String(entry).toLowerCase();
  const base = basenameOf(lower);
  if (lower.split("/").some((seg) => seg.endsWith(".dsym"))) {
    return { severity: "high", kind: "dsym" };
  }
  if (lower.endsWith(".dsym")) return { severity: "high", kind: "dsym" };
  if (lower.endsWith(".pdb")) return { severity: "high", kind: "pdb" };
  if (lower.endsWith(".debug") || lower.endsWith(".dbg") || lower.endsWith(".sym")) {
    return { severity: "medium", kind: "symbol" };
  }
  void base;
  return null;
}

export function isEnvEntry(entry) {
  const base = basenameOf(entry);
  return base === ".env" || base.endsWith(".env") || base.startsWith(".env.");
}

export function devConfigInfo(entry) {
  const base = basenameOf(entry);
  if (base === "googleservice-info.plist") {
    return { severity: "medium", kind: "google-service-info" };
  }
  if (
    /^(?:application[-_.])?(?:dev|development|staging|test|local)(?:[-_.][^/]*)?\.(?:json|plist|properties|ya?ml|xml|ini|conf)$/.test(
      base
    )
  ) {
    return { severity: "medium", kind: "dev-config" };
  }
  return null;
}

export function isInternalDocEntry(entry) {
  const lower = String(entry).toLowerCase();
  const base = basenameOf(lower);
  if (
    base === "dev-notes.md" ||
    base === "design-notes.md" ||
    base.endsWith("-internal.md") ||
    base.endsWith(".internal.md") ||
    base.startsWith("internal-")
  ) {
    return true;
  }
  return /(?:^|\/)internal\//.test(lower);
}

export function isTextLikeEntry(entry) {
  if (isEnvEntry(entry)) return true;
  const base = basenameOf(entry);
  const dot = base.lastIndexOf(".");
  if (dot < 0) return false;
  return TEXT_EXTENSIONS.has(base.slice(dot));
}

function isInfoPlistLabel(label) {
  return basenameOf(label) === "info.plist";
}

function isProvisioningProfileLabel(label) {
  return basenameOf(label) === "embedded.mobileprovision";
}

function appBundleRootOf(label) {
  const match = /^(Payload\/[^/]+\.app)(?:\/|$)/i.exec(String(label));
  return match ? match[1] : null;
}

function isFrameworkBinaryLabel(label, bundleRoot) {
  if (!bundleRoot) return false;
  const prefix = `${bundleRoot}/Frameworks/`;
  if (!label.startsWith(prefix)) return false;
  const rest = label.slice(prefix.length);
  const segments = rest.split("/");
  if (segments.length === 1 && segments[0].toLowerCase().endsWith(".dylib")) return true;
  if (segments.length !== 2) return false;
  if (!segments[0].toLowerCase().endsWith(".framework")) return false;
  return !segments[1].includes(".");
}

function isMainExecutableLabel(label, bundleRoot) {
  if (!bundleRoot) return false;
  const dirName = bundleRoot.split("/").pop();
  const appName = dirName.replace(/\.app$/i, "");
  return label === `${bundleRoot}/${appName}`;
}

export function isMachOBinaryEntry(entry, bundleRoot) {
  return isMainExecutableLabel(entry, bundleRoot) || isFrameworkBinaryLabel(entry, bundleRoot);
}

function hasMachOMagic(data) {
  if (!Buffer.isBuffer(data) || data.length < 4) return false;
  const b = data;
  const magics = [
    [0xfe, 0xed, 0xfa, 0xce], // MH_MAGIC (big-endian)
    [0xce, 0xfa, 0xed, 0xfe], // MH_CIGAM (little-endian 32-bit)
    [0xfe, 0xed, 0xfa, 0xcf], // MH_MAGIC_64 (big-endian)
    [0xcf, 0xfa, 0xed, 0xfe], // MH_CIGAM_64 (little-endian 64-bit)
    [0xca, 0xfe, 0xba, 0xbe], // FAT_MAGIC
    [0xbe, 0xba, 0xfe, 0xca], // FAT_CIGAM
    [0xca, 0xfe, 0xba, 0xbf], // FAT_MAGIC_64
    [0xbf, 0xba, 0xfe, 0xca] // FAT_CIGAM_64
  ];
  for (const magic of magics) {
    if (b[0] === magic[0] && b[1] === magic[1] && b[2] === magic[2] && b[3] === magic[3]) {
      return true;
    }
  }
  return false;
}

function scanTextContent(text) {
  const matches = [];
  for (const pattern of CONTENT_PATTERNS) {
    if (pattern.re.test(text)) matches.push(pattern);
  }
  return matches;
}

function parseSourceMap(text) {
  try {
    const value = JSON.parse(text);
    if (!value || typeof value !== "object" || Array.isArray(value)) return null;
    const isMap = "sources" in value || "mappings" in value || "sections" in value;
    const sources = Array.isArray(value.sources) ? value.sources.length : 0;
    const contentLen = Array.isArray(value.sourcesContent)
      ? value.sourcesContent.filter((item) => typeof item === "string").length
      : 0;
    return { isMap, sources, contentLen };
  } catch {
    return null;
  }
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

function addPathFindings(findingPath, entry, size, findings) {
  if (isShippedSourceEntry(entry)) {
    findings.push(
      makeFinding(
        "NREA-IOS-001",
        "high",
        "Source code file shipped inside IPA archive",
        "source-exposure",
        findingPath,
        `Entry matches shipped-source policy (${size}-byte file inside archive). Release IPAs normally ship compiled binaries, not Swift/Objective-C/C/JS/TS source files.`,
        "Remove source files from the app bundle and resources before archiving the IPA; ship only compiled binaries and runtime assets."
      )
    );
  }

  const debugInfo = debugSymbolInfo(entry);
  if (debugInfo) {
    const titles = {
      dsym: "Debug symbol bundle (.dSYM) shipped inside IPA archive",
      pdb: "Debug symbol file (.pdb) shipped inside IPA archive",
      symbol: "Debug symbol file shipped inside IPA archive"
    };
    findings.push(
      makeFinding(
        "NREA-IOS-003",
        debugInfo.severity,
        titles[debugInfo.kind],
        "debug-symbol-exposure",
        findingPath,
        `Entry matches debug-symbol policy (${size}-byte entry inside archive); dSYM/symbol files make reverse engineering easier.`,
        "Do not ship .dSYM bundles or symbol files in the IPA; upload dSYMs privately to your crash reporting service for symbolication."
      )
    );
  }

  if (isEnvEntry(entry)) {
    findings.push(
      makeFinding(
        "NREA-IOS-004",
        "high",
        "Environment/configuration file (.env) shipped inside IPA archive",
        "config-exposure",
        findingPath,
        `Entry matches .env policy (${size}-byte file inside archive). Environment files often carry endpoints and credentials.`,
        "Remove .env files from the app bundle; ship only production runtime configuration with no secrets and keep authoritative secrets server-side."
      )
    );
  }

  const devConfig = devConfigInfo(entry);
  if (devConfig) {
    const titles = {
      "dev-config": "Development configuration shipped inside IPA archive",
      "google-service-info": "GoogleService-Info.plist shipped inside IPA archive (advisory)"
    };
    const kindLabel = {
      "dev-config": "development configuration policy",
      "google-service-info": "GoogleService-Info.plist policy (often runtime-required; contains project/app identifiers)"
    };
    findings.push(
      makeFinding(
        "NREA-IOS-005",
        devConfig.severity,
        titles[devConfig.kind],
        "config-exposure",
        findingPath,
        `Entry matches ${kindLabel[devConfig.kind]} (${size}-byte file inside archive). Development configuration can leak internal endpoints, flags, or project identifiers.`,
        "Remove dev/staging/test configs before packaging. If GoogleService-Info.plist is required at runtime, restrict API keys and confirm no secrets are embedded."
      )
    );
  }

  if (isInternalDocEntry(entry)) {
    findings.push(
      makeFinding(
        "NREA-IOS-006",
        "medium",
        "Internal developer notes shipped inside IPA archive",
        "documentation-exposure",
        findingPath,
        `Internal developer notes present (${size}-byte file inside archive); design notes reveal business rules to human and AI analysts.`,
        "Keep internal notes in the private repository and exclude them from the app bundle."
      )
    );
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

// ---------------------------------------------------------------------------
// CRC-32 and bounded ZIP reader (in-memory, no extraction to disk)
// ---------------------------------------------------------------------------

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

function readExact(fd, offset, length) {
  if (!Number.isSafeInteger(offset) || offset < 0 || !Number.isSafeInteger(length) || length < 0) {
    throw new ZipFormatError("read range is invalid");
  }
  if (length === 0) return Buffer.alloc(0);
  const buf = Buffer.alloc(length);
  let read = 0;
  while (read < length) {
    const n = readSync(fd, buf, read, length - read, offset + read);
    if (n <= 0) break;
    read += n;
  }
  if (read !== length) throw new ZipFormatError("unexpected end of archive");
  return buf;
}

function findEocd(fd, fileSize) {
  if (fileSize < 22) throw new ZipFormatError("file is too small to be a ZIP archive");
  const tailLen = Math.min(fileSize, 22 + 0xffff);
  const tail = readExact(fd, fileSize - tailLen, tailLen);
  for (let i = tailLen - 22; i >= 0; i -= 1) {
    if (tail.readUInt32LE(i) !== 0x06054b50) continue;
    const commentLen = tail.readUInt16LE(i + 20);
    if (i + 22 + commentLen !== tailLen) continue;
    const diskNumber = tail.readUInt16LE(i + 4);
    const cdDisk = tail.readUInt16LE(i + 6);
    const entriesOnDisk = tail.readUInt16LE(i + 8);
    const entriesTotal = tail.readUInt16LE(i + 10);
    const cdSize = tail.readUInt32LE(i + 12);
    const cdOffset = tail.readUInt32LE(i + 16);
    return {
      eocdOffset: fileSize - tailLen + i,
      diskNumber,
      cdDisk,
      entriesOnDisk,
      entriesTotal,
      cdSize,
      cdOffset
    };
  }
  throw new ZipFormatError("end of central directory record not found");
}

function parseZipDirectory(fd, fileSize, limits) {
  const eocd = findEocd(fd, fileSize);
  if (eocd.diskNumber !== 0 || eocd.cdDisk !== 0 || eocd.entriesOnDisk !== eocd.entriesTotal) {
    throw new ZipFormatError("multi-disk ZIP archives are not supported");
  }
  if (eocd.entriesTotal === 0xffff || eocd.cdOffset === 0xffffffff || eocd.cdSize === 0xffffffff) {
    throw new ZipFormatError("ZIP64 archives are not supported");
  }
  if (eocd.cdOffset + eocd.cdSize > eocd.eocdOffset) {
    throw new ZipFormatError("central directory is outside archive bounds");
  }
  if (eocd.cdSize > limits.maxCentralDirectoryBytes) {
    throw new ZipFormatError("central directory exceeds maxCentralDirectoryBytes limit");
  }
  if (eocd.cdSize === 0) {
    if (eocd.entriesTotal !== 0) {
      throw new ZipFormatError("central directory is empty but archive declares entries");
    }
    return { ...eocd, entries: [], entriesTruncated: false };
  }
  const cdBuf = readExact(fd, eocd.cdOffset, eocd.cdSize);
  const cdEnd = eocd.cdSize;
  const entries = [];
  let pos = 0;
  let truncated = false;
  for (let i = 0; i < eocd.entriesTotal; i += 1) {
    if (i >= limits.maxEntries) {
      truncated = true;
      break;
    }
    if (pos + 46 > cdEnd) throw new ZipFormatError("central directory entry is truncated");
    if (cdBuf.readUInt32LE(pos) !== 0x02014b50) {
      throw new ZipFormatError("invalid central directory entry signature");
    }
    const flags = cdBuf.readUInt16LE(pos + 8);
    const method = cdBuf.readUInt16LE(pos + 10);
    const crc = cdBuf.readUInt32LE(pos + 16);
    const compSize = cdBuf.readUInt32LE(pos + 20);
    const uncompSize = cdBuf.readUInt32LE(pos + 24);
    const nameLen = cdBuf.readUInt16LE(pos + 28);
    const extraLen = cdBuf.readUInt16LE(pos + 30);
    const commentLen = cdBuf.readUInt16LE(pos + 32);
    const localHeaderOffset = cdBuf.readUInt32LE(pos + 42);
    if (pos + 46 + nameLen + extraLen + commentLen > cdEnd) {
      throw new ZipFormatError("central directory entry name or extra data is truncated");
    }
    if (nameLen === 0) throw new ZipFormatError("central directory entry has an empty name");
    if (nameLen > limits.maxPathLength * 4) {
      throw new ZipFormatError("central directory entry name exceeds maxPathLength limit");
    }
    if (compSize === 0xffffffff || uncompSize === 0xffffffff || localHeaderOffset === 0xffffffff) {
      throw new ZipFormatError("ZIP64 entries are not supported");
    }
    const rawName = cdBuf.subarray(pos + 46, pos + 46 + nameLen).toString("utf8");
    entries.push({
      rawName,
      flags,
      method,
      crc32: crc,
      compSize,
      uncompSize,
      localHeaderOffset,
      encrypted: (flags & 0x1) !== 0 || (flags & 0x40) !== 0
    });
    pos += 46 + nameLen + extraLen + commentLen;
  }
  return { ...eocd, entries, entriesTruncated: truncated };
}

function readEntryData(fd, cdOffset, entry, limits) {
  const lhOffset = entry.localHeaderOffset;
  if (!Number.isSafeInteger(lhOffset) || lhOffset < 0 || lhOffset + 30 > cdOffset) {
    throw new ZipFormatError("entry local header is outside archive bounds");
  }
  const lh = readExact(fd, lhOffset, 30);
  if (lh.readUInt32LE(0) !== 0x04034b50) {
    throw new ZipFormatError("entry local header signature mismatch");
  }
  const nameLen = lh.readUInt16LE(26);
  const extraLen = lh.readUInt16LE(28);
  const dataStart = lhOffset + 30 + nameLen + extraLen;
  if (!Number.isSafeInteger(dataStart) || dataStart < 0 || dataStart + entry.compSize > cdOffset) {
    throw new ZipFormatError("entry data is outside archive bounds");
  }
  if (entry.uncompSize > limits.maxEntryBytes) {
    throw new ZipFormatError("entry exceeds maxEntryBytes limit");
  }
  const compressed = readExact(fd, dataStart, entry.compSize);
  let data;
  if (entry.method === 0) {
    if (entry.compSize !== entry.uncompSize) {
      throw new ZipFormatError("stored entry size mismatch");
    }
    data = compressed;
  } else {
    try {
      data = inflateRawSync(compressed, { maxOutputLength: Math.max(1, entry.uncompSize) });
    } catch {
      throw new ZipFormatError("deflated entry could not be inflated within bounds");
    }
    if (data.length !== entry.uncompSize) {
      throw new ZipFormatError("inflated entry size mismatch");
    }
  }
  if (crc32(data) !== entry.crc32) throw new ZipFormatError("entry CRC-32 mismatch");
  return data;
}

// Exported for the fixture self-test: parse the ZIP directory and verify every
// stored/deflated entry's CRC-32 in memory without writing anything to disk.
export function readZipDirectory(filePath, options = {}) {
  const limits = { ...DEFAULT_LIMITS, ...(options.limits || {}) };
  validateLimits(limits);
  const abs = path.resolve(filePath);
  const st = statSync(abs);
  if (st.size > limits.maxArchiveBytes) {
    throw new ZipFormatError("archive exceeds maxArchiveBytes limit");
  }
  const fd = openSync(abs, "r");
  try {
    const parsed = parseZipDirectory(fd, st.size, limits);
    const entries = parsed.entries.map((entry) => {
      const name = normalizeEntry(entry.rawName);
      let crcValid = null;
      let error = null;
      const inspectable =
        !entry.encrypted &&
        (entry.method === 0 || entry.method === 8) &&
        entry.uncompSize <= limits.maxEntryBytes &&
        (entry.uncompSize === 0 ||
          (entry.compSize > 0 && entry.uncompSize / entry.compSize <= limits.maxCompressionRatio));
      if (inspectable) {
        try {
          readEntryData(fd, parsed.cdOffset, entry, limits);
          crcValid = true;
        } catch (err) {
          crcValid = false;
          error = err instanceof ZipFormatError ? err.message : "entry read failed";
        }
      }
      return {
        name,
        raw_name: entry.rawName,
        method: entry.method,
        encrypted: entry.encrypted,
        compressed: entry.compSize,
        uncompressed: entry.uncompSize,
        crc_valid: crcValid,
        error
      };
    });
    return {
      entries_total: parsed.entriesTotal,
      entries_truncated: parsed.entriesTruncated,
      cd_offset: parsed.cdOffset,
      entries
    };
  } finally {
    try {
      closeSync(fd);
    } catch {
      // ignore close errors
    }
  }
}

// ---------------------------------------------------------------------------
// Conservative plist parsing (XML plist + binary plist)
// ---------------------------------------------------------------------------

function decodeXmlEntities(text) {
  const numericHex = (match, hex) => {
    const code = parseInt(hex, 16);
    if (!Number.isFinite(code) || code < 0 || code > 0x10ffff) {
      throw new PlistFormatError("XML plist character reference is invalid");
    }
    return String.fromCodePoint(code);
  };
  const numericDec = (match, dec) => {
    const code = parseInt(dec, 10);
    if (!Number.isFinite(code) || code < 0 || code > 0x10ffff) {
      throw new PlistFormatError("XML plist character reference is invalid");
    }
    return String.fromCodePoint(code);
  };
  return text
    .replace(/&#x([0-9a-fA-F]{1,6});/g, numericHex)
    .replace(/&#([0-9]{1,7});/g, numericDec)
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, "&");
}

function stripXmlPrologLinear(text) {
  let out = "";
  let i = 0;
  while (i < text.length) {
    const lt = text.indexOf("<", i);
    if (lt === -1) {
      out += text.slice(i);
      break;
    }
    out += text.slice(i, lt);
    if (text.startsWith("<!--", lt)) {
      const end = text.indexOf("-->", lt + 4);
      if (end === -1) break;
      i = end + 3;
      continue;
    }
    if (text.startsWith("<?", lt)) {
      const end = text.indexOf("?>", lt + 2);
      if (end === -1) break;
      i = end + 2;
      continue;
    }
    if (text.slice(lt, lt + 9).toLowerCase() === "<!doctype") {
      const end = text.indexOf(">", lt + 9);
      if (end === -1) break;
      i = end + 1;
      continue;
    }
    out += "<";
    i = lt + 1;
  }
  return out;
}

export function parseXmlPlist(text) {
  if (typeof text !== "string") throw new PlistFormatError("XML plist is not text");
  if (text.length === 0) throw new PlistFormatError("XML plist is empty");
  const cleaned = stripXmlPrologLinear(text);
  const start = cleaned.indexOf("<plist");
  const end = cleaned.lastIndexOf("</plist>");
  if (start < 0 || end < start) throw new PlistFormatError("XML plist root element not found");
  const doc = cleaned.slice(start, end + "</plist>".length);

  const MAX_DEPTH = 32;
  const MAX_NODES = 5000;
  const MAX_KEY_CHARS = 256;
  const MAX_STRING_CHARS = 4096;
  const stack = [];
  let root;
  let rootSet = false;
  let nodes = 0;
  let pos = 0;

  const attach = (value) => {
    if (stack.length === 0) {
      if (rootSet) throw new PlistFormatError("XML plist has multiple root values");
      root = value;
      rootSet = true;
      return;
    }
    const top = stack[stack.length - 1];
    if (top.kind === "array") {
      top.value.push(value);
      return;
    }
    if (top.pendingKey === null) throw new PlistFormatError("XML plist dict value without key");
    top.value[top.pendingKey] = value;
    top.pendingKey = null;
  };

  while (pos < doc.length) {
    const lt = doc.indexOf("<", pos);
    if (lt < 0) {
      if (doc.slice(pos).trim().length > 0) {
        throw new PlistFormatError("XML plist has trailing text");
      }
      break;
    }
    if (doc.slice(pos, lt).trim().length > 0) {
      throw new PlistFormatError("XML plist has unexpected text between tags");
    }
    const gt = doc.indexOf(">", lt + 1);
    if (gt < 0) throw new PlistFormatError("XML plist tag is unterminated");
    const rawTag = doc.slice(lt + 1, gt).trim();
    pos = gt + 1;
    if (rawTag === "" || rawTag.startsWith("!") || rawTag.startsWith("?")) continue;
    const closing = rawTag.startsWith("/");
    const selfClosing = rawTag.endsWith("/");
    const nameSource = closing ? rawTag.slice(1).trimStart() : rawTag;
    const nameMatch = /^([A-Za-z][A-Za-z0-9_:-]*)/.exec(nameSource);
    if (!nameMatch) throw new PlistFormatError("XML plist tag name is invalid");
    const tag = nameMatch[1].toLowerCase();

    if (tag === "plist") {
      if (closing && stack.length !== 0) {
        throw new PlistFormatError("XML plist closed before containers");
      }
      continue;
    }
    if (closing) {
      if (tag === "dict" || tag === "array") {
        const top = stack.pop();
        if (!top || top.kind !== tag) {
          throw new PlistFormatError(`XML plist unexpected closing </${tag}>`);
        }
        if (top.kind === "dict" && top.pendingKey !== null) {
          throw new PlistFormatError("XML plist dict key has no value");
        }
      } else {
        throw new PlistFormatError(`XML plist unexpected closing </${tag}>`);
      }
      continue;
    }

    nodes += 1;
    if (nodes > MAX_NODES) throw new PlistFormatError("XML plist exceeds node limit");

    if (tag === "dict" || tag === "array") {
      if (stack.length >= MAX_DEPTH) throw new PlistFormatError("XML plist exceeds depth limit");
      const container = {
        kind: tag,
        value: tag === "dict" ? Object.create(null) : [],
        pendingKey: null
      };
      attach(container.value);
      if (!selfClosing) stack.push(container);
      continue;
    }
    if (selfClosing) {
      if (tag === "true") {
        attach(true);
        continue;
      }
      if (tag === "false") {
        attach(false);
        continue;
      }
      if (tag === "string") {
        attach("");
        continue;
      }
      if (tag === "data") {
        attach({ __data: true });
        continue;
      }
      throw new PlistFormatError(`XML plist unsupported empty tag <${tag}/>`);
    }

    const closeIdx = doc.indexOf(`</${tag}`, pos);
    if (closeIdx < 0) throw new PlistFormatError(`XML plist <${tag}> is not closed`);
    const closeGt = doc.indexOf(">", closeIdx);
    if (closeGt < 0) throw new PlistFormatError(`XML plist </${tag}> is unterminated`);
    const innerRaw = doc.slice(pos, closeIdx);
    if (innerRaw.includes("<")) {
      throw new PlistFormatError(`XML plist <${tag}> contains nested markup`);
    }
    pos = closeGt + 1;
    const inner = decodeXmlEntities(innerRaw);

    if (tag === "key") {
      const top = stack[stack.length - 1];
      if (!top || top.kind !== "dict") throw new PlistFormatError("XML plist key outside dict");
      if (top.pendingKey !== null) throw new PlistFormatError("XML plist dict key without value");
      top.pendingKey = inner.trim().slice(0, MAX_KEY_CHARS);
    } else if (tag === "string") {
      attach(inner.slice(0, MAX_STRING_CHARS));
    } else if (tag === "date") {
      const ms = Date.parse(inner.trim());
      if (!Number.isFinite(ms)) throw new PlistFormatError("XML plist date is invalid");
      attach({ __date: new Date(ms).toISOString(), ms });
    } else if (tag === "integer" || tag === "real") {
      const num = Number(inner.trim());
      if (!Number.isFinite(num)) throw new PlistFormatError(`XML plist ${tag} is invalid`);
      attach(num);
    } else if (tag === "data") {
      // Base64 certificate/blob payload: validated only for closure, never stored.
      attach({ __data: true });
    } else if (tag === "true" || tag === "false") {
      if (inner.trim() !== "") throw new PlistFormatError(`XML plist <${tag}> has content`);
      attach(tag === "true");
    } else {
      throw new PlistFormatError(`XML plist unsupported tag <${tag}>`);
    }
  }
  if (stack.length !== 0) throw new PlistFormatError("XML plist has unclosed containers");
  if (!rootSet) throw new PlistFormatError("XML plist has no root value");
  return root;
}

function readUIntBE(buf, pos, size) {
  if (pos < 0 || size < 1 || size > 8 || pos + size > buf.length) {
    throw new PlistFormatError("binary plist read is out of bounds");
  }
  if (size === 1) return buf.readUInt8(pos);
  if (size === 2) return buf.readUInt16BE(pos);
  if (size === 4) return buf.readUInt32BE(pos);
  if (size === 8) {
    const value = buf.readBigUInt64BE(pos);
    if (value > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new PlistFormatError("binary plist integer exceeds safe range");
    }
    return Number(value);
  }
  let value = 0;
  for (let i = 0; i < size; i += 1) {
    value = value * 256 + buf[pos + i];
    if (!Number.isSafeInteger(value)) {
      throw new PlistFormatError("binary plist integer exceeds safe range");
    }
  }
  return value;
}

export function parseBinaryPlist(buffer) {
  if (!Buffer.isBuffer(buffer)) throw new PlistFormatError("binary plist buffer is invalid");
  if (buffer.length < 8 + 32) throw new PlistFormatError("binary plist is truncated");
  if (buffer.subarray(0, 8).toString("latin1") !== "bplist00") {
    throw new PlistFormatError("binary plist header is invalid");
  }
  const trailerStart = buffer.length - 32;
  const offsetIntSize = buffer.readUInt8(trailerStart + 6);
  const objectRefSize = buffer.readUInt8(trailerStart + 7);
  if (offsetIntSize < 1 || offsetIntSize > 8) {
    throw new PlistFormatError("binary plist offset size is invalid");
  }
  if (objectRefSize < 1 || objectRefSize > 8) {
    throw new PlistFormatError("binary plist object ref size is invalid");
  }
  const readTrailerU64 = (pos) => {
    const value = buffer.readBigUInt64BE(pos);
    if (value > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new PlistFormatError("binary plist trailer value exceeds safe range");
    }
    return Number(value);
  };
  const numObjects = readTrailerU64(trailerStart + 8);
  const topObject = readTrailerU64(trailerStart + 16);
  const offsetTableOffset = readTrailerU64(trailerStart + 24);
  if (numObjects < 1 || numObjects > 200000) {
    throw new PlistFormatError("binary plist object count is out of range");
  }
  if (topObject >= numObjects) {
    throw new PlistFormatError("binary plist top object index is out of range");
  }
  if (offsetTableOffset < 8 || offsetTableOffset > trailerStart) {
    throw new PlistFormatError("binary plist offset table is out of bounds");
  }
  const tableBytes = numObjects * offsetIntSize;
  if (!Number.isSafeInteger(tableBytes) || offsetTableOffset + tableBytes > trailerStart) {
    throw new PlistFormatError("binary plist offset table is truncated");
  }
  const offsets = new Array(numObjects);
  for (let i = 0; i < numObjects; i += 1) {
    const off = readUIntBE(buffer, offsetTableOffset + i * offsetIntSize, offsetIntSize);
    if (off < 8 || off >= offsetTableOffset) {
      throw new PlistFormatError("binary plist object offset is out of bounds");
    }
    offsets[i] = off;
  }

  const regionEnd = offsetTableOffset;
  const MAX_DEPTH = 32;
  const MAX_NODES = 100000;
  const MAX_STRING_CHARS = 4096;
  const MAX_ARRAY_ITEMS = 10000;
  const cache = new Map();
  const inProgress = new Set();
  let nodeBudget = 0;

  const readCount = (offset, low) => {
    if (low !== 0x0f) return { count: low, next: offset + 1 };
    if (offset + 2 > regionEnd) {
      throw new PlistFormatError("binary plist extended count is truncated");
    }
    const intMarker = buffer[offset + 1];
    if ((intMarker & 0xf0) !== 0x10) {
      throw new PlistFormatError("binary plist extended count is invalid");
    }
    const intLow = intMarker & 0x0f;
    if (intLow > 0x3) throw new PlistFormatError("binary plist extended count size is invalid");
    const size = 1 << intLow;
    if (offset + 2 + size > regionEnd) {
      throw new PlistFormatError("binary plist extended count is truncated");
    }
    const count = readUIntBE(buffer, offset + 2, size);
    return { count, next: offset + 2 + size };
  };

  const parseObject = (index, depth) => {
    if (!Number.isInteger(index) || index < 0 || index >= numObjects) {
      throw new PlistFormatError("binary plist object reference is out of range");
    }
    if (cache.has(index)) return cache.get(index);
    if (inProgress.has(index)) {
      throw new PlistFormatError("binary plist contains a reference cycle");
    }
    if (depth > MAX_DEPTH) throw new PlistFormatError("binary plist exceeds depth limit");
    nodeBudget += 1;
    if (nodeBudget > MAX_NODES) throw new PlistFormatError("binary plist exceeds node limit");
    const offset = offsets[index];
    inProgress.add(index);
    try {
      const marker = buffer[offset];
      const high = marker >> 4;
      const low = marker & 0x0f;
      let value;
      if (high === 0x0) {
        if (low === 0x0) value = null;
        else if (low === 0x8) value = false;
        else if (low === 0x9) value = true;
        else throw new PlistFormatError("binary plist has an unsupported bool/null marker");
      } else if (high === 0x1) {
        if (low > 0x3) throw new PlistFormatError("binary plist integer size is invalid");
        const size = 1 << low;
        if (offset + 1 + size > regionEnd) {
          throw new PlistFormatError("binary plist integer is truncated");
        }
        value = readUIntBE(buffer, offset + 1, size);
      } else if (high === 0x2) {
        if (low === 0x2 && offset + 5 <= regionEnd) {
          value = buffer.readFloatBE(offset + 1);
        } else if (low === 0x3 && offset + 9 <= regionEnd) {
          value = buffer.readDoubleBE(offset + 1);
        } else {
          throw new PlistFormatError("binary plist real is invalid or truncated");
        }
      } else if (high === 0x3) {
        if (low !== 0x3 || offset + 9 > regionEnd) {
          throw new PlistFormatError("binary plist date is invalid or truncated");
        }
        const seconds = buffer.readDoubleBE(offset + 1);
        if (!Number.isFinite(seconds)) throw new PlistFormatError("binary plist date is invalid");
        const ms = Date.UTC(2001, 0, 1) + seconds * 1000;
        if (!Number.isFinite(ms)) throw new PlistFormatError("binary plist date is out of range");
        value = { __date: new Date(ms).toISOString(), ms };
      } else if (high === 0x4) {
        const { count, next } = readCount(offset, low);
        if (next + count > regionEnd) throw new PlistFormatError("binary plist data is truncated");
        value = { __data: true, length: count };
      } else if (high === 0x5) {
        const { count, next } = readCount(offset, low);
        if (next + count > regionEnd) throw new PlistFormatError("binary plist string is truncated");
        value = buffer
          .subarray(next, next + Math.min(count, MAX_STRING_CHARS))
          .toString("latin1");
      } else if (high === 0x6) {
        const { count, next } = readCount(offset, low);
        if (count > MAX_STRING_CHARS * 4 || next + count * 2 > regionEnd) {
          throw new PlistFormatError("binary plist UTF-16 string is truncated or too long");
        }
        const chars = Math.min(count, MAX_STRING_CHARS);
        const swapped = Buffer.alloc(chars * 2);
        for (let i = 0; i < chars; i += 1) {
          swapped[i * 2] = buffer[next + i * 2 + 1];
          swapped[i * 2 + 1] = buffer[next + i * 2];
        }
        value = swapped.toString("utf16le");
      } else if (high === 0x8) {
        const size = low + 1;
        if (offset + 1 + size > regionEnd) throw new PlistFormatError("binary plist UID is truncated");
        value = null;
      } else if (high === 0xa || high === 0xc) {
        const { count, next } = readCount(offset, low);
        if (count > MAX_ARRAY_ITEMS) {
          throw new PlistFormatError("binary plist array exceeds item limit");
        }
        if (next + count * objectRefSize > regionEnd) {
          throw new PlistFormatError("binary plist array is truncated");
        }
        const arr = [];
        for (let i = 0; i < count; i += 1) {
          const ref = readUIntBE(buffer, next + i * objectRefSize, objectRefSize);
          arr.push(parseObject(ref, depth + 1));
        }
        value = arr;
      } else if (high === 0xd) {
        const { count, next } = readCount(offset, low);
        if (count > MAX_ARRAY_ITEMS) {
          throw new PlistFormatError("binary plist dict exceeds entry limit");
        }
        if (next + count * 2 * objectRefSize > regionEnd) {
          throw new PlistFormatError("binary plist dict is truncated");
        }
        const obj = Object.create(null);
        for (let i = 0; i < count; i += 1) {
          const keyRef = readUIntBE(buffer, next + i * 2 * objectRefSize, objectRefSize);
          const valRef = readUIntBE(buffer, next + (i * 2 + 1) * objectRefSize, objectRefSize);
          const key = parseObject(keyRef, depth + 1);
          if (typeof key !== "string") {
            throw new PlistFormatError("binary plist dict key is not a string");
          }
          const val = parseObject(valRef, depth + 1);
          obj[key.slice(0, 256)] = val;
        }
        value = obj;
      } else {
        throw new PlistFormatError("binary plist contains an unsupported object marker");
      }
      cache.set(index, value);
      return value;
    } finally {
      inProgress.delete(index);
    }
  };
  return parseObject(topObject, 0);
}

export function parsePlistBuffer(buffer) {
  if (!Buffer.isBuffer(buffer)) throw new PlistFormatError("plist buffer is invalid");
  if (buffer.length === 0) throw new PlistFormatError("plist is empty");
  if (buffer.length >= 8 && buffer.subarray(0, 8).toString("latin1") === "bplist00") {
    return { format: "binary", value: parseBinaryPlist(buffer) };
  }
  let start = 0;
  while (
    start < buffer.length &&
    (buffer[start] === 0xef ||
      buffer[start] === 0xbb ||
      buffer[start] === 0xbf ||
      buffer[start] === 0x20 ||
      buffer[start] === 0x09 ||
      buffer[start] === 0x0a ||
      buffer[start] === 0x0d)
  ) {
    start += 1;
  }
  if (start < buffer.length && buffer[start] === 0x3c) {
    return { format: "xml", value: parseXmlPlist(buffer.toString("utf8")) };
  }
  throw new PlistFormatError("plist is neither XML nor binary plist");
}

export function parseProvisioningProfileBuffer(buffer) {
  if (!Buffer.isBuffer(buffer)) throw new PlistFormatError("provisioning profile buffer is invalid");
  if (buffer.length === 0) throw new PlistFormatError("provisioning profile is empty");
  if (buffer.length >= 8 && buffer.subarray(0, 8).toString("latin1") === "bplist00") {
    return { format: "binary", value: parseBinaryPlist(buffer) };
  }
  const text = buffer.toString("utf8");
  const start = text.indexOf("<plist");
  const end = text.lastIndexOf("</plist>");
  if (start < 0 || end < start) {
    throw new PlistFormatError("provisioning profile does not contain an XML plist payload");
  }
  const xml = text.slice(start, end + "</plist>".length);
  return { format: "xml", value: parseXmlPlist(xml) };
}

function isPlainObject(value) {
  return (
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    value.__data === undefined &&
    value.__date === undefined
  );
}

function getKey(obj, key) {
  if (!isPlainObject(obj)) return undefined;
  return Object.prototype.hasOwnProperty.call(obj, key) ? obj[key] : undefined;
}

function boolOrNull(value) {
  return typeof value === "boolean" ? value : null;
}

export function extractInfoPlistFields(parsed) {
  const root = parsed.value;
  if (!isPlainObject(root)) throw new PlistFormatError("Info.plist root is not a dictionary");
  const getTaskAllow = boolOrNull(getKey(root, "get-task-allow"));
  const fileSharing = boolOrNull(getKey(root, "UIFileSharingEnabled"));
  const ats = getKey(root, "NSAppTransportSecurity");
  const atsPresent = isPlainObject(ats);
  let allowsArbitrary = null;
  if (atsPresent) {
    const arbitrary = boolOrNull(getKey(ats, "NSAllowsArbitraryLoads"));
    const arbitraryWeb = boolOrNull(getKey(ats, "NSAllowsArbitraryLoadsInWebContent"));
    if (arbitrary !== null) allowsArbitrary = arbitrary;
    if (arbitraryWeb === true) allowsArbitrary = true;
    if (allowsArbitrary === null) allowsArbitrary = false;
  }
  return {
    get_task_allow: getTaskAllow,
    ui_file_sharing_enabled: fileSharing,
    app_transport_security_present: atsPresent,
    allows_arbitrary_loads: allowsArbitrary,
    bundle_identifier_present: getKey(root, "CFBundleIdentifier") !== undefined
  };
}

export function extractProvisioningFields(parsed) {
  const root = parsed.value;
  if (!isPlainObject(root)) {
    throw new PlistFormatError("provisioning profile root is not a dictionary");
  }
  const entitlements = getKey(root, "Entitlements");
  let getTaskAllow = null;
  if (isPlainObject(entitlements)) {
    getTaskAllow = boolOrNull(getKey(entitlements, "get-task-allow"));
  }
  if (getTaskAllow === null) getTaskAllow = boolOrNull(getKey(root, "get-task-allow"));
  const devices = getKey(root, "ProvisionedDevices");
  const devicesPresent = devices !== undefined;
  const devicesCount = Array.isArray(devices) ? devices.length : devicesPresent ? 1 : 0;
  const expiration = getKey(root, "ExpirationDate");
  let expirationPresent = false;
  let expired = null;
  if (
    expiration &&
    typeof expiration === "object" &&
    typeof expiration.ms === "number" &&
    Number.isFinite(expiration.ms)
  ) {
    expirationPresent = true;
    expired = expiration.ms < Date.now();
  }
  return {
    get_task_allow: getTaskAllow,
    provisioned_devices_present: devicesPresent,
    provisioned_devices_count: devicesCount,
    expiration_present: expirationPresent,
    expired,
    provisions_all_devices: boolOrNull(getKey(root, "ProvisionsAllDevices"))
  };
}

function emptyInfoPlistRecord() {
  return {
    present: false,
    format: null,
    parsed: false,
    error: null,
    get_task_allow: null,
    ui_file_sharing_enabled: null,
    app_transport_security_present: false,
    allows_arbitrary_loads: null,
    bundle_identifier_present: false
  };
}

function emptyProvisioningRecord(profilePath) {
  return {
    path: profilePath,
    format: null,
    parsed: false,
    error: null,
    get_task_allow: null,
    provisioned_devices_present: false,
    provisioned_devices_count: 0,
    expiration_present: false,
    expired: null,
    provisions_all_devices: null
  };
}

function addInfoPlistFindings(findingPath, record, findings) {
  if (record.get_task_allow === true) {
    findings.push(
      makeFinding(
        "NREA-IOS-011",
        "high",
        "Info.plist enables debugging (get-task-allow=true)",
        "debug-configuration",
        findingPath,
        "Info.plist declares get-task-allow=true. Debug-enabled builds allow debugger attachment and extra runtime inspection.",
        "Build with a Release configuration and App Store/development provisioning that does not set get-task-allow=true in the shipped app."
      )
    );
  }
  if (record.ui_file_sharing_enabled === true) {
    findings.push(
      makeFinding(
        "NREA-IOS-012",
        "medium",
        "Info.plist enables UIFileSharingEnabled",
        "data-exposure-advisory",
        findingPath,
        "Info.plist sets UIFileSharingEnabled=true, exposing the app Documents directory through Finder/iTunes/Files.",
        "Set UIFileSharingEnabled=false unless document sharing is an intentional product feature, and never store secrets in Documents."
      )
    );
  }
  if (record.allows_arbitrary_loads === true) {
    findings.push(
      makeFinding(
        "NREA-IOS-013",
        "medium",
        "Info.plist allows arbitrary network loads (NSAllowsArbitraryLoads)",
        "transport-security",
        findingPath,
        "Info.plist NSAppTransportSecurity enables NSAllowsArbitraryLoads (or NSAllowsArbitraryLoadsInWebContent), permitting unencrypted HTTP connections.",
        "Remove NSAllowsArbitraryLoads and use HTTPS/TLS with narrow App Transport Security exceptions only where strictly required."
      )
    );
  }
}

function addProvisioningFindings(findingPath, record, findings) {
  if (record.get_task_allow === true) {
    findings.push(
      makeFinding(
        "NREA-IOS-008",
        "high",
        "Provisioning profile allows debugging (get-task-allow=true)",
        "debug-configuration",
        findingPath,
        "Embedded provisioning profile sets get-task-allow=true (development/debug provisioning). Debug-enabled builds allow debugger attachment and extra runtime inspection.",
        "Ship App Store distribution provisioning (no get-task-allow) and rebuild with the Release configuration."
      )
    );
  }
  if (record.provisioned_devices_present) {
    findings.push(
      makeFinding(
        "NREA-IOS-009",
        "medium",
        "Provisioning profile includes ProvisionedDevices (development/ad-hoc distribution)",
        "provisioning-advisory",
        findingPath,
        `Embedded provisioning profile lists ProvisionedDevices (${record.provisioned_devices_count} device entr${
          record.provisioned_devices_count === 1 ? "y" : "ies"
        }); this is development or ad-hoc provisioning, not App Store distribution. Device identifiers are not reported.`,
        "Distribute with App Store provisioning (no ProvisionedDevices) rather than development/ad-hoc profiles."
      )
    );
  }
  if (record.expired === true) {
    findings.push(
      makeFinding(
        "NREA-IOS-010",
        "medium",
        "Provisioning profile is expired",
        "provisioning-advisory",
        findingPath,
        "Embedded provisioning profile ExpirationDate is in the past.",
        "Rebuild and re-sign the IPA with a current, valid distribution provisioning profile."
      )
    );
  }
}

function summarizeBundle(entries, bundleRoot) {
  const frameworks = new Map();
  const plugins = new Map();
  if (bundleRoot) {
    const fwPrefix = `${bundleRoot}/Frameworks/`;
    const plPrefix = `${bundleRoot}/PlugIns/`;
    for (const entry of entries) {
      if (entry.label.startsWith(fwPrefix)) {
        const seg = entry.label.slice(fwPrefix.length).split("/")[0];
        if (seg.toLowerCase().endsWith(".framework")) {
          const rec = frameworks.get(seg) ?? { name: seg, entries: 0, bytes: 0 };
          rec.entries += 1;
          rec.bytes += entry.uncompSize;
          frameworks.set(seg, rec);
        }
      }
      if (entry.label.startsWith(plPrefix)) {
        const seg = entry.label.slice(plPrefix.length).split("/")[0];
        if (seg.toLowerCase().endsWith(".appex")) {
          const rec = plugins.get(seg) ?? { name: seg, entries: 0, bytes: 0 };
          rec.entries += 1;
          rec.bytes += entry.uncompSize;
          plugins.set(seg, rec);
        }
      }
    }
  }
  const sortByName = (a, b) => a.name.localeCompare(b.name, "en");
  const fwList = [...frameworks.values()].sort(sortByName);
  const plList = [...plugins.values()].sort(sortByName);
  return {
    frameworks: {
      count: fwList.length,
      names: fwList.map((item) => item.name),
      entries: fwList.reduce((sum, item) => sum + item.entries, 0),
      bytes: fwList.reduce((sum, item) => sum + item.bytes, 0)
    },
    plugins: {
      count: plList.length,
      names: plList.map((item) => item.name),
      entries: plList.reduce((sum, item) => sum + item.entries, 0),
      bytes: plList.reduce((sum, item) => sum + item.bytes, 0)
    }
  };
}

// ---------------------------------------------------------------------------
// Archive scanning
// ---------------------------------------------------------------------------

async function scanArchive(archive, limits) {
  const textStats = emptyTextStats();
  const archiveRecord = {
    path: archive.label,
    bytes: 0,
    sha256: null,
    entries_total: 0,
    entries_scanned: 0,
    entries_truncated: false,
    entries_encrypted: 0,
    entries_unsupported_compression: 0,
    entries_duplicate: 0,
    entries_uninspected: 0,
    entries_read_errors: 0,
    entries_ratio_limited: 0,
    entries_size_limited: 0,
    entries_budget_limited: 0,
    app_bundle: { detected: false, name: null, root: null },
    info_plist: emptyInfoPlistRecord(),
    provisioning_profiles: [],
    frameworks: { count: 0, names: [], entries: 0, bytes: 0 },
    plugins: { count: 0, names: [], entries: 0, bytes: 0 },
    binaries: { count: 0, inspected: 0, bytes: 0, macho_magic: 0, debug_markers: [] },
    text: textStats
  };
  const findings = [];
  const notes = [];

  const fail = (message) => {
    archiveRecord.error = message;
    notes.push(`archive could not be audited: ${archive.label} (${message})`);
    findings.push(
      makeFinding(
        "NREA-IOS-018",
        "high",
        "IPA archive could not be audited",
        "audit-coverage",
        archive.label,
        `Archive was not audited: ${message}.`,
        "Re-run the audit on an intact, unencrypted classic ZIP-based IPA without ZIP64 or unsupported features, or inspect the release build pipeline that produced this archive."
      )
    );
    return { archive: archiveRecord, findings, notes };
  };

  let st;
  try {
    st = statSync(archive.abs);
  } catch {
    return fail("archive could not be stat'ed");
  }
  archiveRecord.bytes = st.size;

  if (st.size > limits.maxArchiveBytes) {
    archiveRecord.error = "archive exceeds maxArchiveBytes limit";
    notes.push(
      `archive skipped (${st.size} bytes exceeds maxArchiveBytes ${limits.maxArchiveBytes}): ${archive.label}`
    );
    findings.push(
      makeFinding(
        "NREA-IOS-018",
        "high",
        "IPA archive could not be audited",
        "audit-coverage",
        archive.label,
        `Archive size ${st.size} bytes exceeds maxArchiveBytes ${limits.maxArchiveBytes}; it was not hashed or inspected.`,
        "Audit a smaller archive or raise --max-archive-bytes deliberately; the archive was not inspected."
      )
    );
    return { archive: archiveRecord, findings, notes };
  }

  try {
    archiveRecord.sha256 = await sha256File(archive.abs);
  } catch {
    return fail("archive could not be hashed");
  }

  let fd = null;
  try {
    fd = openSync(archive.abs, "r");
    let parsed;
    try {
      parsed = parseZipDirectory(fd, st.size, limits);
    } catch (err) {
      if (err instanceof ZipFormatError) return fail(err.message);
      return fail("archive could not be read or parsed");
    }

    archiveRecord.entries_total = parsed.entriesTotal;
    archiveRecord.entries_truncated = parsed.entriesTruncated;
    const entries = parsed.entries.map((entry) => {
      const rawName = entry.rawName;
      const unsafe = isUnsafeRawPath(rawName) || rawName.length > limits.maxPathLength;
      let label = normalizeEntry(rawName);
      if (label.length > limits.maxPathLength) {
        label = `${label.slice(0, Math.max(1, limits.maxPathLength - 3))}...`;
      }
      const size = entry.uncompSize;
      let uninspectedReason = null;
      if (entry.encrypted) uninspectedReason = "encrypted";
      else if (entry.method !== 0 && entry.method !== 8) uninspectedReason = "unsupported-compression";
      else if (size > limits.maxEntryBytes) uninspectedReason = "entry-size-limit";
      else if (size > 0 && (entry.compSize === 0 || size / entry.compSize > limits.maxCompressionRatio)) {
        uninspectedReason = "compression-ratio-limit";
      }
      return {
        ...entry,
        label,
        unsafe,
        duplicate: false,
        uninspectedReason,
        specialHandled: false
      };
    });
    const seenNames = new Set();
    for (const entry of entries) {
      if (seenNames.has(entry.label)) entry.duplicate = true;
      else seenNames.add(entry.label);
    }
    archiveRecord.entries_scanned = entries.length;

    const bundleRoots = new Set();
    for (const entry of entries) {
      const root = appBundleRootOf(entry.label);
      if (root) bundleRoots.add(root);
    }
    const sortedRoots = [...bundleRoots].sort((a, b) => a.localeCompare(b, "en"));
    const bundleRoot = sortedRoots.length > 0 ? sortedRoots[0] : null;
    if (bundleRoot) {
      archiveRecord.app_bundle = {
        detected: true,
        name: bundleRoot.split("/").pop(),
        root: bundleRoot
      };
      if (sortedRoots.length > 1) {
        notes.push(
          `multiple Payload/*.app bundles found in ${archive.label}; audited ${bundleRoot} (${sortedRoots.length} bundles listed)`
        );
      }
    } else {
      notes.push(`no Payload/<App>.app bundle found in ${archive.label}`);
      findings.push(
        makeFinding(
          "NREA-IOS-022",
          "medium",
          "IPA does not contain a Payload/<App>.app bundle",
          "audit-coverage",
          archive.label,
          "No archive entry matched Payload/<App>.app/; this may not be a standard iOS IPA layout. Path and text rules still applied to listed entries.",
          "Package the app with Xcode/archive export so the IPA contains Payload/<App>.app/Info.plist and the app bundle."
        )
      );
    }

    const bundleMeta = summarizeBundle(entries, bundleRoot);
    archiveRecord.frameworks = bundleMeta.frameworks;
    archiveRecord.plugins = bundleMeta.plugins;

    let inspectedBytes = 0;

    const markUninspected = (entry) => {
      if (entry.uninspectedReason === null) entry.uninspectedReason = "limited";
      archiveRecord.entries_uninspected += 1;
    };

    const readSpecialEntry = (entry, maxBytes, labelForError) => {
      if (entry.uninspectedReason) {
        markUninspected(entry);
        return { error: `entry was not inspected (${entry.uninspectedReason})` };
      }
      if (entry.uncompSize > maxBytes) {
        entry.uninspectedReason = `${labelForError}-size-limit`;
        markUninspected(entry);
        return { error: `entry exceeds ${maxBytes}-byte parse limit` };
      }
      if (inspectedBytes + entry.uncompSize > limits.maxTotalInspectedBytes) {
        archiveRecord.entries_budget_limited += 1;
        entry.uninspectedReason = "total-byte-budget";
        markUninspected(entry);
        return { error: "total inspected byte budget exhausted" };
      }
      try {
        const data = readEntryData(fd, parsed.cdOffset, entry, limits);
        inspectedBytes += data.length;
        return { data };
      } catch (err) {
        if (err instanceof ZipFormatError) {
          archiveRecord.entries_read_errors += 1;
          markUninspected(entry);
          return { error: err.message };
        }
        return { error: "entry could not be read" };
      }
    };

    // Info.plist is processed first so it is checked before other entries consume the byte budget.
    const infoPath = bundleRoot ? `${bundleRoot}/Info.plist` : null;
    const infoEntry = infoPath
      ? entries.find((entry) => entry.label === infoPath && !entry.duplicate)
      : null;
    const infoPlist = archiveRecord.info_plist;
    const failInfoPlist = (findingPath, message) => {
      infoPlist.error = message;
      notes.push(`Info.plist could not be audited: ${archive.label} (${message})`);
      findings.push(
        makeFinding(
          "NREA-IOS-015",
          "medium",
          "Info.plist could not be parsed or inspected",
          "audit-coverage",
          findingPath,
          `Info.plist checks were not performed: ${message}.`,
          "Audit an IPA with a standard XML or binary Info.plist inside Payload/<App>.app/ within --max-plist-bytes, or inspect the built app bundle."
        )
      );
    };
    const infoFindingPath = `${archive.label}!${infoPath ?? "Payload/<App>.app/Info.plist"}`;
    if (!infoEntry) {
      failInfoPlist(infoFindingPath, infoPath ? "Info.plist not found in app bundle" : "Info.plist not found (no app bundle)");
    } else {
      infoPlist.present = true;
      infoEntry.specialHandled = true;
      const result = readSpecialEntry(infoEntry, limits.maxPlistBytes, "plist");
      if (result.error) {
        failInfoPlist(infoFindingPath, result.error);
      } else {
        try {
          const parsedPlist = parsePlistBuffer(result.data);
          const fields = extractInfoPlistFields(parsedPlist);
          infoPlist.format = parsedPlist.format;
          infoPlist.parsed = true;
          infoPlist.get_task_allow = fields.get_task_allow;
          infoPlist.ui_file_sharing_enabled = fields.ui_file_sharing_enabled;
          infoPlist.app_transport_security_present = fields.app_transport_security_present;
          infoPlist.allows_arbitrary_loads = fields.allows_arbitrary_loads;
          infoPlist.bundle_identifier_present = fields.bundle_identifier_present;
          addInfoPlistFindings(infoFindingPath, infoPlist, findings);
        } catch (err) {
          if (err instanceof PlistFormatError) {
            failInfoPlist(infoFindingPath, err.message);
          } else {
            failInfoPlist(infoFindingPath, "Info.plist could not be parsed");
          }
        }
      }
    }

    // Embedded provisioning profiles (usually Payload/<App>.app/embedded.mobileprovision).
    const profileEntries = entries.filter(
      (entry) => isProvisioningProfileLabel(entry.label) && !entry.duplicate
    );
    const MAX_PROFILES = 8;
    if (profileEntries.length === 0) {
      notes.push(`embedded.mobileprovision not found in ${bundleRoot ?? archive.label}`);
    }
    if (profileEntries.length > MAX_PROFILES) {
      notes.push(
        `provisioning profile limit reached in ${archive.label}: audited ${MAX_PROFILES} of ${profileEntries.length} embedded.mobileprovision entries`
      );
    }
    for (const profileEntry of profileEntries.slice(0, MAX_PROFILES)) {
      const profileFindingPath = `${archive.label}!${profileEntry.label}`;
      const record = emptyProvisioningRecord(profileFindingPath);
      archiveRecord.provisioning_profiles.push(record);
      profileEntry.specialHandled = true;
      const failProfile = (message) => {
        record.error = message;
        notes.push(`provisioning profile could not be audited: ${profileEntry.label} (${message})`);
        findings.push(
          makeFinding(
            "NREA-IOS-016",
            "medium",
            "Embedded provisioning profile could not be parsed or inspected",
            "audit-coverage",
            profileFindingPath,
            `Provisioning profile checks were not performed: ${message}.`,
            "Audit an IPA whose embedded.mobileprovision contains a standard XML plist payload within --max-plist-bytes, or inspect the provisioning profile in the release pipeline."
          )
        );
      };
      const result = readSpecialEntry(profileEntry, limits.maxPlistBytes, "profile");
      if (result.error) {
        failProfile(result.error);
      } else {
        try {
          const parsedProfile = parseProvisioningProfileBuffer(result.data);
          const fields = extractProvisioningFields(parsedProfile);
          record.format = parsedProfile.format;
          record.parsed = true;
          record.get_task_allow = fields.get_task_allow;
          record.provisioned_devices_present = fields.provisioned_devices_present;
          record.provisioned_devices_count = fields.provisioned_devices_count;
          record.expiration_present = fields.expiration_present;
          record.expired = fields.expired;
          record.provisions_all_devices = fields.provisions_all_devices;
          addProvisioningFindings(profileFindingPath, record, findings);
        } catch (err) {
          if (err instanceof PlistFormatError) {
            failProfile(err.message);
          } else {
            failProfile("provisioning profile could not be parsed");
          }
        }
      }
    }

    for (const entry of entries) {
      const findingPath = `${archive.label}!${entry.label}`;
      const size = entry.uncompSize;
      const emitMapFinding = (mapInfo) => {
        if (mapInfo && mapInfo.isMap && mapInfo.sources > 0 && mapInfo.contentLen > 0) {
          findings.push(
            makeFinding(
              "NREA-IOS-002",
              "high",
              "Source map exposing embedded original source inside IPA archive",
              "source-map-exposure",
              findingPath,
              `Source map references original sources and embeds sourcesContent entries: ${mapInfo.contentLen} (${size}-byte file).`,
              "Do not ship source maps inside the IPA. Archive them privately for crash symbolication or upload them to an access-controlled error-reporting service."
            )
          );
        } else if (mapInfo && mapInfo.isMap && mapInfo.sources > 0) {
          findings.push(
            makeFinding(
              "NREA-IOS-002",
              "medium",
              "Source map shipped inside IPA archive",
              "source-map-exposure",
              findingPath,
              `Source map references original source files without embedded sourcesContent (${size}-byte file).`,
              "Do not ship source maps inside the IPA. Archive them privately for crash symbolication or upload them to an access-controlled error-reporting service."
            )
          );
        } else {
          findings.push(
            makeFinding(
              "NREA-IOS-002",
              "medium",
              "Source map shipped inside IPA archive",
              "source-map-exposure",
              findingPath,
              `Source map entry present (${size}-byte file inside archive); source maps can expose internal source structure.`,
              "Do not ship source maps inside the IPA. Archive them privately for crash symbolication or upload them to an access-controlled error-reporting service."
            )
          );
        }
      };

      if (entry.duplicate) {
        archiveRecord.entries_duplicate += 1;
        markUninspected(entry);
        continue;
      }
      if (entry.encrypted) archiveRecord.entries_encrypted += 1;
      if (entry.method !== 0 && entry.method !== 8) {
        archiveRecord.entries_unsupported_compression += 1;
      }
      if (entry.uninspectedReason === "entry-size-limit") archiveRecord.entries_size_limited += 1;
      if (entry.uninspectedReason === "compression-ratio-limit") {
        archiveRecord.entries_ratio_limited += 1;
      }

      if (entry.unsafe) {
        findings.push(
          makeFinding(
            "NREA-IOS-014",
            "medium",
            "Archive entry has an unsafe path",
            "archive-path-safety",
            findingPath,
            `Entry name is traversal, absolute, drive-qualified, non-canonical or too long; reported label is sanitized (${size}-byte entry).`,
            "Repackage the archive without traversal, absolute, drive-qualified, control-character or backslash entry names."
          )
        );
      }

      addPathFindings(findingPath, entry.label, size, findings);

      if (entry.specialHandled) continue;

      if (entry.uninspectedReason) {
        markUninspected(entry);
        if (isSourceMapEntry(entry.label)) emitMapFinding(null);
        continue;
      }

      if (isMachOBinaryEntry(entry.label, bundleRoot)) {
        const binaries = archiveRecord.binaries;
        binaries.count += 1;
        binaries.bytes += size;
        if (inspectedBytes + size > limits.maxTotalInspectedBytes) {
          archiveRecord.entries_budget_limited += 1;
          markUninspected(entry);
          continue;
        }
        try {
          const data = readEntryData(fd, parsed.cdOffset, entry, limits);
          inspectedBytes += data.length;
          binaries.inspected += 1;
          if (hasMachOMagic(data)) binaries.macho_magic += 1;
          const markers = [];
          const head = data.subarray(0, Math.min(data.length, 256 * 1024));
          if (head.includes(Buffer.from(".debug_info", "latin1"))) markers.push(".debug_info");
          if (head.includes(Buffer.from(".debug_line", "latin1"))) markers.push(".debug_line");
          if (head.includes(Buffer.from(".symtab", "latin1"))) markers.push(".symtab");
          if (markers.length > 0) {
            binaries.debug_markers.push({ path: entry.label, markers });
            findings.push(
              makeFinding(
                "NREA-IOS-021",
                "medium",
                "Debug section marker strings observed in embedded Mach-O binary",
                "debug-symbol-exposure",
                findingPath,
                `Mach-O binary contains debug section marker strings (${markers.join(", ")}). This is a conservative string check, not full Mach-O section parsing.`,
                "Strip debug symbols before shipping (Xcode Release build with Strip Debug Symbols During Copy / Strip Linked Product enabled) and upload dSYMs privately to your crash reporting service."
              )
            );
          }
        } catch (err) {
          archiveRecord.entries_read_errors += 1;
          markUninspected(entry);
          notes.push(
            `entry could not be read in ${archive.label}: ${entry.label} (${
              err instanceof ZipFormatError ? err.message : "read failed"
            })`
          );
        }
        continue;
      }

      if (isTextLikeEntry(entry.label)) {
        if (size > limits.maxTextBytes) {
          textStats.skipped_size_limit += 1;
          if (isSourceMapEntry(entry.label)) emitMapFinding(null);
        } else if (textStats.files_scanned >= limits.maxTextFiles) {
          textStats.skipped_file_budget += 1;
          if (isSourceMapEntry(entry.label)) emitMapFinding(null);
        } else if (textStats.bytes_scanned + size > limits.maxTotalTextBytes) {
          textStats.skipped_byte_budget += 1;
          if (isSourceMapEntry(entry.label)) emitMapFinding(null);
        } else if (inspectedBytes + size > limits.maxTotalInspectedBytes) {
          archiveRecord.entries_budget_limited += 1;
          markUninspected(entry);
          if (isSourceMapEntry(entry.label)) emitMapFinding(null);
        } else {
          try {
            const data = readEntryData(fd, parsed.cdOffset, entry, limits);
            inspectedBytes += data.length;
            textStats.files_scanned += 1;
            textStats.bytes_scanned += data.length;
            const text = data.toString("utf8");
            if (isSourceMapEntry(entry.label)) emitMapFinding(parseSourceMap(text));
            const contentMatches = scanTextContent(text);
            if (contentMatches.length > 0) {
              let severity = "high";
              for (const match of contentMatches) {
                if (SEVERITY_RANK[match.severity] > SEVERITY_RANK[severity]) severity = match.severity;
              }
              const labels = contentMatches.map((match) => match.label).join(", ");
              findings.push(
                makeFinding(
                  "NREA-IOS-007",
                  severity,
                  "Possible private key or credential pattern embedded in shipped text entry",
                  "secret-exposure",
                  findingPath,
                  `Embedded credential pattern matched in extracted text (value redacted): ${labels}.`,
                  "Remove the key/credential from the release, rotate it immediately, and move authoritative logic and secrets to a server you control."
                )
              );
            }
            if (DEMO_MARKER_RE.test(text)) {
              findings.push(
                makeFinding(
                  "NREA-IOS-020",
                  "info",
                  "Synthetic placeholder marker observed in shipped text entry",
                  "fixture-verification",
                  findingPath,
                  "Known synthetic placeholder marker observed in extracted text; placeholder only, not a credential.",
                  "Informational only: this marker verifies bounded in-memory text extraction on the NREA synthetic iOS fixture."
                )
              );
            }
          } catch (err) {
            textStats.skipped_read_error += 1;
            archiveRecord.entries_read_errors += 1;
            markUninspected(entry);
            if (isSourceMapEntry(entry.label)) emitMapFinding(null);
            notes.push(
              `entry could not be read in ${archive.label}: ${entry.label} (${
                err instanceof ZipFormatError ? err.message : "read failed"
              })`
            );
          }
        }
      }
    }

    const fw = archiveRecord.frameworks;
    const pl = archiveRecord.plugins;
    if (fw.count > 0 || pl.count > 0) {
      const binaries = archiveRecord.binaries;
      const markerSummary =
        binaries.debug_markers.length > 0
          ? `; debug section markers observed in: ${binaries.debug_markers
              .map((item) => `${item.path} (${item.markers.join(", ")})`)
              .join("; ")}`
          : "; no .debug_info/.debug_line/.symtab markers observed in inspected binaries";
      findings.push(
        makeFinding(
          "NREA-IOS-019",
          "info",
          "Frameworks or app extensions shipped inside IPA archive",
          "bundle-metadata",
          archive.label,
          `${fw.count} framework(s)${fw.names.length > 0 ? ` (${fw.names.join(", ")})` : ""}, ${
            pl.count
          } plug-in/appex extension(s)${pl.names.length > 0 ? ` (${pl.names.join(", ")})` : ""}; ` +
            `${binaries.count} embedded Mach-O binary entr${binaries.count === 1 ? "y" : "ies"} ` +
            `(${binaries.bytes} bytes; inspected ${binaries.inspected}/${binaries.count}; Mach-O magic verified: ${
              binaries.macho_magic
            })${markerSummary}.`,
          "Informational metadata only: embedded frameworks are expected in many IPAs. Ship release builds of frameworks, strip debug symbols before packaging, and keep authoritative logic server-side."
        )
      );
    }

    if (entries.length > 0 && archiveRecord.entries_duplicate > 0) {
      notes.push(
        `archive ${archive.label}: ${archiveRecord.entries_duplicate} duplicate entry name(s); duplicate entries were not inspected`
      );
    }
    if (archiveRecord.entries_uninspected > 0) {
      notes.push(
        `archive ${archive.label}: ${archiveRecord.entries_uninspected} entr${
          archiveRecord.entries_uninspected === 1 ? "y was" : "ies were"
        } not inspected (encrypted=${archiveRecord.entries_encrypted}, unsupported_compression=${
          archiveRecord.entries_unsupported_compression
        }, ratio_limit=${archiveRecord.entries_ratio_limited}, size_limit=${
          archiveRecord.entries_size_limited
        }, byte_budget=${archiveRecord.entries_budget_limited}, read_error=${
          archiveRecord.entries_read_errors
        }); path rules only where applicable`
      );
    }
    if (archiveRecord.entries_truncated) {
      notes.push(
        `entry limit reached in ${archive.label}: audited ${archiveRecord.entries_scanned} of ${
          archiveRecord.entries_total
        } ZIP entries (--max-entries ${limits.maxEntries})`
      );
    }
    const skippedTotal =
      textStats.skipped_size_limit +
      textStats.skipped_file_budget +
      textStats.skipped_byte_budget +
      textStats.skipped_read_error;
    if (skippedTotal > 0) {
      notes.push(
        `text extraction bounds skipped ${skippedTotal} text-like entr${skippedTotal === 1 ? "y" : "ies"} in ${
          archive.label
        } (size=${textStats.skipped_size_limit}, file_budget=${textStats.skipped_file_budget}, ` +
          `byte_budget=${textStats.skipped_byte_budget}, read_error=${textStats.skipped_read_error})`
      );
    }

    const limitedParts = [];
    if (archiveRecord.entries_truncated) limitedParts.push("entry limit reached");
    if (archiveRecord.entries_duplicate > 0) limitedParts.push(`duplicate_names=${archiveRecord.entries_duplicate}`);
    if (archiveRecord.entries_encrypted > 0) limitedParts.push(`encrypted=${archiveRecord.entries_encrypted}`);
    if (archiveRecord.entries_unsupported_compression > 0) {
      limitedParts.push(`unsupported_compression=${archiveRecord.entries_unsupported_compression}`);
    }
    if (archiveRecord.entries_ratio_limited > 0) {
      limitedParts.push(`compression_ratio_limit=${archiveRecord.entries_ratio_limited}`);
    }
    if (archiveRecord.entries_size_limited > 0) {
      limitedParts.push(`entry_size_limit=${archiveRecord.entries_size_limited}`);
    }
    if (archiveRecord.entries_budget_limited > 0) {
      limitedParts.push(`total_byte_budget=${archiveRecord.entries_budget_limited}`);
    }
    if (archiveRecord.entries_read_errors > 0) {
      limitedParts.push(`read_errors=${archiveRecord.entries_read_errors}`);
    }
    if (skippedTotal > 0) limitedParts.push(`text_skipped=${skippedTotal}`);
    if (limitedParts.length > 0) {
      findings.push(
        makeFinding(
          "NREA-IOS-017",
          "medium",
          "Archive entries were not fully inspected",
          "audit-coverage",
          archive.label,
          `Coverage was limited (${limitedParts.join(", ")}). Uninspected entries were not claimed clean; path rules still apply where entries were listed.`,
          "Review the archive counters and notes, raise the relevant --max-* bound deliberately, and ensure duplicate/encrypted/unsupported entries are not shipped in a release IPA."
        )
      );
    }

    return { archive: archiveRecord, findings, notes };
  } finally {
    if (fd !== null) {
      try {
        closeSync(fd);
      } catch {
        // ignore close errors
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Directory discovery, report, CLI
// ---------------------------------------------------------------------------

function discoverArchives(target, maxSearchDepth) {
  const found = [];
  const walk = (dirAbs, relPrefix, depth) => {
    if (depth > maxSearchDepth) return;
    let entries;
    try {
      entries = readdirSync(dirAbs, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name, "en"));
    for (const dirent of entries) {
      if (dirent.isSymbolicLink()) continue;
      const abs = path.join(dirAbs, dirent.name);
      const rel = relPrefix ? `${relPrefix}/${dirent.name}` : dirent.name;
      if (dirent.isDirectory()) {
        if (dirent.name === ".git") continue;
        if (depth + 1 <= maxSearchDepth) walk(abs, rel, depth + 1);
      } else if (dirent.isFile() && dirent.name.toLowerCase().endsWith(".ipa")) {
        found.push({ abs, label: rel });
      }
    }
  };
  walk(target, "", 0);
  found.sort((a, b) => a.label.localeCompare(b.label, "en"));
  return found;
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

function validateLimits(limits) {
  const positive = [
    "maxArchives",
    "maxEntries",
    "maxEntryBytes",
    "maxTotalInspectedBytes",
    "maxCompressionRatio",
    "maxTextFiles",
    "maxTextBytes",
    "maxTotalTextBytes",
    "maxPlistBytes",
    "maxArchiveBytes",
    "maxCentralDirectoryBytes",
    "maxPathLength"
  ];
  for (const key of positive) {
    if (!Number.isInteger(limits[key]) || limits[key] <= 0) {
      throw new Error(`limit ${key} must be a positive integer`);
    }
  }
  if (!Number.isInteger(limits.maxSearchDepth) || limits.maxSearchDepth < 0) {
    throw new Error("limit maxSearchDepth must be a non-negative integer");
  }
}

export async function scanRelease(targetInput, options = {}) {
  const limits = { ...DEFAULT_LIMITS, ...(options.limits || {}) };
  validateLimits(limits);
  const target = path.resolve(targetInput);
  if (!existsSync(target)) throw new Error(`target not found: ${targetInput}`);
  const targetStat = statSync(target);
  if (!targetStat.isDirectory() && !targetStat.isFile()) {
    throw new Error("target must be a release directory or an .ipa file");
  }

  let targetKind;
  let archiveFiles;
  if (targetStat.isDirectory()) {
    targetKind = "release-directory";
    archiveFiles = discoverArchives(target, limits.maxSearchDepth);
  } else {
    if (!target.toLowerCase().endsWith(".ipa")) {
      throw new Error("target must be a release directory or an .ipa file");
    }
    targetKind = "ipa-archive";
    archiveFiles = [{ abs: target, label: path.basename(target) }];
  }

  const archivesFound = archiveFiles.length;
  const selectedArchives = archiveFiles.slice(0, limits.maxArchives);
  const archivesTruncated = archivesFound > selectedArchives.length;
  const archives = [];
  const findings = [];
  const notes = [];

  if (archivesTruncated) {
    notes.push(
      `archive limit reached: scanned ${selectedArchives.length} of ${archivesFound} .ipa files ` +
        `(--max-archives ${limits.maxArchives})`
    );
  }
  if (archivesFound === 0) notes.push("no .ipa archives found under target");

  for (const archive of selectedArchives) {
    const result = await scanArchive(archive, limits);
    archives.push(result.archive);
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
    archives_found: archivesFound,
    archives_scanned: archives.length,
    archives_truncated: archivesTruncated,
    archives,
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
    "--max-archives": ["maxArchives", false],
    "--max-search-depth": ["maxSearchDepth", true],
    "--max-entries": ["maxEntries", false],
    "--max-entry-bytes": ["maxEntryBytes", false],
    "--max-total-inspected-bytes": ["maxTotalInspectedBytes", false],
    "--max-compression-ratio": ["maxCompressionRatio", false],
    "--max-text-files": ["maxTextFiles", false],
    "--max-text-bytes": ["maxTextBytes", false],
    "--max-total-text-bytes": ["maxTotalTextBytes", false],
    "--max-plist-bytes": ["maxPlistBytes", false],
    "--max-archive-bytes": ["maxArchiveBytes", false],
    "--max-central-directory-bytes": ["maxCentralDirectoryBytes", false],
    "--max-path-length": ["maxPathLength", false]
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
    process.stderr.write(`scan-ipa: ${err.message}\n\n${USAGE}`);
    return 2;
  }
  if (opts.help) {
    process.stdout.write(USAGE);
    return 0;
  }
  if (!opts.target) {
    process.stderr.write(`scan-ipa: missing <release-dir|app.ipa>\n\n${USAGE}`);
    return 2;
  }
  if (opts.failOn !== "none" && !Object.prototype.hasOwnProperty.call(SEVERITY_RANK, opts.failOn)) {
    process.stderr.write(
      "scan-ipa: unknown --fail-on (expected: info, low, medium, high, critical, none)\n"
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
      `ios-ipa-adapter (experimental): ${report.archives_scanned}/${report.archives_found} archive(s), ` +
        `${s.total} finding(s) [critical=${s.critical} high=${s.high} medium=${s.medium} low=${s.low} info=${s.info}]\n`
    );
    for (const finding of report.findings) {
      process.stdout.write(`  - [${finding.severity}] ${finding.rule_id} ${finding.path}: ${finding.title}\n`);
    }
    for (const note of report.notes) process.stdout.write(`  note: ${note}\n`);
    if (opts.json) process.stdout.write(`report: ${toPosix(opts.json)}\n`);

    const failing = countAtOrAbove(report.findings, opts.failOn);
    if (failing > 0) {
      process.stderr.write(
        `ios-ipa-adapter: ${failing} finding(s) at or above severity "${opts.failOn}"\n`
      );
      return 1;
    }
    return 0;
  } catch (err) {
    process.stderr.write(`ios-ipa-adapter: ${err.message}\n`);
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
