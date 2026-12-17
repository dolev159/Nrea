#!/usr/bin/env node
// NREA optional Android APK release-audit adapter (experimental).
//
// Scans a release directory for *.apk / *.aab files (or a single .apk / .aab
// file), parses the ZIP central directory in memory with Node stdlib only,
// lists entries bounded, verifies CRC-32 for inspected entries, flags shipped
// sources, source maps, ProGuard/R8 mappings, debug symbols, .env/dev configs,
// internal notes, unsafe entry paths and credential-like text patterns, and
// conservatively parses AndroidManifest.xml (binary AXML or plain-text XML)
// for debuggable/cleartext/allowBackup/exported-component flags, and inspects
// classes*.dex entries with a bounded metadata-only DEX parser (debug_info,
// source_file_idx, string-table absolute build paths, Kotlin metadata; no
// disassembly or decompilation). Archive contents are never extracted to disk.
//
// Supported ZIP layout: classic ZIP (single disk, stored and deflated entries,
// CRC-32 checked). ZIP64, multi-disk archives, encrypted entries, unsupported
// compression methods, entries above the size/ratio/byte budgets, duplicate
// entry names and CRC mismatches are reported as uninspected/limited (never as
// clean). Corrupt/truncated archives fail closed with NREA-APK-009.
//
// Usage:
//   node integrations/android/scan-apk.mjs <release-dir|app.apk|app.aab> [options]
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
import { BundleManifestError, parseBundleManifest } from "./bundle-manifest.mjs";
import { DexFormatError, isDexEntry, parseDexBuffer } from "./scan-dex.mjs";

const ADAPTER_NAME = "nrea-android-apk-adapter";
const ADAPTER_VERSION = "0.2.0";
const DEFAULT_FAIL_ON = "high";

const ADAPTER_CAPABILITIES = Object.freeze([
  {
    id: "android-apk-archive-audit",
    name: "Android APK/AAB archive exposure audit",
    status: "experimental",
    detail:
      "Bounded classic-ZIP central-directory, manifest (AXML/plain XML or AAB base protobuf), text and native metadata checks in memory; no extraction to disk, execution or rewriting."
  },
  {
    id: "android-dex-metadata",
    name: "Android DEX metadata audit",
    status: "experimental",
    detail:
      "Bounded classes*.dex header/map/string/class/code metadata checks (debug_info, source_file_idx, redacted absolute build paths, Kotlin metadata marker advisory, multi-dex counters) for DEX 035-040; metadata and string scan only, no disassembly, decompilation or execution."
  }
]);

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
  maxManifestBytes: 2 * 1024 * 1024,
  maxArchiveBytes: 256 * 1024 * 1024,
  maxCentralDirectoryBytes: 64 * 1024 * 1024,
  maxPathLength: 512,
  maxDexFiles: 32,
  maxDexBytes: 64 * 1024 * 1024,
  maxDexStrings: 200000,
  maxDexTypes: 200000,
  maxDexClasses: 100000,
  maxDexMethods: 500000,
  maxDexStringBytes: 4096,
  maxDexTotalStringBytes: 4 * 1024 * 1024,
  maxDexReportedItems: 16
});

const SEVERITY_RANK = Object.freeze({ info: 0, low: 1, medium: 2, high: 3, critical: 4 });

const TEXT_EXTENSIONS = new Set([
  ".txt", ".md", ".json", ".xml", ".config", ".conf", ".js", ".mjs", ".cjs", ".ts", ".tsx",
  ".jsx", ".java", ".kt", ".kts", ".scala", ".py", ".html", ".css", ".yml", ".yaml", ".toml",
  ".ini", ".properties", ".env", ".log", ".map", ".pro", ".gradle", ".sh", ".bat", ".ps1",
  ".csv"
]);

const SHIPPED_SOURCE_EXTENSIONS = [
  ".java", ".kt", ".kts", ".scala", ".py", ".ts", ".tsx", ".jsx", ".dart", ".swift", ".go",
  ".rs", ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".hh", ".hxx", ".inl", ".ipp", ".cs",
  ".rb", ".php", ".vue", ".svelte", ".m", ".mm"
];

const COMPONENT_TYPES = new Set(["activity", "activity-alias", "service", "receiver", "provider"]);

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

const USAGE = `Usage: node scan-apk.mjs <release-dir|app.apk|app.aab> [options]

Options:
  --json <file>                    Write the JSON report to this path
  --fail-on <level>                info | low | medium | high | critical | none (default: ${DEFAULT_FAIL_ON})
  --max-archives <n>               Maximum .apk/.aab archives to scan (default: ${DEFAULT_LIMITS.maxArchives})
  --max-search-depth <n>           Directory recursion depth when finding archives (default: ${DEFAULT_LIMITS.maxSearchDepth})
  --max-entries <n>                Maximum ZIP entries audited per archive (default: ${DEFAULT_LIMITS.maxEntries})
  --max-entry-bytes <n>            Maximum uncompressed bytes per inspected entry (default: ${DEFAULT_LIMITS.maxEntryBytes})
  --max-total-inspected-bytes <n>  Maximum uncompressed bytes decompressed per archive (default: ${DEFAULT_LIMITS.maxTotalInspectedBytes})
  --max-compression-ratio <n>      Maximum uncompressed/compressed ratio for inspected entries (default: ${DEFAULT_LIMITS.maxCompressionRatio})
  --max-text-files <n>             Maximum text entries extracted in memory (default: ${DEFAULT_LIMITS.maxTextFiles})
  --max-text-bytes <n>             Maximum bytes extracted per text entry (default: ${DEFAULT_LIMITS.maxTextBytes})
  --max-total-text-bytes <n>       Maximum text bytes extracted per archive (default: ${DEFAULT_LIMITS.maxTotalTextBytes})
  --max-manifest-bytes <n>         Maximum AndroidManifest.xml bytes parsed (default: ${DEFAULT_LIMITS.maxManifestBytes})
  --max-archive-bytes <n>          Maximum archive file size in bytes before skipping (default: ${DEFAULT_LIMITS.maxArchiveBytes})
  --max-central-directory-bytes <n> Maximum ZIP central directory bytes read (default: ${DEFAULT_LIMITS.maxCentralDirectoryBytes})
  --max-path-length <n>            Maximum characters in an entry path label (default: ${DEFAULT_LIMITS.maxPathLength})
  --max-dex-files <n>              Maximum classes*.dex entries parsed per archive (default: ${DEFAULT_LIMITS.maxDexFiles})
  --max-dex-bytes <n>              Maximum bytes per classes*.dex entry (default: ${DEFAULT_LIMITS.maxDexBytes})
  --max-dex-strings <n>            Maximum DEX string_ids entries (default: ${DEFAULT_LIMITS.maxDexStrings})
  --max-dex-types <n>              Maximum DEX type_ids entries (default: ${DEFAULT_LIMITS.maxDexTypes})
  --max-dex-classes <n>            Maximum DEX class_defs entries (default: ${DEFAULT_LIMITS.maxDexClasses})
  --max-dex-methods <n>            Maximum DEX method_ids / encoded methods (default: ${DEFAULT_LIMITS.maxDexMethods})
  --max-dex-string-bytes <n>       Maximum bytes decoded per DEX string (default: ${DEFAULT_LIMITS.maxDexStringBytes})
  --max-dex-total-string-bytes <n> Maximum DEX string bytes decoded per file (default: ${DEFAULT_LIMITS.maxDexTotalStringBytes})
  --max-dex-reported-items <n>     Maximum DEX source names / redacted paths listed (default: ${DEFAULT_LIMITS.maxDexReportedItems})
  -h, --help                       Show this help

Exit codes: 0 pass, 1 findings at/above threshold, 2 usage or IO error.
`;

export class ZipFormatError extends Error {
  constructor(message) {
    super(message);
    this.name = "ZipFormatError";
  }
}

export class ManifestFormatError extends Error {
  constructor(message) {
    super(message);
    this.name = "ManifestFormatError";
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
  if (/(?:^|\/)(?:assets\/)?src\/.*\.(?:js|mjs|cjs)$/.test(lower)) return true;
  return SHIPPED_SOURCE_EXTENSIONS.some((ext) => lower.endsWith(ext));
}

export function debugSymbolInfo(entry) {
  const lower = String(entry).toLowerCase();
  const base = basenameOf(lower);
  if (base === "mapping.txt") return { severity: "high", kind: "mapping" };
  if (lower.endsWith(".pdb")) return { severity: "high", kind: "pdb" };
  if (lower.endsWith(".debug") || lower.endsWith(".dbg") || lower.endsWith(".sym")) {
    return { severity: "medium", kind: "symbol" };
  }
  return null;
}

export function isEnvEntry(entry) {
  const base = basenameOf(entry);
  return base === ".env" || base.endsWith(".env") || base.startsWith(".env.");
}

export function devConfigInfo(entry) {
  const base = basenameOf(entry);
  if (base === "google-services.json") return { severity: "medium", kind: "google-services" };
  if (
    /^(?:application[-_.])?(?:dev|development|staging|test|local)(?:[-_.][^/]*)?\.(?:json|properties|ya?ml|xml|ini|conf)$/.test(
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

export function isNativeLibEntry(entry) {
  return /^lib\/[^/]+\/[^/]+\.so$/.test(String(entry));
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
        "NREA-APK-001",
        "high",
        "Source code file shipped inside APK archive",
        "source-exposure",
        findingPath,
        `Entry matches shipped-source policy (${size}-byte file inside archive). Release APKs normally ship compiled DEX, not source files.`,
        "Remove Java/Kotlin/other source files from assets and raw resources before packaging; ship only compiled DEX/runtime assets."
      )
    );
  }

  const debugInfo = debugSymbolInfo(entry);
  if (debugInfo) {
    const titles = {
      mapping: "ProGuard/R8 deobfuscation mapping shipped inside APK archive",
      pdb: "Debug symbol file (.pdb) shipped inside APK archive",
      symbol: "Debug symbol file shipped inside APK archive"
    };
    findings.push(
      makeFinding(
        "NREA-APK-003",
        debugInfo.severity,
        titles[debugInfo.kind],
        "debug-symbol-exposure",
        findingPath,
        `Entry matches debug-symbol/mapping policy (${size}-byte file inside archive); mappings and symbol files make reverse engineering easier.`,
        "Do not ship proguard/mapping.txt or symbol files in the APK; upload mapping.txt privately to Play Console / crash reporting for retracing."
      )
    );
  }

  if (isEnvEntry(entry)) {
    findings.push(
      makeFinding(
        "NREA-APK-004",
        "high",
        "Environment/configuration file (.env) shipped inside APK archive",
        "config-exposure",
        findingPath,
        `Entry matches .env policy (${size}-byte file inside archive). Environment files often carry endpoints and credentials.`,
        "Remove .env files from the APK; ship only production runtime configuration with no secrets and keep authoritative secrets server-side."
      )
    );
  }

  const devConfig = devConfigInfo(entry);
  if (devConfig) {
    const titles = {
      "dev-config": "Development configuration shipped inside APK archive",
      "google-services": "google-services.json shipped inside APK archive (advisory)"
    };
    const kindLabel = {
      "dev-config": "development configuration policy",
      "google-services": "google-services.json policy (often runtime-required; contains project/app IDs)"
    };
    findings.push(
      makeFinding(
        "NREA-APK-005",
        devConfig.severity,
        titles[devConfig.kind],
        "config-exposure",
        findingPath,
        `Entry matches ${kindLabel[devConfig.kind]} (${size}-byte file inside archive). Development configuration can leak internal endpoints, flags, or project identifiers.`,
        "Remove dev/staging/test configs before packaging. If google-services.json is required at runtime, restrict API keys and confirm no secrets are embedded."
      )
    );
  }

  if (isInternalDocEntry(entry)) {
    findings.push(
      makeFinding(
        "NREA-APK-006",
        "medium",
        "Internal developer notes shipped inside APK archive",
        "documentation-exposure",
        findingPath,
        `Internal developer notes present (${size}-byte file inside archive); design notes reveal business rules to human and AI analysts.`,
        "Keep internal notes in the private repository and exclude them from the APK assets."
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
// Conservative AndroidManifest.xml parsing (binary AXML + plain-text XML)
// ---------------------------------------------------------------------------

const RES_ATTR_NAMES = new Map([
  [0x0101000f, "debuggable"],
  [0x01010280, "allowBackup"],
  [0x010104ec, "usesCleartextTraffic"],
  [0x01010003, "name"],
  [0x01010010, "exported"]
]);
const ANDROID_ATTR_NAMES = new Set([
  "debuggable",
  "allowBackup",
  "usesCleartextTraffic",
  "name",
  "exported",
  "package"
]);

function emptyManifestRecord() {
  return {
    present: false,
    format: null,
    parsed: false,
    error: null,
    package: null,
    debuggable: null,
    allow_backup: null,
    uses_cleartext_traffic: null,
    exported_components: [],
    exported_components_truncated: false
  };
}

function sanitizeComponentName(value) {
  const text = String(value ?? "(unnamed)")
    .replace(/[\x00-\x1f\x7f]/g, "?")
    .replace(/\s+/g, " ");
  return text.length > 160 ? `${text.slice(0, 157)}...` : text;
}

function coerceBoolean(value) {
  if (typeof value === "boolean") return value;
  if (typeof value === "string") {
    const lower = value.trim().toLowerCase();
    if (lower === "true") return true;
    if (lower === "false") return false;
  }
  return null;
}

function readLen8(buf, pos, end) {
  if (pos >= end) throw new ManifestFormatError("string pool length is truncated");
  const b0 = buf[pos];
  if ((b0 & 0x80) !== 0) {
    if (pos + 1 >= end) throw new ManifestFormatError("string pool length is truncated");
    return { len: ((b0 & 0x7f) << 8) | buf[pos + 1], next: pos + 2 };
  }
  return { len: b0, next: pos + 1 };
}

function readLen16(buf, pos, end) {
  if (pos + 2 > end) throw new ManifestFormatError("string pool length is truncated");
  const u0 = buf.readUInt16LE(pos);
  if ((u0 & 0x8000) !== 0) {
    if (pos + 4 > end) throw new ManifestFormatError("string pool length is truncated");
    const u1 = buf.readUInt16LE(pos + 2);
    return { len: ((u0 & 0x7fff) << 16) | u1, next: pos + 4 };
  }
  return { len: u0, next: pos + 2 };
}

function parseStringPool(buf, chunkStart, headerSize, chunkSize) {
  if (headerSize < 28) throw new ManifestFormatError("string pool header is malformed");
  const stringCount = buf.readUInt32LE(chunkStart + 8);
  const flags = buf.readUInt32LE(chunkStart + 16);
  const stringsStart = buf.readUInt32LE(chunkStart + 20);
  if (stringCount > 100000) throw new ManifestFormatError("string pool has too many strings");
  const offsetsStart = chunkStart + headerSize;
  if (offsetsStart + stringCount * 4 > chunkStart + chunkSize) {
    throw new ManifestFormatError("string pool offsets are out of bounds");
  }
  if (stringCount === 0) return [];
  if (stringsStart < headerSize + stringCount * 4 || stringsStart > chunkSize) {
    throw new ManifestFormatError("string pool data offset is invalid");
  }
  const dataStart = chunkStart + stringsStart;
  const chunkEnd = chunkStart + chunkSize;
  const utf8 = (flags & 0x100) !== 0;
  const strings = [];
  for (let i = 0; i < stringCount; i += 1) {
    const offset = buf.readUInt32LE(offsetsStart + i * 4);
    let p = dataStart + offset;
    if (p >= chunkEnd) throw new ManifestFormatError("string pool string offset is out of bounds");
    if (utf8) {
      const utf16 = readLen8(buf, p, chunkEnd);
      const u8 = readLen8(buf, utf16.next, chunkEnd);
      const start = u8.next;
      if (u8.len > 4096) {
        strings.push("");
        continue;
      }
      if (start + u8.len + 1 > chunkEnd) {
        throw new ManifestFormatError("string pool string data is truncated");
      }
      if (buf[start + u8.len] !== 0) {
        throw new ManifestFormatError("string pool string is not NUL-terminated");
      }
      strings.push(buf.subarray(start, start + u8.len).toString("utf8"));
    } else {
      const units = readLen16(buf, p, chunkEnd);
      const start = units.next;
      if (units.len > 4096) {
        strings.push("");
        continue;
      }
      if (start + units.len * 2 + 2 > chunkEnd) {
        throw new ManifestFormatError("string pool string data is truncated");
      }
      if (buf.readUInt16LE(start + units.len * 2) !== 0) {
        throw new ManifestFormatError("string pool string is not NUL-terminated");
      }
      strings.push(buf.subarray(start, start + units.len * 2).toString("utf16le"));
    }
  }
  return strings;
}

function parseStartElement(buf, chunkStart, headerSize, chunkSize, strings, resourceMap, result) {
  if (headerSize < 16) throw new ManifestFormatError("element chunk header is malformed");
  const ext = chunkStart + headerSize;
  const chunkEnd = chunkStart + chunkSize;
  if (ext + 20 > chunkEnd) throw new ManifestFormatError("element attributes header is truncated");
  const nameIdx = buf.readUInt32LE(ext + 4);
  if (nameIdx >= strings.length) {
    throw new ManifestFormatError("element name index is out of range");
  }
  const elementName = strings[nameIdx];
  const attributeStart = buf.readUInt16LE(ext + 8);
  const attributeSize = buf.readUInt16LE(ext + 10);
  const attributeCount = buf.readUInt16LE(ext + 12);
  if (attributeCount > 1024) throw new ManifestFormatError("element has too many attributes");
  if (attributeCount > 0 && attributeSize < 20) {
    throw new ManifestFormatError("element attribute size is invalid");
  }
  const attrsStart = ext + attributeStart;
  if (attributeCount > 0 && (attributeStart < 20 || attrsStart + attributeCount * attributeSize > chunkEnd)) {
    throw new ManifestFormatError("element attributes are out of bounds");
  }
  const attrs = {};
  for (let i = 0; i < attributeCount; i += 1) {
    const a = attrsStart + i * attributeSize;
    const attrNameIdx = buf.readUInt32LE(a + 4);
    const rawValue = buf.readUInt32LE(a + 8);
    const dataType = buf.readUInt8(a + 15);
    const data = buf.readUInt32LE(a + 16);
    const resId = attrNameIdx < resourceMap.length ? resourceMap[attrNameIdx] : 0;
    let key = RES_ATTR_NAMES.get(resId) ?? null;
    if (!key) {
      const strName = attrNameIdx < strings.length ? strings[attrNameIdx] : "";
      if (ANDROID_ATTR_NAMES.has(strName)) key = strName;
    }
    if (!key) continue;
    let value = null;
    if (dataType === 0x12) {
      value = data !== 0;
    } else if (dataType === 0x03) {
      value = data < strings.length ? strings[data] : null;
    } else if (rawValue !== 0xffffffff && rawValue < strings.length) {
      value = strings[rawValue];
    }
    attrs[key] = value;
  }
  if (elementName === "manifest") {
    if (attrs.package !== undefined && attrs.package !== null && result.package === null) {
      result.package = String(attrs.package).replace(/[\x00-\x1f\x7f]/g, "?").slice(0, 255);
    }
  } else if (elementName === "application") {
    if (result.debuggable === null && attrs.debuggable !== undefined) {
      result.debuggable = coerceBoolean(attrs.debuggable);
    }
    if (result.allow_backup === null && attrs.allowBackup !== undefined) {
      result.allow_backup = coerceBoolean(attrs.allowBackup);
    }
    if (result.uses_cleartext_traffic === null && attrs.usesCleartextTraffic !== undefined) {
      result.uses_cleartext_traffic = coerceBoolean(attrs.usesCleartextTraffic);
    }
  } else if (COMPONENT_TYPES.has(elementName)) {
    if (coerceBoolean(attrs.exported) === true) {
      if (result.exported_components.length < 64) {
        result.exported_components.push({
          type: elementName,
          name: sanitizeComponentName(attrs.name ?? "(unnamed)")
        });
      } else {
        result.exported_components_truncated = true;
      }
    }
  }
}

export function parseBinaryManifest(buffer) {
  if (buffer.length < 8) throw new ManifestFormatError("binary manifest is truncated");
  const type = buffer.readUInt16LE(0);
  const headerSize = buffer.readUInt16LE(2);
  const size = buffer.readUInt32LE(4);
  if (type !== 0x0003) throw new ManifestFormatError("binary manifest has unexpected chunk type");
  if (headerSize < 8 || headerSize > size) {
    throw new ManifestFormatError("binary manifest header is malformed");
  }
  if (size > buffer.length) throw new ManifestFormatError("binary manifest is truncated");
  const result = {
    package: null,
    debuggable: null,
    allow_backup: null,
    uses_cleartext_traffic: null,
    exported_components: [],
    exported_components_truncated: false
  };
  let strings = null;
  let resourceMap = [];
  let pos = headerSize;
  while (pos + 8 <= size) {
    const ctype = buffer.readUInt16LE(pos);
    const hs = buffer.readUInt16LE(pos + 2);
    const cs = buffer.readUInt32LE(pos + 4);
    if (hs < 8 || cs < hs || pos + cs > size) {
      throw new ManifestFormatError("binary manifest chunk is malformed or truncated");
    }
    if (ctype === 0x0001) {
      strings = parseStringPool(buffer, pos, hs, cs);
    } else if (ctype === 0x0180) {
      const count = Math.floor((cs - hs) / 4);
      if (count > 100000) throw new ManifestFormatError("resource map is too large");
      resourceMap = [];
      for (let i = 0; i < count; i += 1) {
        resourceMap.push(buffer.readUInt32LE(pos + hs + i * 4));
      }
    } else if (ctype === 0x0102) {
      if (!strings) throw new ManifestFormatError("element appears before string pool");
      parseStartElement(buffer, pos, hs, cs, strings, resourceMap, result);
    }
    pos += cs;
  }
  if (!strings) throw new ManifestFormatError("binary manifest has no string pool");
  return result;
}

function plainAttr(attrs, name) {
  const re = new RegExp(`(?:^|\\s)(?:android:)?${name}\\s*=\\s*["']([^"']*)["']`, "i");
  const match = attrs.match(re);
  return match ? match[1] : null;
}

function findTagAttrsLinear(text, tagName) {
  const lower = text.toLowerCase();
  const needle = "<" + tagName.toLowerCase();
  let idx = 0;
  while ((idx = lower.indexOf(needle, idx)) !== -1) {
    const next = lower.charCodeAt(idx + needle.length);
    const boundary =
      Number.isNaN(next) ||
      next === 62 ||
      next === 47 ||
      next === 32 ||
      next === 9 ||
      next === 10 ||
      next === 13;
    if (boundary) {
      const end = text.indexOf(">", idx + needle.length);
      if (end === -1) return null;
      return text.slice(idx + needle.length, end);
    }
    idx += needle.length;
  }
  return null;
}

export function parsePlainManifest(text) {
  const manifestAttrs = findTagAttrsLinear(text, "manifest");
  if (manifestAttrs === null) throw new ManifestFormatError("plain-text manifest has no <manifest> element");
  const result = {
    package: plainAttr(manifestAttrs, "package"),
    debuggable: null,
    allow_backup: null,
    uses_cleartext_traffic: null,
    exported_components: [],
    exported_components_truncated: false
  };
  if (result.package !== null) {
    result.package = String(result.package).replace(/[\x00-\x1f\x7f]/g, "?").slice(0, 255);
  }
  const appAttrs = findTagAttrsLinear(text, "application");
  if (appAttrs !== null) {
    result.debuggable = coerceBoolean(plainAttr(appAttrs, "debuggable"));
    result.allow_backup = coerceBoolean(plainAttr(appAttrs, "allowBackup"));
    result.uses_cleartext_traffic = coerceBoolean(plainAttr(appAttrs, "usesCleartextTraffic"));
  }
  const components = new Set(["activity-alias", "activity", "service", "receiver", "provider"]);
  let i = 0;
  while (i < text.length) {
    const lt = text.indexOf("<", i);
    if (lt === -1) break;
    let j = lt + 1;
    while (j < text.length && /[A-Za-z0-9:_-]/.test(text[j])) j += 1;
    const tag = text.slice(lt + 1, j).toLowerCase();
    if (!components.has(tag)) {
      i = lt + 1;
      continue;
    }
    const end = text.indexOf(">", j);
    if (end === -1) break;
    const attrs = text.slice(j, end);
    i = end + 1;
    if (coerceBoolean(plainAttr(attrs, "exported")) !== true) continue;
    if (result.exported_components.length < 64) {
      result.exported_components.push({
        type: tag,
        name: sanitizeComponentName(plainAttr(attrs, "name") ?? "(unnamed)")
      });
    } else {
      result.exported_components_truncated = true;
    }
  }
  return result;
}

function parseManifestBuffer(buffer) {
  let start = 0;
  while (start < buffer.length && (buffer[start] === 0xef || buffer[start] === 0xbb || buffer[start] === 0xbf)) {
    start += 1;
  }
  if (start >= buffer.length) throw new ManifestFormatError("manifest is empty");
  if (buffer[start] === 0x3c) {
    const text = buffer.toString("utf8");
    return { format: "plain-xml", ...parsePlainManifest(text) };
  }
  if (buffer.length >= 2 && buffer.readUInt16LE(0) === 0x0003) {
    return { format: "binary-axml", ...parseBinaryManifest(buffer) };
  }
  throw new ManifestFormatError("manifest is neither binary AXML nor plain-text XML");
}

function addManifestFindings(manifestPath, manifest, findings) {
  if (manifest.debuggable === true) {
    findings.push(
      makeFinding(
        "NREA-APK-008",
        "high",
        "AndroidManifest declares android:debuggable=\"true\"",
        "debug-configuration",
        manifestPath,
        "Manifest application element sets android:debuggable to true. Debuggable release builds allow debugger attachment and extra runtime inspection.",
        "Build release variants with debuggable disabled (android:debuggable=\"false\" / no debuggable flag) and verify the merged release manifest."
      )
    );
  }
  if (manifest.uses_cleartext_traffic === true) {
    findings.push(
      makeFinding(
        "NREA-APK-013",
        "medium",
        "AndroidManifest allows cleartext HTTP traffic",
        "transport-security",
        manifestPath,
        "Manifest application element sets android:usesCleartextTraffic to true, permitting unencrypted HTTP connections.",
        "Disable cleartext traffic (usesCleartextTraffic=\"false\" or a network security config) and use HTTPS/TLS for all endpoints."
      )
    );
  }
  if (manifest.allow_backup === true) {
    findings.push(
      makeFinding(
        "NREA-APK-014",
        "medium",
        "AndroidManifest declares android:allowBackup=\"true\" (advisory)",
        "data-backup-advisory",
        manifestPath,
        "Manifest application element explicitly sets android:allowBackup to true. Device/cloud backups may extract app data; assess whether this is intended.",
        "Set android:allowBackup=\"false\" or provide a restrictive backup/data-extraction rules file unless backup is an intentional product requirement."
      )
    );
  }
  for (const component of manifest.exported_components) {
    const componentPath = `${manifestPath}#${component.type}:${component.name}`;
    findings.push(
      makeFinding(
        "NREA-APK-015",
        "medium",
        "Exported Android app component declared",
        "exported-component-advisory",
        componentPath,
        `Manifest declares an exported ${component.type} (${component.name}). Exported components are reachable by other apps and should validate all inputs and permissions.`,
        "Set android:exported=\"false\" unless the component must be public, and enforce permissions, input validation and authentication on exported components."
      )
    );
  }
}

// ---------------------------------------------------------------------------
// DEX metadata record and findings
// ---------------------------------------------------------------------------

function emptyDexRecord() {
  return {
    present: false,
    multi_dex: false,
    files_total: 0,
    files_scanned: 0,
    files_uninspected: 0,
    files_truncated: false,
    parse_errors: 0,
    classes: 0,
    methods: 0,
    methods_with_code: 0,
    methods_with_debug_info: 0,
    source_file_classes: 0,
    absolute_path_count: 0,
    kotlin_metadata_files: 0,
    files: []
  };
}

function dexFileRecord(entryLabel, bytes, result) {
  return {
    path: entryLabel,
    bytes,
    parsed: result.parsed,
    error: result.error,
    version: result.version,
    file_size: result.file_size,
    checksum_valid: result.checksum_valid,
    signature_valid: result.signature_valid,
    map_list_entries: result.map_list_entries,
    string_count: result.string_count,
    strings_scanned: result.strings_scanned,
    strings_skipped_oversized: result.strings_skipped_oversized,
    type_count: result.type_count,
    class_count: result.class_count,
    method_count: result.method_count,
    methods_with_code: result.methods_with_code,
    methods_with_debug_info: result.methods_with_debug_info,
    source_file_classes: result.source_file_classes,
    source_files: result.source_files,
    source_files_truncated: result.source_files_truncated,
    absolute_path_count: result.absolute_path_count,
    absolute_paths: result.absolute_paths,
    absolute_paths_truncated: result.absolute_paths_truncated,
    kotlin_metadata: result.kotlin_metadata,
    kotlin_metadata_in_string_table: result.kotlin_metadata_in_string_table,
    kotlin_metadata_in_type_table: result.kotlin_metadata_in_type_table,
    kotlin_metadata_marker_count: result.kotlin_metadata_marker_count,
    kotlin_metadata_markers: result.kotlin_metadata_markers,
    limited_reasons: result.limited_reasons,
    complete: result.complete
  };
}

function dexFailureRecord(entryLabel, bytes, error) {
  return {
    path: entryLabel,
    bytes,
    parsed: false,
    error,
    version: null,
    file_size: bytes,
    checksum_valid: false,
    signature_valid: false,
    map_list_entries: 0,
    string_count: 0,
    strings_scanned: 0,
    strings_skipped_oversized: 0,
    type_count: 0,
    class_count: 0,
    method_count: 0,
    methods_with_code: 0,
    methods_with_debug_info: 0,
    source_file_classes: 0,
    source_files: [],
    source_files_truncated: false,
    absolute_path_count: 0,
    absolute_paths: [],
    absolute_paths_truncated: false,
    kotlin_metadata: false,
    kotlin_metadata_in_string_table: false,
    kotlin_metadata_in_type_table: false,
    kotlin_metadata_marker_count: 0,
    kotlin_metadata_markers: [],
    limited_reasons: [],
    complete: false
  };
}

function addDexParseFindings(findingPath, result, findings) {
  if (!result.parsed) {
    findings.push(
      makeFinding(
        "NREA-DEX-004",
        "high",
        "DEX metadata could not be inspected",
        "audit-coverage",
        findingPath,
        `DEX metadata inspection failed closed: ${result.error}. No debug/source/path metadata was claimed clean.`,
        "Audit an intact, standard little-endian DEX (version 035-040) with a valid Adler-32 checksum and SHA-1 signature within the --max-dex-* bounds, or inspect the release build pipeline that produced this DEX. DEX 041 container files are not supported and fail closed."
      )
    );
    return;
  }

  if (result.methods_with_debug_info > 0) {
    const severity = result.methods_with_debug_info >= 5 ? "high" : "medium";
    findings.push(
      makeFinding(
        "NREA-DEX-001",
        severity,
        "DEX retains debug info (debug_info_item) for methods with code",
        "debug-metadata-exposure",
        findingPath,
        `${result.methods_with_debug_info} of ${result.methods_with_code} method(s) with code retain debug_info (classes=${result.class_count}, methods=${result.method_count}, strings=${result.string_count}). Debug info carries line tables and source positions that ease analysis.`,
        "Strip debug metadata in release builds with R8/ProGuard debug options (for example -g:none, and avoid -keepattributes SourceFile,LineNumberTable,LocalVariable* unless required for crash retracing), then verify the release DEX with this adapter."
      )
    );
  }

  if (result.source_file_classes > 0) {
    const names = result.source_files.length > 0 ? result.source_files.join(", ") : "(names not decoded within bounds)";
    findings.push(
      makeFinding(
        "NREA-DEX-002",
        "medium",
        "DEX class definitions retain source file metadata (source_file_idx)",
        "source-metadata-exposure",
        findingPath,
        `${result.source_file_classes} class definition(s) carry source_file_idx; sanitized source file names observed: ${names}${result.source_files_truncated ? " (list truncated)" : ""}.`,
        "Strip source file attributes in release builds (R8/ProGuard -g:none or omit SourceFile from -keepattributes) unless crash retracing requires them; upload R8 mapping files privately to Play Console / crash reporting."
      )
    );
  }

  if (result.absolute_path_count > 0) {
    const examples = result.absolute_paths.length > 0 ? result.absolute_paths.join(", ") : "(paths redacted)";
    findings.push(
      makeFinding(
        "NREA-DEX-003",
        "high",
        "Absolute source/build path embedded in DEX string table",
        "build-path-exposure",
        findingPath,
        `${result.absolute_path_count} DEX string-table entry(ies) match absolute source/build path patterns; redacted examples: ${examples}${result.absolute_paths_truncated ? " (list truncated)" : ""}. Full paths are never reported.`,
        "Keep build-machine paths out of release DEX strings (avoid embedding absolute source paths in constants or debug extensions, normalize build paths in CI, strip debug metadata with R8/ProGuard -g:none, and verify the release DEX)."
      )
    );
  }

  if (result.kotlin_metadata) {
    const markerLabels =
      Array.isArray(result.kotlin_metadata_markers) && result.kotlin_metadata_markers.length > 0
        ? result.kotlin_metadata_markers.join(", ")
        : "kotlin metadata marker";
    const markerCount =
      typeof result.kotlin_metadata_marker_count === "number"
        ? result.kotlin_metadata_marker_count
        : 1;
    const typeNote = result.kotlin_metadata_in_type_table
      ? "; the Lkotlin/Metadata; descriptor is referenced by type_ids (annotation type marker)"
      : "";
    const boundedNote = result.complete
      ? ""
      : " DEX scan was bounded/incomplete, so this reflects markers observed within the scanned bounds only.";
    findings.push(
      makeFinding(
        "NREA-DEX-005",
        "low",
        "Kotlin metadata marker present in DEX (advisory)",
        "kotlin-metadata-advisory",
        findingPath,
        `Kotlin metadata marker(s) observed in bounded DEX string/type metadata scan: ${markerLabels}${typeNote}; ${markerCount} matching string-table entr${markerCount === 1 ? "y" : "ies"} (classes=${result.class_count}, strings=${result.string_count}). Advisory metadata indicator only: no bytecode disassembly or decompilation was performed and no Kotlin metadata payload was decoded.${boundedNote}`,
        "Kotlin metadata annotations are commonly retained in Kotlin apps; review whether R8/ProGuard should rewrite or strip kotlin.Metadata for release builds, and keep authoritative logic and secrets server-side. This advisory does not prove decompilability or a vulnerability by itself."
      )
    );
  }

  if (!result.complete) {
    findings.push(
      makeFinding(
        "NREA-DEX-004",
        "medium",
        "DEX metadata inspection was bounded or incomplete",
        "audit-coverage",
        findingPath,
        `DEX metadata scan stopped within configured bounds (${result.limited_reasons.join(", ")}); remaining strings/metadata were not inspected and are not claimed clean.`,
        "Review the --max-dex-* limits and the DEX counters; raise the relevant bound deliberately or inspect the release DEX separately."
      )
    );
  }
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
    manifest: emptyManifestRecord(),
    dex: emptyDexRecord(),
    native_libs: {
      count: 0,
      inspected: 0,
      abis: [],
      bytes: 0,
      elf_valid: 0,
      debug_markers: []
    },
    text: textStats
  };
  const findings = [];
  const notes = [];

  const fail = (message) => {
    archiveRecord.error = message;
    notes.push(`archive could not be audited: ${archive.label} (${message})`);
    findings.push(
      makeFinding(
        "NREA-APK-009",
        "high",
        "Android archive could not be audited",
        "audit-coverage",
        archive.label,
        `Archive was not audited: ${message}.`,
        "Re-run the audit on an intact, unencrypted classic ZIP-based APK/AAB without ZIP64 or unsupported features, or inspect the release build pipeline that produced this archive."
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
        "NREA-APK-009",
        "high",
        "Android archive could not be audited",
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
        manifestHandled: false,
        pathFindingsDone: false
      };
    });
    const seenNames = new Set();
    for (const entry of entries) {
      if (seenNames.has(entry.label)) entry.duplicate = true;
      else seenNames.add(entry.label);
    }
    archiveRecord.entries_scanned = entries.length;

    let inspectedBytes = 0;
    let dexAttempts = 0;

    const markUninspected = (entry) => {
      if (entry.uninspectedReason === null) entry.uninspectedReason = "limited";
      archiveRecord.entries_uninspected += 1;
    };

    // Manifest is processed first so it is checked before other entries consume the byte budget.
    const bundle = archive.label.toLowerCase().endsWith(".aab");
    const manifestName = bundle ? "base/manifest/AndroidManifest.xml" : "AndroidManifest.xml";
    const manifestPath = `${archive.label}!${manifestName}`;
    const candidates = entries.filter((entry) => entry.label === manifestName);
    const manifestEntry = candidates[0];
    const manifest = archiveRecord.manifest;
    const failManifest = (message) => {
      manifest.error = message;
      notes.push(`manifest could not be audited: ${archive.label} (${message})`);
      findings.push(
        makeFinding(
          "NREA-APK-016",
          "medium",
          "AndroidManifest.xml could not be parsed or inspected",
          "audit-coverage",
          manifestPath,
          `Manifest checks were not performed: ${message}.`,
          "Check the APK root or AAB base manifest, parser limits and compiled values, or inspect the merged release manifest in the build pipeline."
        )
      );
    };
    if (!manifestEntry) {
      failManifest(`${manifestName} not found in archive`);
    } else if (bundle && (candidates.length !== 1 || manifestEntry.rawName !== manifestName || parsed.entriesTruncated)) {
      manifest.present = true;
      failManifest("base manifest path is ambiguous or archive listing incomplete");
    } else {
      manifest.present = true;
      manifestEntry.manifestHandled = true;
      if (manifestEntry.uninspectedReason) {
        markUninspected(manifestEntry);
        failManifest(`manifest entry was not inspected (${manifestEntry.uninspectedReason})`);
      } else if (manifestEntry.uncompSize > limits.maxManifestBytes) {
        manifestEntry.uninspectedReason = "manifest-size-limit";
        markUninspected(manifestEntry);
        failManifest("manifest exceeds maxManifestBytes limit");
      } else if (inspectedBytes + manifestEntry.uncompSize > limits.maxTotalInspectedBytes) {
        archiveRecord.entries_budget_limited += 1;
        manifestEntry.uninspectedReason = "total-byte-budget";
        markUninspected(manifestEntry);
        failManifest("total inspected byte budget exhausted before manifest");
      } else {
        try {
          const data = readEntryData(fd, parsed.cdOffset, manifestEntry, limits);
          inspectedBytes += data.length;
          const parsedManifest = bundle ? parseBundleManifest(data) : parseManifestBuffer(data);
          manifest.format = parsedManifest.format;
          manifest.parsed = true;
          manifest.package = parsedManifest.package;
          manifest.debuggable = parsedManifest.debuggable;
          manifest.allow_backup = parsedManifest.allow_backup;
          manifest.uses_cleartext_traffic = parsedManifest.uses_cleartext_traffic;
          manifest.exported_components = parsedManifest.exported_components;
          manifest.exported_components_truncated = parsedManifest.exported_components_truncated;
          addManifestFindings(manifestPath, manifest, findings);
        } catch (err) {
          if (err instanceof ZipFormatError) {
            archiveRecord.entries_read_errors += 1;
            markUninspected(manifestEntry);
            failManifest(err.message);
          } else if (err instanceof ManifestFormatError || err instanceof BundleManifestError) {
            failManifest(err.message);
          } else {
            failManifest("manifest could not be parsed");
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
              "NREA-APK-002",
              "high",
              "Source map exposing embedded original source inside APK archive",
              "source-map-exposure",
              findingPath,
              `Source map references original sources and embeds sourcesContent entries: ${mapInfo.contentLen} (${size}-byte file).`,
              "Do not ship source maps inside the APK. Archive them privately for crash symbolication or upload them to an access-controlled error-reporting service."
            )
          );
        } else if (mapInfo && mapInfo.isMap && mapInfo.sources > 0) {
          findings.push(
            makeFinding(
              "NREA-APK-002",
              "medium",
              "Source map shipped inside APK archive",
              "source-map-exposure",
              findingPath,
              `Source map references original source files without embedded sourcesContent (${size}-byte file).`,
              "Do not ship source maps inside the APK. Archive them privately for crash symbolication or upload them to an access-controlled error-reporting service."
            )
          );
        } else {
          findings.push(
            makeFinding(
              "NREA-APK-002",
              "medium",
              "Source map shipped inside APK archive",
              "source-map-exposure",
              findingPath,
              `Source map entry present (${size}-byte file inside archive); source maps can expose internal source structure.`,
              "Do not ship source maps inside the APK. Archive them privately for crash symbolication or upload them to an access-controlled error-reporting service."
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
      if (entry.method !== 0 && entry.method !== 8) archiveRecord.entries_unsupported_compression += 1;
      if (entry.uninspectedReason === "entry-size-limit") archiveRecord.entries_size_limited += 1;
      if (entry.uninspectedReason === "compression-ratio-limit") archiveRecord.entries_ratio_limited += 1;

      if (entry.unsafe) {
        findings.push(
          makeFinding(
            "NREA-APK-012",
            "medium",
            "Archive entry has an unsafe path",
            "archive-path-safety",
            findingPath,
            `Entry name is traversal, absolute, drive-qualified, non-canonical or too long; reported label is sanitized (${size}-byte entry).`,
            "Repackage the archive without traversal, absolute, drive-qualified, control-character or backslash entry names."
          )
        );
      }

      if (!entry.manifestHandled) addPathFindings(findingPath, entry.label, size, findings);
      entry.pathFindingsDone = true;

      if (entry.manifestHandled) continue;

      if (isDexEntry(entry.label)) {
        const dex = archiveRecord.dex;
        dex.present = true;
        dex.files_total += 1;
        const failDex = (reason, record) => {
          dex.files_uninspected += 1;
          if (record && dex.files.length < limits.maxDexFiles) dex.files.push(record);
          addDexParseFindings(findingPath, { parsed: false, error: reason }, findings);
        };
        if (entry.uninspectedReason) {
          markUninspected(entry);
          failDex(
            `DEX entry was not inspected (${entry.uninspectedReason})`,
            dexFailureRecord(entry.label, size, `DEX entry was not inspected (${entry.uninspectedReason})`)
          );
          continue;
        }
        if (dexAttempts >= limits.maxDexFiles) {
          dex.files_truncated = true;
          markUninspected(entry);
          failDex(
            `DEX file limit reached (maxDexFiles ${limits.maxDexFiles})`,
            dexFailureRecord(entry.label, size, `DEX file limit reached (maxDexFiles ${limits.maxDexFiles})`)
          );
          continue;
        }
        if (size > limits.maxDexBytes) {
          entry.uninspectedReason = "dex-size-limit";
          markUninspected(entry);
          failDex(
            "DEX entry exceeds maxDexBytes limit",
            dexFailureRecord(entry.label, size, "DEX entry exceeds maxDexBytes limit")
          );
          continue;
        }
        if (inspectedBytes + size > limits.maxTotalInspectedBytes) {
          archiveRecord.entries_budget_limited += 1;
          entry.uninspectedReason = "total-byte-budget";
          markUninspected(entry);
          failDex(
            "total inspected byte budget exhausted before DEX entry",
            dexFailureRecord(entry.label, size, "total inspected byte budget exhausted before DEX entry")
          );
          continue;
        }
        dexAttempts += 1;
        let data;
        try {
          data = readEntryData(fd, parsed.cdOffset, entry, limits);
        } catch (err) {
          archiveRecord.entries_read_errors += 1;
          markUninspected(entry);
          const reason = err instanceof ZipFormatError ? err.message : "read failed";
          failDex(`DEX entry could not be read (${reason})`, dexFailureRecord(entry.label, size, reason));
          notes.push(`entry could not be read in ${archive.label}: ${entry.label} (${reason})`);
          continue;
        }
        inspectedBytes += data.length;
        dex.files_scanned += 1;
        let result;
        try {
          result = parseDexBuffer(data, { limits });
        } catch (err) {
          const message = err instanceof DexFormatError ? err.message : "DEX metadata could not be parsed";
          result = { parsed: false, error: message };
        }
        if (result.parsed) {
          if (dex.files.length < limits.maxDexFiles) {
            dex.files.push(dexFileRecord(entry.label, data.length, result));
          }
          dex.classes += result.class_count;
          dex.methods += result.method_count;
          dex.methods_with_code += result.methods_with_code;
          dex.methods_with_debug_info += result.methods_with_debug_info;
          dex.source_file_classes += result.source_file_classes;
          dex.absolute_path_count += result.absolute_path_count;
          if (result.kotlin_metadata) dex.kotlin_metadata_files += 1;
        } else {
          dex.parse_errors += 1;
          if (dex.files.length < limits.maxDexFiles) {
            dex.files.push(dexFailureRecord(entry.label, data.length, result.error));
          }
        }
        addDexParseFindings(findingPath, result, findings);
        continue;
      }

      if (entry.uninspectedReason) {
        markUninspected(entry);
        if (isSourceMapEntry(entry.label)) emitMapFinding(null);
        continue;
      }

      if (isNativeLibEntry(entry.label)) {
        const libs = archiveRecord.native_libs;
        libs.count += 1;
        libs.bytes += size;
        const abi = entry.label.split("/")[1];
        if (!libs.abis.includes(abi)) libs.abis.push(abi);
        if (inspectedBytes + size > limits.maxTotalInspectedBytes) {
          archiveRecord.entries_budget_limited += 1;
          markUninspected(entry);
          continue;
        }
        try {
          const data = readEntryData(fd, parsed.cdOffset, entry, limits);
          inspectedBytes += data.length;
          libs.inspected += 1;
          if (data.length >= 4 && data[0] === 0x7f && data[1] === 0x45 && data[2] === 0x4c && data[3] === 0x46) {
            libs.elf_valid += 1;
          }
          const markers = [];
          const head = data.subarray(0, Math.min(data.length, 256 * 1024));
          if (head.includes(Buffer.from(".debug_info", "latin1"))) markers.push(".debug_info");
          if (head.includes(Buffer.from(".debug_line", "latin1"))) markers.push(".debug_line");
          if (head.includes(Buffer.from(".symtab", "latin1"))) markers.push(".symtab");
          if (markers.length > 0) {
            libs.debug_markers.push({ path: entry.label, markers });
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
                  "NREA-APK-007",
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
                  "NREA-APK-010",
                  "info",
                  "Synthetic placeholder marker observed in shipped text entry",
                  "fixture-verification",
                  findingPath,
                  "Known synthetic placeholder marker observed in extracted text; placeholder only, not a credential.",
                  "Informational only: this marker verifies bounded in-memory text extraction on the NREA synthetic Android fixture."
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

    if (archiveRecord.dex.files_total > 1) {
      archiveRecord.dex.multi_dex = true;
      notes.push(
        `archive ${archive.label}: multi-dex archive with ${archiveRecord.dex.files_total} classes*.dex entries ` +
          `(scanned=${archiveRecord.dex.files_scanned}, uninspected=${archiveRecord.dex.files_uninspected}, ` +
          `parse_errors=${archiveRecord.dex.parse_errors})`
      );
    }

    const libs = archiveRecord.native_libs;
    if (libs.count > 0) {
      const markerSummary =
        libs.debug_markers.length > 0
          ? `; debug section markers observed in: ${libs.debug_markers
              .map((item) => `${item.path} (${item.markers.join(", ")})`)
              .join("; ")}`
          : "; no .debug_info/.debug_line/.symtab markers observed in inspected libraries";
      findings.push(
        makeFinding(
          "NREA-APK-017",
          "info",
          "Native libraries shipped inside APK archive",
          "native-library-metadata",
          archive.label,
          `${libs.count} native .so library(ies) (${libs.bytes} bytes; ABIs: ${libs.abis.join(
            ", "
          )}; inspected ${libs.inspected}/${libs.count}; ELF magic verified: ${libs.elf_valid})${markerSummary}.`,
          "Informational metadata only: native libraries are expected in many APKs. Do not ship unstripped native libraries; strip debug symbols before packaging and keep native logic non-authoritative."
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
    if (archiveRecord.dex.files_truncated) limitedParts.push("dex_file_limit");
    if (archiveRecord.dex.files_uninspected > 0) {
      limitedParts.push(`dex_uninspected=${archiveRecord.dex.files_uninspected}`);
    }
    if (limitedParts.length > 0) {
      findings.push(
        makeFinding(
          "NREA-APK-011",
          "medium",
          "Archive entries were not fully inspected",
          "audit-coverage",
          archive.label,
          `Coverage was limited (${limitedParts.join(", ")}). Uninspected entries were not claimed clean; path rules still apply where entries were listed.`,
          "Review the archive counters and notes, raise the relevant --max-* bound deliberately, and ensure duplicate/encrypted/unsupported entries are not shipped in a release APK."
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
      } else if (dirent.isFile()) {
        const lower = dirent.name.toLowerCase();
        if (lower.endsWith(".apk") || lower.endsWith(".aab")) found.push({ abs, label: rel });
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
    "maxManifestBytes",
    "maxArchiveBytes",
    "maxCentralDirectoryBytes",
    "maxPathLength",
    "maxDexFiles",
    "maxDexBytes",
    "maxDexStrings",
    "maxDexTypes",
    "maxDexClasses",
    "maxDexMethods",
    "maxDexStringBytes",
    "maxDexTotalStringBytes",
    "maxDexReportedItems"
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
    throw new Error("target must be a release directory or an .apk/.aab file");
  }

  let targetKind;
  let archiveFiles;
  if (targetStat.isDirectory()) {
    targetKind = "release-directory";
    archiveFiles = discoverArchives(target, limits.maxSearchDepth);
  } else {
    const lower = target.toLowerCase();
    if (!lower.endsWith(".apk") && !lower.endsWith(".aab")) {
      throw new Error("target must be a release directory or an .apk/.aab file");
    }
    targetKind = lower.endsWith(".aab") ? "aab-archive" : "apk-archive";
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
      `archive limit reached: scanned ${selectedArchives.length} of ${archivesFound} .apk/.aab files ` +
        `(--max-archives ${limits.maxArchives})`
    );
  }
  if (archivesFound === 0) notes.push("no .apk or .aab archives found under target");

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
    capabilities: ADAPTER_CAPABILITIES.map((capability) => ({ ...capability })),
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
    "--max-manifest-bytes": ["maxManifestBytes", false],
    "--max-archive-bytes": ["maxArchiveBytes", false],
    "--max-central-directory-bytes": ["maxCentralDirectoryBytes", false],
    "--max-path-length": ["maxPathLength", false],
    "--max-dex-files": ["maxDexFiles", false],
    "--max-dex-bytes": ["maxDexBytes", false],
    "--max-dex-strings": ["maxDexStrings", false],
    "--max-dex-types": ["maxDexTypes", false],
    "--max-dex-classes": ["maxDexClasses", false],
    "--max-dex-methods": ["maxDexMethods", false],
    "--max-dex-string-bytes": ["maxDexStringBytes", false],
    "--max-dex-total-string-bytes": ["maxDexTotalStringBytes", false],
    "--max-dex-reported-items": ["maxDexReportedItems", false]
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
    process.stderr.write(`scan-apk: ${err.message}\n\n${USAGE}`);
    return 2;
  }
  if (opts.help) {
    process.stdout.write(USAGE);
    return 0;
  }
  if (!opts.target) {
    process.stderr.write(`scan-apk: missing <release-dir|app.apk|app.aab>\n\n${USAGE}`);
    return 2;
  }
  if (opts.failOn !== "none" && !Object.prototype.hasOwnProperty.call(SEVERITY_RANK, opts.failOn)) {
    process.stderr.write(
      "scan-apk: unknown --fail-on (expected: info, low, medium, high, critical, none)\n"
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
      `android-apk-adapter (experimental): ${report.archives_scanned}/${report.archives_found} archive(s), ` +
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
        `android-apk-adapter: ${failing} finding(s) at or above severity "${opts.failOn}"\n`
      );
      return 1;
    }
    return 0;
  } catch (err) {
    process.stderr.write(`android-apk-adapter: ${err.message}\n`);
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
