#!/usr/bin/env node
// NREA optional Unreal Engine release audit adapter (experimental).
//
// Scans a packaged Unreal release directory (loose files + *.pak archives +
// IoStore .utoc/.ucas containers) or a single .pak/.utoc file. Parses real
// Unreal pak footers/indexes and bounded Unreal IoStore .utoc header metadata in
// pure Node stdlib for supported versions, lists entries bounded, flags debug
// symbols, shipped C/C++ sources, build artifacts, staging directories,
// dev/editor config and internal notes, and runs a bounded in-memory text scan
// for credential patterns without writing archive contents to disk.
//
// Supported pak layouts (little-endian, derived from the public Unreal Engine
// pak format): version 8A (4 compression-name slots, 8-bit compression index),
// version 8B (5 slots, 32-bit index), version 9 (non-frozen), version 10 and
// version 11 (path hash / full directory index). Unsupported versions, frozen
// indexes, encrypted indexes and corrupt/truncated archives are reported as
// archive errors (NREA-PAK-009) rather than silently treated as clean.
//
// IoStore containers are inspected by integrations/unreal/scan-iostore.mjs:
// only the bounded .utoc header and compression method-name table are read; no
// chunk data is extracted or decrypted. Supported IoStore header versions are
// 1..11; corrupt/truncated/unsupported containers fail closed
// (NREA-IOSTORE-003).
//
// Usage:
//   node integrations/unreal/scan-unreal.mjs <release-dir|archive.pak|container.utoc> [options]
//
// Exit codes: 0 pass, 1 findings at/above threshold, 2 usage or IO error.

import { createHash } from "node:crypto";
import {
  closeSync,
  createReadStream,
  existsSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  readdirSync,
  statSync,
  writeFileSync
} from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { scanIostoreContainer } from "./scan-iostore.mjs";

const ADAPTER_NAME = "nrea-unreal-pak-adapter";
const ADAPTER_VERSION = "0.2.0";
const DEFAULT_FAIL_ON = "high";
export const PAK_MAGIC = 0x5a6f12e1;

export const DEFAULT_LIMITS = Object.freeze({
  maxArchives: 16,
  maxContainers: 16,
  maxSearchDepth: 6,
  maxEntries: 50000,
  maxDirFiles: 5000,
  maxTextFiles: 200,
  maxTextBytes: 256 * 1024,
  maxTotalTextBytes: 2 * 1024 * 1024,
  maxArchiveBytes: 256 * 1024 * 1024,
  maxIndexBytes: 32 * 1024 * 1024,
  maxPathLength: 512,
  maxIostoreBytes: 512 * 1024 * 1024,
  maxIostoreReadBytes: 16 * 1024 * 1024,
  maxChunks: 200000,
  maxCompressionBlocks: 2000000
});

const SEVERITY_RANK = Object.freeze({ info: 0, low: 1, medium: 2, high: 3, critical: 4 });

const TEXT_EXTENSIONS = new Set([
  ".txt", ".md", ".json", ".xml", ".config", ".cs", ".js", ".mjs", ".cjs", ".ts", ".tsx",
  ".jsx", ".rs", ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".hh", ".hxx", ".inl", ".ipp",
  ".py", ".java", ".kt", ".kts", ".html", ".css", ".yml", ".yaml", ".toml", ".ini", ".ps1",
  ".sh", ".bat", ".map", ".log", ".properties", ".env"
]);

const SOURCE_EXTENSIONS = [
  ".cpp", ".cc", ".cxx", ".c", ".h", ".hpp", ".hh", ".hxx", ".inl", ".ipp"
];

const DEBUG_SYMBOL_EXTENSIONS = [".pdb", ".debug", ".dbg", ".sym"];
const BUILD_ARTIFACT_EXTENSIONS = [".lib", ".exp", ".obj", ".ilk", ".iobj", ".ipdb", ".pch"];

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
    key: "secret-assignment",
    label: "secret-like assignment",
    severity: "high",
    re: /\b(?:api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token)\b\s*[:=]\s*["'][^"'\s<>{}$]{12,}["']/i
  }
];

// Known synthetic placeholder used by the NREA fixtures; informational only.
const DEMO_MARKER_RE = /DEMO_ONLY_NOT_A_REAL_SECRET_\d{4}/;

const USAGE = `Usage: node scan-unreal.mjs <release-dir|archive.pak|container.utoc> [options]

Options:
  --json <file>                  Write the JSON report to this path
  --fail-on <level>              info | low | medium | high | critical | none (default: ${DEFAULT_FAIL_ON})
  --max-archives <n>             Maximum .pak archives to scan (default: ${DEFAULT_LIMITS.maxArchives})
  --max-containers <n>           Maximum IoStore .utoc containers to scan (default: ${DEFAULT_LIMITS.maxContainers})
  --max-search-depth <n>         Directory recursion depth when finding .pak/.utoc files/loose files (default: ${DEFAULT_LIMITS.maxSearchDepth})
  --max-entries <n>              Maximum file entries audited per archive (default: ${DEFAULT_LIMITS.maxEntries})
  --max-dir-files <n>            Maximum loose files audited under a release directory (default: ${DEFAULT_LIMITS.maxDirFiles})
  --max-text-files <n>           Maximum text entries/files extracted in memory (default: ${DEFAULT_LIMITS.maxTextFiles})
  --max-text-bytes <n>           Maximum bytes extracted per text entry/file (default: ${DEFAULT_LIMITS.maxTextBytes})
  --max-total-text-bytes <n>     Maximum text bytes extracted per archive/tree (default: ${DEFAULT_LIMITS.maxTotalTextBytes})
  --max-archive-bytes <n>        Maximum archive file size in bytes before skipping (default: ${DEFAULT_LIMITS.maxArchiveBytes})
  --max-index-bytes <n>          Maximum pak index/FDI bytes read (default: ${DEFAULT_LIMITS.maxIndexBytes})
  --max-path-length <n>          Maximum characters in a pak index string (default: ${DEFAULT_LIMITS.maxPathLength})
  --max-iostore-bytes <n>        Maximum .utoc container file size in bytes before skipping (default: ${DEFAULT_LIMITS.maxIostoreBytes})
  --max-iostore-read-bytes <n>   Maximum IoStore header/index metadata bytes read (default: ${DEFAULT_LIMITS.maxIostoreReadBytes})
  --max-chunks <n>               Maximum IoStore chunk count (default: ${DEFAULT_LIMITS.maxChunks})
  --max-compression-blocks <n>   Maximum IoStore compression block count (default: ${DEFAULT_LIMITS.maxCompressionBlocks})
  -h, --help                     Show this help

Exit codes: 0 pass, 1 findings at/above threshold, 2 usage or IO error.
`;

export class PakFormatError extends Error {
  constructor(message) {
    super(message);
    this.name = "PakFormatError";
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

function normalizeMountPoint(raw) {
  const stripped = String(raw).replace(/^(?:\.\.\/)+/, "").replace(/^\/+/, "");
  const normalized = normalizeEntry(stripped);
  return normalized === "unknown" ? "(root)" : normalized;
}

function basenameOf(entry) {
  const parts = String(entry).split("/");
  return parts[parts.length - 1].toLowerCase();
}

function debugSymbolSeverity(entry) {
  const lower = String(entry).toLowerCase();
  if (lower.endsWith(".pdb")) return "high";
  if (lower.endsWith(".debug") || lower.endsWith(".dbg") || lower.endsWith(".sym")) return "medium";
  return null;
}

export function isDebugSymbolEntry(entry) {
  return debugSymbolSeverity(entry) !== null;
}

export function isMapFileEntry(entry) {
  return String(entry).toLowerCase().endsWith(".map");
}

export function isShippedSourceEntry(entry) {
  const lower = String(entry).toLowerCase();
  return SOURCE_EXTENSIONS.some((ext) => lower.endsWith(ext));
}

export function isBuildArtifactEntry(entry) {
  const lower = String(entry).toLowerCase();
  return BUILD_ARTIFACT_EXTENSIONS.some((ext) => lower.endsWith(ext));
}

export function stagingDirSeverity(entry) {
  const segments = String(entry).toLowerCase().split("/");
  if (segments.some((seg) => seg === "intermediate" || seg === "saved" || seg === "deriveddatacache")) {
    return "high";
  }
  if (segments.some((seg) => seg === "build")) return "medium";
  return null;
}

function devConfigInfo(entry) {
  const lower = String(entry).toLowerCase();
  const base = basenameOf(lower);
  if (base === ".env" || base.endsWith(".env") || base.startsWith(".env.")) {
    return { severity: "high", kind: "env" };
  }
  const inConfigDir = /(?:^|\/)config\//.test(lower);
  if (inConfigDir && base.endsWith(".ini")) {
    if (/^defaulteditor.*\.ini$/.test(base)) return { severity: "medium", kind: "editor-config" };
    // Config/*Dev*.ini, excluding runtime DefaultDevice*.ini files.
    if (base.includes("dev") && !base.includes("device")) {
      return { severity: "medium", kind: "dev-config" };
    }
  }
  if (base.endsWith(".uproject")) return { severity: "medium", kind: "project-descriptor" };
  return null;
}

export function isDevConfigEntry(entry) {
  return devConfigInfo(entry) !== null;
}

export function isInternalDocEntry(entry) {
  const lower = String(entry).toLowerCase();
  const base = basenameOf(lower);
  if (
    base === "dev-notes.md" ||
    base === "design-notes.md" ||
    base.endsWith("-internal.md") ||
    base.endsWith(".internal.md")
  ) {
    return true;
  }
  return /(?:^|\/)internal\//.test(lower);
}

export function isTextLikeEntry(entry) {
  const base = basenameOf(entry);
  if (base === ".env" || base.endsWith(".env") || base.startsWith(".env.")) return true;
  const dot = base.lastIndexOf(".");
  if (dot < 0) return false;
  return TEXT_EXTENSIONS.has(base.slice(dot));
}

function scanTextContent(text) {
  const matches = [];
  for (const pattern of CONTENT_PATTERNS) {
    if (pattern.re.test(text)) matches.push(pattern);
  }
  return matches;
}

function makeFinding(ruleId, severity, title, category, entryPath, evidence, remediation) {
  return {
    id: `${ruleId}:${entryPath}`,
    rule_id: ruleId,
    title,
    severity,
    category,
    path: entryPath,
    origin: ADAPTER_NAME,
    evidence,
    remediation
  };
}

function makeSecretFinding(findingPath, matches) {
  let severity = "high";
  for (const match of matches) {
    if (SEVERITY_RANK[match.severity] > SEVERITY_RANK[severity]) severity = match.severity;
  }
  const labels = matches.map((match) => match.label).join(", ");
  return makeFinding(
    "NREA-PAK-008",
    severity,
    "Possible private key or credential pattern embedded in shipped text file",
    "secret-exposure",
    findingPath,
    `Embedded credential pattern matched in extracted text (value redacted): ${labels}.`,
    "Remove the key/credential from the release, rotate it immediately, and move authoritative logic and secrets to a server you control."
  );
}

function makeDemoFinding(findingPath) {
  return makeFinding(
    "NREA-PAK-010",
    "info",
    "Synthetic placeholder marker observed in shipped text file",
    "fixture-verification",
    findingPath,
    "Known synthetic placeholder marker observed in extracted text; placeholder only, not a credential.",
    "Informational only: this marker verifies bounded text extraction on the NREA synthetic Unreal fixture."
  );
}

function addPathFindings(findingPath, entry, size, findings) {
  const debugSeverity = debugSymbolSeverity(entry);
  if (debugSeverity) {
    findings.push(
      makeFinding(
        "NREA-PAK-001",
        debugSeverity,
        "Debug symbol file shipped",
        "debug-symbol-exposure",
        findingPath,
        `Entry matches debug-symbol policy (${size}-byte file). Debug symbols make reverse engineering and crash analysis easier.`,
        "Do not ship .pdb/.debug/.sym symbol files in the release tree or inside .pak archives. Archive symbols privately for crash symbolication."
      )
    );
  }

  if (isMapFileEntry(entry)) {
    findings.push(
      makeFinding(
        "NREA-PAK-002",
        "medium",
        "Linker or source map file shipped",
        "debug-symbol-exposure",
        findingPath,
        `Entry matches .map policy (${size}-byte file); linker/source maps can expose internal symbol and source structure.`,
        "Do not ship .map files in the release tree or inside .pak archives; keep them private for debugging."
      )
    );
  }

  if (isShippedSourceEntry(entry)) {
    findings.push(
      makeFinding(
        "NREA-PAK-003",
        "high",
        "C/C++ source or header file shipped",
        "source-exposure",
        findingPath,
        `Entry matches shipped C/C++ source policy (${size}-byte file).`,
        "Remove C/C++ sources and headers before packaging or packing into .pak; ship compiled binaries only."
      )
    );
  }

  if (isBuildArtifactEntry(entry)) {
    findings.push(
      makeFinding(
        "NREA-PAK-004",
        "high",
        "Build or import/export library artifact shipped",
        "build-artifact-exposure",
        findingPath,
        `Entry matches build-artifact policy (${size}-byte file). Import libraries, object files and PCH data reveal build layout and symbols.`,
        "Remove .lib/.exp/.obj/.pch and other build artifacts from the release tree and from .pak archives."
      )
    );
  }

  const stagingSeverity = stagingDirSeverity(entry);
  if (stagingSeverity) {
    const evidence =
      stagingSeverity === "high"
        ? `Path includes an Unreal staging/development directory (Intermediate, Saved, or DerivedDataCache) (${size}-byte file).`
        : `Path includes a Build/ staging directory (${size}-byte file).`;
    findings.push(
      makeFinding(
        "NREA-PAK-005",
        stagingSeverity,
        "Unreal staging or build directory shipped",
        "staging-exposure",
        findingPath,
        evidence,
        "Package with UnrealPak/Project Launcher from a clean staging directory; exclude Intermediate, Saved, DerivedDataCache and Build artifacts from the release."
      )
    );
  }

  const devConfig = devConfigInfo(entry);
  if (devConfig) {
    const titles = {
      env: "Environment/configuration file (.env) shipped",
      "editor-config": "Unreal editor configuration (DefaultEditor*.ini) shipped",
      "dev-config": "Unreal development configuration (*Dev*.ini) shipped",
      "project-descriptor": "Unreal project descriptor (.uproject) shipped"
    };
    const kindLabel = {
      env: ".env policy",
      "editor-config": "Config/DefaultEditor*.ini policy",
      "dev-config": "Config/*Dev*.ini policy",
      "project-descriptor": ".uproject policy"
    };
    findings.push(
      makeFinding(
        "NREA-PAK-006",
        devConfig.severity,
        titles[devConfig.kind],
        "config-exposure",
        findingPath,
        `Entry matches ${kindLabel[devConfig.kind]} (${size}-byte file). Development configuration and project descriptors can leak internal endpoints, flags, or structure.`,
        "Remove .env, editor/dev configs and .uproject files from the shipped release and .pak; ship only production runtime configuration with no secrets."
      )
    );
  }

  if (isInternalDocEntry(entry)) {
    findings.push(
      makeFinding(
        "NREA-PAK-007",
        "medium",
        "Internal developer notes shipped",
        "documentation-exposure",
        findingPath,
        `Internal developer notes present (${size}-byte file); design notes reveal business rules to human and AI analysts.`,
        "Keep internal notes in the private repository and exclude them from the release and .pak archives."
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
// Unreal .pak parsing (bounded, in-memory, no extraction to disk)
// ---------------------------------------------------------------------------

class Cursor {
  constructor(buffer, label) {
    this.buf = buffer;
    this.pos = 0;
    this.label = label;
  }

  ensure(n) {
    if (!Number.isInteger(n) || n < 0 || this.pos + n > this.buf.length) {
      throw new PakFormatError(`${this.label}: unexpected end of data`);
    }
  }

  u8() {
    this.ensure(1);
    const value = this.buf.readUInt8(this.pos);
    this.pos += 1;
    return value;
  }

  u32() {
    this.ensure(4);
    const value = this.buf.readUInt32LE(this.pos);
    this.pos += 4;
    return value;
  }

  i32() {
    this.ensure(4);
    const value = this.buf.readInt32LE(this.pos);
    this.pos += 4;
    return value;
  }

  u64() {
    this.ensure(8);
    const value = this.buf.readBigUInt64LE(this.pos);
    this.pos += 8;
    if (value > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new PakFormatError(`${this.label}: 64-bit value exceeds safe integer range`);
    }
    return Number(value);
  }

  bytes(n) {
    this.ensure(n);
    const slice = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return slice;
  }

  fstring(maxLength) {
    const len = this.i32();
    if (len === 0) return "";
    if (len > 0) {
      if (len > maxLength + 1) {
        throw new PakFormatError(`index string length ${len} exceeds maxPathLength ${maxLength}`);
      }
      const raw = this.bytes(len);
      let text = raw.toString("utf8");
      const nul = text.indexOf("\0");
      if (nul >= 0) text = text.slice(0, nul);
      return text;
    }
    const units = -len;
    if (units > maxLength + 1) {
      throw new PakFormatError(`index string length ${units} exceeds maxPathLength ${maxLength}`);
    }
    const raw = this.bytes(units * 2);
    let text = raw.toString("utf16le");
    const nul = text.indexOf("\0");
    if (nul >= 0) text = text.slice(0, nul);
    return text;
  }
}

function readExact(fd, offset, length) {
  if (!Number.isInteger(offset) || offset < 0 || !Number.isInteger(length) || length < 0) {
    throw new PakFormatError("read range is invalid");
  }
  if (length === 0) return Buffer.alloc(0);
  const buf = Buffer.alloc(length);
  let read = 0;
  while (read < length) {
    const n = readSync(fd, buf, read, length - read, offset + read);
    if (n <= 0) break;
    read += n;
  }
  if (read !== length) throw new PakFormatError("unexpected end of archive");
  return buf;
}

function readFooter(fd, fileSize) {
  const readAt = (offset, length) => {
    const buf = Buffer.alloc(length);
    const n = readSync(fd, buf, 0, length, offset);
    return n === length ? buf : null;
  };

  const parseLayout = (buf, layout) => {
    try {
      const c = new Cursor(buf, "footer");
      const guid = c.bytes(16);
      const encryptedRaw = c.u8();
      if (encryptedRaw > 1) return null;
      const magic = c.u32();
      if (magic !== PAK_MAGIC) return null;
      const version = c.u32();
      const indexOffset = c.u64();
      const indexSize = c.u64();
      const hash = Buffer.from(c.bytes(20));
      let frozen = false;
      if (layout === "9") frozen = c.u8() !== 0;
      const namesCount = layout === "8A" ? 4 : 5;
      const compressionNames = [];
      for (let i = 0; i < namesCount; i += 1) {
        const raw = c.bytes(32);
        let end = raw.indexOf(0);
        if (end < 0) end = 32;
        compressionNames.push(raw.subarray(0, end).toString("latin1"));
      }
      return {
        layout,
        footerStart: fileSize - buf.length,
        encrypted: encryptedRaw === 1,
        encryptionGuid: guid.toString("hex"),
        magic,
        version,
        indexOffset,
        indexSize,
        hash,
        frozen,
        compressionNames
      };
    } catch {
      return null;
    }
  };

  const tryLayout = (size, layout) => {
    if (fileSize < size) return null;
    const buf = readAt(fileSize - size, size);
    if (!buf) return null;
    return parseLayout(buf, layout);
  };

  // Version 8B / 10 / 11 footer: 221 bytes (5 compression-name slots).
  const footer8B = tryLayout(221, "8B");
  if (footer8B && [8, 10, 11].includes(footer8B.version)) return footer8B;
  // Version 9 footer: 222 bytes (adds frozen-index byte).
  const footer9 = tryLayout(222, "9");
  if (footer9 && footer9.version === 9) return footer9;
  // Version 8A footer: 189 bytes (4 compression-name slots).
  const footer8A = tryLayout(189, "8A");
  if (footer8A && footer8A.version === 8) return footer8A;

  for (const candidate of [footer8B, footer9, footer8A]) {
    if (candidate) throw new PakFormatError(`unsupported Unreal pak version ${candidate.version}`);
  }
  if (fileSize >= 44) {
    const legacy = readAt(fileSize - 44, 44);
    if (legacy && legacy.readUInt32LE(0) === PAK_MAGIC) {
      const version = legacy.readUInt32LE(4);
      throw new PakFormatError(`unsupported Unreal pak version ${version} (legacy footer)`);
    }
  }
  if (fileSize < 44) throw new PakFormatError("file is too small to be an Unreal pak archive");
  throw new PakFormatError("Unreal pak magic not found in supported footer layouts");
}

function readEntry(c, layout) {
  const offset = c.u64();
  const compressed = c.u64();
  const uncompressed = c.u64();
  const compressionIndex = layout === "8A" ? c.u8() : c.u32();
  c.bytes(20); // SHA-1 of entry data (not verified here; no extraction)
  let blocksCount = 0;
  if (compressionIndex !== 0) {
    blocksCount = c.u32();
    if (blocksCount > Math.floor((c.buf.length - c.pos) / 16)) {
      throw new PakFormatError("index: compression block count exceeds remaining index data");
    }
    for (let i = 0; i < blocksCount; i += 1) {
      c.u64();
      c.u64();
    }
  }
  const flags = c.u8();
  const compressionBlockSize = c.u32();
  return {
    offset,
    compressed,
    uncompressed,
    compressionIndex,
    blocksCount,
    flags,
    encrypted: (flags & 1) !== 0,
    deleted: ((flags >> 1) & 1) !== 0,
    compressionBlockSize
  };
}

function readEncodedEntry(c) {
  const bits = c.u32();
  const compression = (bits >>> 23) & 0x3f;
  const encrypted = (bits & (1 << 22)) !== 0;
  const blockCount = (bits >>> 6) & 0xffff;
  let blockSize = bits & 0x3f;
  if (blockSize === 0x3f) {
    blockSize = c.u32();
  } else {
    blockSize <<= 11;
  }
  const varInt = (bit) => ((bits & (1 << bit)) !== 0 ? c.u32() : c.u64());
  const offset = varInt(31);
  const uncompressed = varInt(30);
  const compressed = compression !== 0 ? varInt(29) : uncompressed;
  if (compression !== 0 && blockCount > 0 && !(blockCount === 1 && !encrypted)) {
    if (blockCount > Math.floor((c.buf.length - c.pos) / 4)) {
      throw new PakFormatError("encoded index: compression block count exceeds remaining data");
    }
    for (let i = 0; i < blockCount; i += 1) c.u32();
  }
  return {
    offset,
    compressed,
    uncompressed,
    compressionIndex: compression,
    flags: encrypted ? 1 : 0,
    encrypted,
    deleted: false,
    compressionBlockSize: blockSize
  };
}

function parsePakIndex(fd, fileSize, footer, limits) {
  const indexSize = footer.indexSize;
  if (indexSize <= 0) throw new PakFormatError("index size is zero");
  if (indexSize > limits.maxIndexBytes) {
    throw new PakFormatError(`index size ${indexSize} exceeds maxIndexBytes ${limits.maxIndexBytes}`);
  }
  if (
    footer.indexOffset < 0 ||
    indexSize > footer.footerStart ||
    footer.indexOffset > footer.footerStart - indexSize
  ) {
    throw new PakFormatError("index range is outside archive bounds");
  }
  const indexBuf = readExact(fd, footer.indexOffset, indexSize);
  const actualHash = createHash("sha1").update(indexBuf).digest();
  if (!actualHash.equals(footer.hash)) throw new PakFormatError("index SHA-1 hash mismatch");

  const c = new Cursor(indexBuf, "index");
  const mountPointRaw = c.fstring(limits.maxPathLength);

  if (footer.version >= 10) {
    const declaredCount = c.u32();
    c.u64(); // path hash seed
    const hasPhi = c.u32();
    if (hasPhi !== 0) {
      const phiOffset = c.u64();
      const phiSize = c.u64();
      const phiHash = Buffer.from(c.bytes(20));
      if (phiSize <= 0 || phiSize > limits.maxIndexBytes) {
        throw new PakFormatError(`path hash index size exceeds maxIndexBytes ${limits.maxIndexBytes}`);
      }
      if (
        phiOffset < 0 ||
        phiSize > footer.footerStart ||
        phiOffset > footer.footerStart - phiSize
      ) {
        throw new PakFormatError("path hash index range is outside archive bounds");
      }
      const phiBuf = readExact(fd, phiOffset, phiSize);
      const actualPhiHash = createHash("sha1").update(phiBuf).digest();
      if (!actualPhiHash.equals(phiHash)) {
        throw new PakFormatError("path hash index SHA-1 hash mismatch");
      }
    }
    const hasFdi = c.u32();
    let fdiInfo = null;
    if (hasFdi !== 0) {
      fdiInfo = { offset: c.u64(), size: c.u64(), hash: Buffer.from(c.bytes(20)) };
    }
    const encodedSize = c.u32();
    if (encodedSize > limits.maxIndexBytes) {
      throw new PakFormatError(`encoded entry index size ${encodedSize} exceeds maxIndexBytes ${limits.maxIndexBytes}`);
    }
    const encodedBuf = Buffer.from(c.bytes(encodedSize));
    const nonEncodedCount = c.u32();
    if (nonEncodedCount > Math.floor((indexBuf.length - c.pos) / 49)) {
      throw new PakFormatError("index: non-encoded entry count exceeds remaining index data");
    }
    const nonEncoded = [];
    for (let i = 0; i < nonEncodedCount; i += 1) nonEncoded.push(readEntry(c, footer.layout));

    if (!fdiInfo) throw new PakFormatError("pak has no full directory index; entries cannot be listed");
    if (fdiInfo.size <= 0 || fdiInfo.size > limits.maxIndexBytes) {
      throw new PakFormatError(`full directory index size exceeds maxIndexBytes ${limits.maxIndexBytes}`);
    }
    if (
      fdiInfo.offset < 0 ||
      fdiInfo.size > footer.footerStart ||
      fdiInfo.offset > footer.footerStart - fdiInfo.size
    ) {
      throw new PakFormatError("full directory index range is outside archive bounds");
    }
    const fdiBuf = readExact(fd, fdiInfo.offset, fdiInfo.size);
    const fdiHash = createHash("sha1").update(fdiBuf).digest();
    if (!fdiHash.equals(fdiInfo.hash)) throw new PakFormatError("full directory index SHA-1 hash mismatch");

    const fc = new Cursor(fdiBuf, "directory index");
    const dirCount = fc.u32();
    if (dirCount > Math.floor(fdiBuf.length / 8)) {
      throw new PakFormatError("directory index: directory count exceeds index data");
    }
    const entries = [];
    let totalFiles = 0;
    let deletedSentinels = 0;
    for (let d = 0; d < dirCount; d += 1) {
      const dirName = fc.fstring(limits.maxPathLength);
      const fileCount = fc.u32();
      if (fileCount > Math.floor(fdiBuf.length / 8)) {
        throw new PakFormatError("directory index: file count exceeds index data");
      }
      for (let f = 0; f < fileCount; f += 1) {
        const fileName = fc.fstring(limits.maxPathLength);
        const encodedOffset = fc.i32();
        if (encodedOffset === -2147483648) {
          deletedSentinels += 1;
          continue;
        }
        totalFiles += 1;
        if (entries.length >= limits.maxEntries) continue;
        let entry;
        if (encodedOffset >= 0) {
          if (encodedOffset >= encodedBuf.length) {
            throw new PakFormatError("encoded entry offset is outside encoded index");
          }
          const ec = new Cursor(encodedBuf, "encoded index");
          ec.pos = encodedOffset;
          entry = readEncodedEntry(ec);
        } else {
          const idx = -encodedOffset - 1;
          if (idx < 0 || idx >= nonEncoded.length) {
            throw new PakFormatError("non-encoded entry reference is out of range");
          }
          entry = nonEncoded[idx];
        }
        const name = `${dirName.replace(/^\/+/, "")}${fileName}`;
        entries.push({ rawName: name, ...entry });
      }
    }
    const parsedTotal = totalFiles + deletedSentinels;
    if (declaredCount !== parsedTotal) {
      throw new PakFormatError("directory index entry count mismatch");
    }
    if (hasPhi !== 0 && parsedTotal === 0) {
      throw new PakFormatError(
        "path hash index present with no directory entries; entries cannot be reconciled"
      );
    }
    const entriesTotal = declaredCount;
    return {
      mountPointRaw,
      entriesTotal,
      entries,
      truncated: totalFiles > entries.length,
      deletedSentinels
    };
  }

  const declaredCount = c.u32();
  const entries = [];
  const toRead = Math.min(declaredCount, limits.maxEntries);
  for (let i = 0; i < toRead; i += 1) {
    const rawName = c.fstring(limits.maxPathLength);
    const entry = readEntry(c, footer.layout);
    entries.push({ rawName, ...entry });
  }
  return {
    mountPointRaw,
    entriesTotal: declaredCount,
    entries,
    truncated: declaredCount > entries.length,
    deletedSentinels: 0
  };
}

function dataHeaderSize(layout, entry) {
  const indexSize = layout === "8A" ? 1 : 4;
  const base = 8 + 8 + 8 + indexSize + 20 + 1 + 4;
  const blocks = entry.compressionIndex !== 0 ? 4 + 16 * (entry.blocksCount || 0) : 0;
  return base + blocks;
}

// Exported for the fixture self-test: parse a .pak index without extracting data.
export function readPakIndex(filePath, options = {}) {
  const limits = { ...DEFAULT_LIMITS, ...(options.limits || {}) };
  validateLimits(limits);
  const abs = path.resolve(filePath);
  const st = statSync(abs);
  if (st.size > limits.maxArchiveBytes) {
    throw new PakFormatError("archive exceeds maxArchiveBytes limit");
  }
  const fd = openSync(abs, "r");
  try {
    const footer = readFooter(fd, st.size);
    if (footer.version === 9 && footer.frozen) {
      throw new PakFormatError("frozen index (pak version 9) is not supported");
    }
    if (footer.encrypted) throw new PakFormatError("index is encrypted; entries were not inspected");
    const parsed = parsePakIndex(fd, st.size, footer, limits);
    return {
      version: footer.version,
      layout: footer.version === 8 ? footer.layout : String(footer.version),
      encrypted_index: footer.encrypted,
      mount_point: normalizeMountPoint(parsed.mountPointRaw),
      entries_total: parsed.entriesTotal,
      entries: parsed.entries.map((item) => ({
        name: normalizeEntry(item.rawName),
        raw_name: item.rawName,
        offset: item.offset,
        compressed: item.compressed,
        uncompressed: item.uncompressed,
        compression_index: item.compressionIndex,
        encrypted: item.encrypted,
        deleted: item.deleted
      })),
      entries_truncated: parsed.truncated
    };
  } finally {
    try {
      closeSync(fd);
    } catch {
      // ignore close errors
    }
  }
}

async function scanArchive(archive, limits) {
  const textStats = emptyTextStats();
  const archiveRecord = {
    path: archive.label,
    bytes: 0,
    sha256: null,
    pak_version: null,
    pak_layout: null,
    mount_point: null,
    encrypted_index: false,
    entries_total: 0,
    entries_scanned: 0,
    entries_truncated: false,
    entries_deleted: 0,
    entries_compressed: 0,
    entries_encrypted: 0,
    entries_uninspected: 0,
    entries_read_errors: 0,
    text: textStats
  };
  const findings = [];
  const notes = [];

  const fail = (message) => {
    archiveRecord.error = message;
    notes.push(`archive could not be audited: ${archive.label} (${message})`);
    findings.push(
      makeFinding(
        "NREA-PAK-009",
        "high",
        "Unreal pak archive could not be audited",
        "audit-coverage",
        archive.label,
        `Archive was not audited: ${message}.`,
        "Re-run the audit on an intact, unencrypted .pak built for a supported pak version, or inspect the release build pipeline that produced this archive."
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
        "NREA-PAK-009",
        "high",
        "Unreal pak archive could not be audited",
        "audit-coverage",
        archive.label,
        `Archive size ${st.size} bytes exceeds maxArchiveBytes ${limits.maxArchiveBytes}; it was not hashed or inspected.`,
        "Audit a smaller/repacked archive or raise --max-archive-bytes deliberately; the archive was not inspected."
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
    const footer = readFooter(fd, st.size);
    archiveRecord.pak_version = footer.version;
    archiveRecord.pak_layout = footer.version === 8 ? footer.layout : String(footer.version);
    archiveRecord.encrypted_index = footer.encrypted;

    if (footer.version === 9 && footer.frozen) {
      throw new PakFormatError("frozen index (pak version 9) is not supported");
    }
    if (footer.encrypted) {
      return fail("index is encrypted; entries were not inspected");
    }

    const parsed = parsePakIndex(fd, st.size, footer, limits);
    archiveRecord.mount_point = normalizeMountPoint(parsed.mountPointRaw);
    archiveRecord.entries_total = parsed.entriesTotal;
    archiveRecord.entries_scanned = parsed.entries.length;
    archiveRecord.entries_truncated = parsed.truncated;
    archiveRecord.entries_deleted = parsed.deletedSentinels;

    for (const item of parsed.entries) {
      if (item.deleted) {
        archiveRecord.entries_deleted += 1;
        continue;
      }
      const entry = normalizeEntry(item.rawName);
      const findingPath = `${archive.label}!${entry}`;
      const size = item.uncompressed;
      const uninspected = item.encrypted || item.compressionIndex !== 0;

      if (item.encrypted) archiveRecord.entries_encrypted += 1;
      if (item.compressionIndex !== 0) archiveRecord.entries_compressed += 1;
      if (uninspected) archiveRecord.entries_uninspected += 1;

      let textScanned = false;
      let contentMatches = [];
      let demoMarkerFound = false;

      if (!uninspected && isTextLikeEntry(entry)) {
        if (size > limits.maxTextBytes) {
          textStats.skipped_size_limit += 1;
        } else if (textStats.files_scanned >= limits.maxTextFiles) {
          textStats.skipped_file_budget += 1;
        } else if (textStats.bytes_scanned + size > limits.maxTotalTextBytes) {
          textStats.skipped_byte_budget += 1;
        } else {
          const headerSize = dataHeaderSize(footer.layout, item);
          const dataOffset = item.offset + headerSize;
          const validRange =
            item.offset >= 0 &&
            item.offset <= footer.indexOffset &&
            headerSize <= footer.indexOffset - item.offset &&
            size <= footer.indexOffset - dataOffset;
          if (!validRange) {
            textStats.skipped_read_error += 1;
            archiveRecord.entries_read_errors += 1;
          } else {
            try {
              const buffer = readExact(fd, dataOffset, size);
              textStats.files_scanned += 1;
              textStats.bytes_scanned += buffer.length;
              textScanned = true;
              const text = buffer.toString("utf8");
              contentMatches = scanTextContent(text);
              demoMarkerFound = DEMO_MARKER_RE.test(text);
            } catch {
              textStats.skipped_read_error += 1;
              archiveRecord.entries_read_errors += 1;
            }
          }
        }
      }

      addPathFindings(findingPath, entry, size, findings);
      if (textScanned && contentMatches.length > 0) {
        findings.push(makeSecretFinding(findingPath, contentMatches));
      }
      if (textScanned && demoMarkerFound) {
        findings.push(makeDemoFinding(findingPath));
      }
    }

    if (archiveRecord.entries_uninspected > 0) {
      notes.push(
        `archive ${archive.label}: ${archiveRecord.entries_uninspected} entr${
          archiveRecord.entries_uninspected === 1 ? "y is" : "ies are"
        } compressed or encrypted; contents were not inspected (path rules only)`
      );
    }
    if (archiveRecord.entries_read_errors > 0) {
      notes.push(
        `archive ${archive.label}: ${archiveRecord.entries_read_errors} entr${
          archiveRecord.entries_read_errors === 1 ? "y" : "ies"
        } had data outside archive bounds or unreadable data`
      );
    }
    const skippedTotal =
      textStats.skipped_size_limit +
      textStats.skipped_file_budget +
      textStats.skipped_byte_budget +
      textStats.skipped_read_error;
    if (skippedTotal > 0) {
      notes.push(
        `text extraction bounds skipped ${skippedTotal} text-like entr${skippedTotal === 1 ? "y" : "ies"} in ${archive.label} ` +
          `(size=${textStats.skipped_size_limit}, file_budget=${textStats.skipped_file_budget}, ` +
          `byte_budget=${textStats.skipped_byte_budget}, read_error=${textStats.skipped_read_error})`
      );
    }

    return { archive: archiveRecord, findings, notes };
  } catch (err) {
    if (err instanceof PakFormatError) return fail(err.message);
    return fail("archive could not be read or parsed");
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
// Directory scanning
// ---------------------------------------------------------------------------

function discoverPakFiles(target, maxSearchDepth) {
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
      } else if (dirent.isFile() && dirent.name.toLowerCase().endsWith(".pak")) {
        found.push({ abs, label: rel });
      }
    }
  };
  walk(target, "", 0);
  found.sort((a, b) => a.label.localeCompare(b.label, "en"));
  return found;
}

function discoverContainerFiles(target, maxSearchDepth) {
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
      } else if (dirent.isFile() && dirent.name.toLowerCase().endsWith(".utoc")) {
        found.push({ abs, label: normalizeEntry(rel) });
      }
    }
  };
  walk(target, "", 0);
  found.sort((a, b) => a.label.localeCompare(b.label, "en"));
  return found;
}

function scanLooseTree(target, limits) {
  const files = {
    files_found: 0,
    files_scanned: 0,
    files_truncated: false,
    text: emptyTextStats()
  };
  const findings = [];
  const notes = [];

  const walk = (dirAbs, relPrefix, depth) => {
    if (depth > limits.maxSearchDepth) return;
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
        if (depth + 1 <= limits.maxSearchDepth) walk(abs, rel, depth + 1);
      } else if (dirent.isFile()) {
        files.files_found += 1;
        const lowerName = dirent.name.toLowerCase();
        // .pak archives and IoStore .utoc/.ucas containers are handled separately.
        if (lowerName.endsWith(".pak") || lowerName.endsWith(".utoc") || lowerName.endsWith(".ucas")) {
          continue;
        }
        if (files.files_scanned >= limits.maxDirFiles) {
          files.files_truncated = true;
          continue;
        }
        files.files_scanned += 1;
        const entry = normalizeEntry(rel);
        let size = 0;
        try {
          size = statSync(abs).size;
        } catch {
          size = 0;
        }
        let textScanned = false;
        let contentMatches = [];
        let demoMarkerFound = false;
        if (isTextLikeEntry(entry)) {
          if (size > limits.maxTextBytes) {
            files.text.skipped_size_limit += 1;
          } else if (files.text.files_scanned >= limits.maxTextFiles) {
            files.text.skipped_file_budget += 1;
          } else if (files.text.bytes_scanned + size > limits.maxTotalTextBytes) {
            files.text.skipped_byte_budget += 1;
          } else {
            try {
              const buffer = readFileSync(abs);
              if (buffer.length > limits.maxTextBytes) {
                files.text.skipped_size_limit += 1;
              } else {
                files.text.files_scanned += 1;
                files.text.bytes_scanned += buffer.length;
                textScanned = true;
                const text = buffer.toString("utf8");
                contentMatches = scanTextContent(text);
                demoMarkerFound = DEMO_MARKER_RE.test(text);
              }
            } catch {
              files.text.skipped_read_error += 1;
            }
          }
        }
        addPathFindings(entry, entry, size, findings);
        if (textScanned && contentMatches.length > 0) {
          findings.push(makeSecretFinding(entry, contentMatches));
        }
        if (textScanned && demoMarkerFound) {
          findings.push(makeDemoFinding(entry));
        }
      }
    }
  };

  walk(target, "", 0);
  return { files, findings, notes };
}

// ---------------------------------------------------------------------------
// Report, CLI
// ---------------------------------------------------------------------------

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
    "maxContainers",
    "maxEntries",
    "maxDirFiles",
    "maxTextFiles",
    "maxTextBytes",
    "maxTotalTextBytes",
    "maxArchiveBytes",
    "maxIndexBytes",
    "maxPathLength",
    "maxIostoreBytes",
    "maxIostoreReadBytes",
    "maxChunks",
    "maxCompressionBlocks"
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
    throw new Error("target must be a release directory or a .pak file (or a .utoc file)");
  }

  let targetKind;
  let pakFiles = [];
  let containerFiles = [];
  let files = {
    files_found: 0,
    files_scanned: 0,
    files_truncated: false,
    text: emptyTextStats()
  };
  const findings = [];
  const notes = [];

  if (targetStat.isDirectory()) {
    targetKind = "release-directory";
    pakFiles = discoverPakFiles(target, limits.maxSearchDepth);
    containerFiles = discoverContainerFiles(target, limits.maxSearchDepth);
    const loose = scanLooseTree(target, limits);
    files = loose.files;
    findings.push(...loose.findings);
    notes.push(...loose.notes);
    if (files.files_truncated) {
      notes.push(
        `directory file limit reached: audited ${files.files_scanned} of ${files.files_found} files ` +
          `(--max-dir-files ${limits.maxDirFiles})`
      );
    }
    const looseText = files.text;
    const looseSkipped =
      looseText.skipped_size_limit +
      looseText.skipped_file_budget +
      looseText.skipped_byte_budget +
      looseText.skipped_read_error;
    if (looseSkipped > 0) {
      notes.push(
        `loose-file text extraction bounds skipped ${looseSkipped} text-like file${
          looseSkipped === 1 ? "" : "s"
        } (size=${looseText.skipped_size_limit}, file_budget=${looseText.skipped_file_budget}, ` +
          `byte_budget=${looseText.skipped_byte_budget}, read_error=${looseText.skipped_read_error})`
      );
    }
  } else {
    const lowerTarget = target.toLowerCase();
    if (lowerTarget.endsWith(".pak")) {
      targetKind = "pak-archive";
      pakFiles = [{ abs: target, label: path.basename(target) }];
    } else if (lowerTarget.endsWith(".utoc")) {
      targetKind = "iostore-container";
      containerFiles = [{ abs: target, label: path.basename(target) }];
    } else {
      throw new Error("target must be a release directory or a .pak file (or a .utoc file)");
    }
  }

  const archivesFound = pakFiles.length;
  const selectedArchives = pakFiles.slice(0, limits.maxArchives);
  const archivesTruncated = archivesFound > selectedArchives.length;
  const archives = [];

  if (archivesTruncated) {
    notes.push(
      `archive limit reached: scanned ${selectedArchives.length} of ${archivesFound} .pak files ` +
        `(--max-archives ${limits.maxArchives})`
    );
  }
  if (archivesFound === 0 && targetStat.isDirectory()) {
    notes.push("no .pak archives found under target");
  }

  for (const archive of selectedArchives) {
    const result = await scanArchive(archive, limits);
    archives.push(result.archive);
    findings.push(...result.findings);
    notes.push(...result.notes);
    if (result.archive.entries_truncated) {
      notes.push(
        `entry limit reached in ${archive.label}: audited ${result.archive.entries_scanned} of ` +
          `${result.archive.entries_total} file entries (--max-entries ${limits.maxEntries})`
      );
    }
  }

  const containersFound = containerFiles.length;
  const selectedContainers = containerFiles.slice(0, limits.maxContainers);
  const containersTruncated = containersFound > selectedContainers.length;
  const containers = [];

  if (containersTruncated) {
    notes.push(
      `container limit reached: scanned ${selectedContainers.length} of ${containersFound} .utoc files ` +
        `(--max-containers ${limits.maxContainers})`
    );
  }
  if (containersFound === 0 && targetStat.isDirectory()) {
    notes.push("no IoStore .utoc containers found under target");
  }

  for (const container of selectedContainers) {
    const result = await scanIostoreContainer(container, limits, { origin: ADAPTER_NAME });
    containers.push(result.container);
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
    files,
    archives_found: archivesFound,
    archives_scanned: archives.length,
    archives_truncated: archivesTruncated,
    archives,
    containers_found: containersFound,
    containers_scanned: containers.length,
    containers_truncated: containersTruncated,
    containers,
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
    "--max-containers": ["maxContainers", false],
    "--max-search-depth": ["maxSearchDepth", true],
    "--max-entries": ["maxEntries", false],
    "--max-dir-files": ["maxDirFiles", false],
    "--max-text-files": ["maxTextFiles", false],
    "--max-text-bytes": ["maxTextBytes", false],
    "--max-total-text-bytes": ["maxTotalTextBytes", false],
    "--max-archive-bytes": ["maxArchiveBytes", false],
    "--max-index-bytes": ["maxIndexBytes", false],
    "--max-path-length": ["maxPathLength", false],
    "--max-iostore-bytes": ["maxIostoreBytes", false],
    "--max-iostore-read-bytes": ["maxIostoreReadBytes", false],
    "--max-chunks": ["maxChunks", false],
    "--max-compression-blocks": ["maxCompressionBlocks", false]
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
    process.stderr.write(`scan-unreal: ${err.message}\n\n${USAGE}`);
    return 2;
  }
  if (opts.help) {
    process.stdout.write(USAGE);
    return 0;
  }
  if (!opts.target) {
    process.stderr.write(`scan-unreal: missing <release-dir|archive.pak|container.utoc>\n\n${USAGE}`);
    return 2;
  }
  if (opts.failOn !== "none" && !Object.prototype.hasOwnProperty.call(SEVERITY_RANK, opts.failOn)) {
    process.stderr.write(
      "scan-unreal: unknown --fail-on (expected: info, low, medium, high, critical, none)\n"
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
      `unreal-pak-adapter (experimental): ${report.archives_scanned}/${report.archives_found} archive(s), ` +
        `${report.containers_scanned}/${report.containers_found} container(s), ` +
        `${report.files.files_scanned} loose file(s), ` +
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
        `unreal-pak-adapter: ${failing} finding(s) at or above severity "${opts.failOn}"\n`
      );
      return 1;
    }
    return 0;
  } catch (err) {
    process.stderr.write(`unreal-pak-adapter: ${err.message}\n`);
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
