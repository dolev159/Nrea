#!/usr/bin/env node
// NREA optional Electron/ASAR release audit adapter (experimental).
//
// Scans a release directory for *.asar archives (or a single .asar file), lists
// archive entries through @electron/asar (MIT, resolved from tools/electron-asar),
// flags sensitive entries, and runs a bounded text-content scan without writing
// archive contents to disk. Emits NREA-style JSON findings with NREA-ASAR-* ids.
//
// This adapter is optional and separate from the Rust core scanner: ASAR archives
// are opaque binaries to `nrea scan` unless extracted first. ASAR is an archive
// format, not encryption or DRM.
//
// Usage:
//   node integrations/electron/scan-asar.mjs <release-dir|archive.asar> [options]
//
// Exit codes: 0 pass, 1 findings at/above threshold, 2 usage or IO error.

import { createHash } from "node:crypto";
import {
  createReadStream,
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  statSync,
  writeFileSync
} from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath, pathToFileURL } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ADAPTER_NAME = "nrea-electron-asar-adapter";
const ADAPTER_VERSION = "0.1.0";
const DEFAULT_FAIL_ON = "high";

export const DEFAULT_LIMITS = Object.freeze({
  maxArchives: 16,
  maxSearchDepth: 4,
  maxEntries: 20000,
  maxTextFiles: 200,
  maxTextBytes: 256 * 1024,
  maxTotalTextBytes: 2 * 1024 * 1024,
  maxArchiveBytes: 64 * 1024 * 1024
});

const SEVERITY_RANK = Object.freeze({ info: 0, low: 1, medium: 2, high: 3, critical: 4 });

const TEXT_EXTENSIONS = new Set([
  ".txt", ".md", ".json", ".xml", ".config", ".cs", ".js", ".mjs", ".cjs", ".ts", ".tsx",
  ".jsx", ".rs", ".c", ".h", ".cpp", ".hpp", ".py", ".java", ".kt", ".kts", ".html", ".css",
  ".yml", ".yaml", ".toml", ".ini", ".ps1", ".sh", ".bat", ".map", ".vue", ".svelte", ".swift",
  ".m", ".mm", ".go", ".rb", ".php", ".scala", ".properties"
]);

const SHIPPED_SOURCE_EXTENSIONS = [
  ".cs", ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".rs", ".go", ".java", ".kt", ".kts",
  ".swift", ".m", ".mm", ".py", ".rb", ".php", ".scala", ".ts", ".tsx", ".jsx", ".vue", ".svelte"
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
    key: "secret-assignment",
    label: "secret-like assignment",
    severity: "high",
    re: /\b(?:api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token)\b\s*[:=]\s*["'][^"'\s<>{}$]{12,}["']/i
  }
];

// Known synthetic placeholder used by the NREA fixtures; informational only.
const DEMO_MARKER_RE = /DEMO_ONLY_NOT_A_REAL_SECRET_\d{4}/;

const USAGE = `Usage: node scan-asar.mjs <release-dir|archive.asar> [options]

Options:
  --json <file>                  Write the JSON report to this path
  --fail-on <level>              info | low | medium | high | critical | none (default: ${DEFAULT_FAIL_ON})
  --max-archives <n>             Maximum .asar archives to scan (default: ${DEFAULT_LIMITS.maxArchives})
  --max-search-depth <n>         Directory recursion depth when finding .asar files (default: ${DEFAULT_LIMITS.maxSearchDepth})
  --max-entries <n>              Maximum file entries audited per archive (default: ${DEFAULT_LIMITS.maxEntries})
  --max-text-files <n>           Maximum text entries extracted in memory per archive (default: ${DEFAULT_LIMITS.maxTextFiles})
  --max-text-bytes <n>           Maximum bytes extracted per text entry (default: ${DEFAULT_LIMITS.maxTextBytes})
  --max-total-text-bytes <n>     Maximum text bytes extracted per archive (default: ${DEFAULT_LIMITS.maxTotalTextBytes})
  --max-archive-bytes <n>        Maximum archive file size in bytes before skipping (default: ${DEFAULT_LIMITS.maxArchiveBytes})
  --asar-module <path>           Path to @electron/asar lib/asar.js or package dir (default: tools/electron-asar/node_modules)
  -h, --help                     Show this help

Environment:
  NREA_ASAR_MODULE               Alternative path to @electron/asar lib/asar.js

Exit codes: 0 pass, 1 findings at/above threshold, 2 usage or IO error.
`;

function toPosix(value) {
  return String(value).split(path.sep).join("/");
}

function normalizeEntry(raw) {
  let value = String(raw).replace(/\\/g, "/");
  // Strip drive prefix and control characters; drop traversal/dot segments before reporting.
  value = value.replace(/^[A-Za-z]:/, "").replace(/[\x00-\x1f\x7f]/g, "?");
  const segments = value
    .split("/")
    .filter((seg) => seg !== "" && seg !== "." && seg !== "..")
    .map((seg) => seg.replace(/:/g, "_"));
  return segments.length > 0 ? segments.join("/") : "unknown";
}

function basenameOf(entry) {
  const parts = entry.split("/");
  return parts[parts.length - 1].toLowerCase();
}

export function isSourceMapEntry(entry) {
  return entry.toLowerCase().endsWith(".map");
}

export function isShippedSourceEntry(entry) {
  const lower = entry.toLowerCase();
  if (/(?:^|\/)src\/.*\.(?:js|mjs|cjs)$/.test(lower)) return true;
  return SHIPPED_SOURCE_EXTENSIONS.some((ext) => lower.endsWith(ext));
}

export function isDevConfigEntry(entry) {
  const base = basenameOf(entry);
  if (base === ".env" || base.endsWith(".env") || base.startsWith(".env.")) return true;
  if (!base.endsWith(".json")) return false;
  return /(?:^|[._-])dev(?:elopment)?(?:[._-][^/]*)?\.json$/.test(base);
}

export function isInternalDocEntry(entry) {
  const lower = entry.toLowerCase();
  const base = basenameOf(entry);
  if (base === "dev-notes.md" || base === "design-notes.md" || base.endsWith("-internal.md")) return true;
  return /(?:^|\/)internal\//.test(lower);
}

export function isTextLikeEntry(entry) {
  const base = basenameOf(entry);
  if (base === ".env" || base.endsWith(".env") || base.startsWith(".env.")) return true;
  const dot = base.lastIndexOf(".");
  if (dot < 0) return false;
  return TEXT_EXTENSIONS.has(base.slice(dot));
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

function sha256File(filePath) {
  return new Promise((resolve, reject) => {
    const hash = createHash("sha256");
    const stream = createReadStream(filePath);
    stream.on("error", reject);
    stream.on("data", (chunk) => hash.update(chunk));
    stream.on("end", () => resolve(hash.digest("hex")));
  });
}

function readAsarPackageInfo(modulePath) {
  const directory = path.dirname(modulePath);
  const candidates = [path.join(directory, "package.json")];
  if (path.basename(directory) === "lib") {
    candidates.push(path.resolve(directory, "..", "package.json"));
  }
  for (const candidate of candidates) {
    try {
      const pkg = JSON.parse(readFileSync(candidate, "utf8"));
      if (pkg && pkg.name === "@electron/asar") {
        return { version: String(pkg.version || "unknown"), license: String(pkg.license || "unknown") };
      }
    } catch {
      // try next candidate
    }
  }
  return { version: "unknown", license: "unknown" };
}

export async function resolveAsarModule(optionPath) {
  const override = (optionPath || process.env.NREA_ASAR_MODULE || "").trim();
  let modulePath = override
    ? path.resolve(override)
    : path.resolve(HERE, "../../tools/electron-asar/node_modules/@electron/asar/lib/asar.js");
  if (override && existsSync(modulePath) && statSync(modulePath).isDirectory()) {
    const libCandidate = path.join(modulePath, "lib", "asar.js");
    modulePath = existsSync(libCandidate) ? libCandidate : path.join(modulePath, "index.js");
  }
  if (!existsSync(modulePath)) {
    throw new Error(
      "@electron/asar module not found; run `npm ci --prefix tools/electron-asar` " +
        "or pass --asar-module / set NREA_ASAR_MODULE"
    );
  }
  const mod = await import(pathToFileURL(modulePath).href);
  const info = readAsarPackageInfo(modulePath);
  return {
    mod,
    version: info.version,
    license: info.license,
    resolution: override ? "override" : "tools/electron-asar"
  };
}

function discoverAsarFiles(target, maxSearchDepth) {
  const targetStat = statSync(target);
  if (targetStat.isFile()) {
    return {
      targetKind: "asar-archive",
      files: target.toLowerCase().endsWith(".asar") ? [{ abs: target, label: path.basename(target) }] : []
    };
  }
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
        if (dirent.name === "node_modules" || dirent.name === ".git") continue;
        if (depth + 1 <= maxSearchDepth) walk(abs, rel, depth + 1);
      } else if (dirent.isFile() && dirent.name.toLowerCase().endsWith(".asar")) {
        found.push({ abs, label: rel });
      }
    }
  };
  walk(target, "", 0);
  found.sort((a, b) => a.label.localeCompare(b.label, "en"));
  return { targetKind: "release-directory", files: found };
}

function validateLimits(limits) {
  const positive = ["maxArchives", "maxEntries", "maxTextFiles", "maxTextBytes", "maxTotalTextBytes", "maxArchiveBytes"];
  for (const key of positive) {
    if (!Number.isInteger(limits[key]) || limits[key] <= 0) {
      throw new Error(`limit ${key} must be a positive integer`);
    }
  }
  if (!Number.isInteger(limits.maxSearchDepth) || limits.maxSearchDepth < 0) {
    throw new Error("limit maxSearchDepth must be a non-negative integer");
  }
}

async function scanArchive(archive, asar, limits) {
  let bytes;
  try {
    bytes = statSync(archive.abs).size;
  } catch {
    bytes = 0;
  }
  const textStats = {
    files_scanned: 0,
    bytes_scanned: 0,
    skipped_size_limit: 0,
    skipped_file_budget: 0,
    skipped_byte_budget: 0,
    skipped_read_error: 0
  };
  const archiveRecord = {
    path: archive.label,
    bytes,
    sha256: null,
    entries_total: 0,
    entries_scanned: 0,
    entries_truncated: false,
    text: textStats
  };
  const findings = [];
  const notes = [];

  try {
    const archiveSize = statSync(archive.abs).size;
    if (archiveSize > limits.maxArchiveBytes) {
      archiveRecord.error = "archive exceeds maxArchiveBytes limit";
      notes.push(
        `archive skipped (${archiveSize} bytes exceeds maxArchiveBytes ${limits.maxArchiveBytes}): ${archive.label}`
      );
      return { archive: archiveRecord, findings, notes };
    }
    archiveRecord.sha256 = await sha256File(archive.abs);
  } catch {
    archiveRecord.error = "archive could not be stat'ed or hashed";
    notes.push(`archive could not be read: ${archive.label}`);
    return { archive: archiveRecord, findings, notes };
  }

  let listed;
  try {
    // @electron/asar listPackage returns platform-native separators (backslashes
    // on Windows) and a leading separator. Keep the native form for library
    // lookups and a forward-slash form for matching and report labels.
    listed = asar
      .listPackage(archive.abs, { isPack: false })
      .map((raw) => {
        const value = String(raw);
        return {
          native: value.replace(/^[\\/]+/, ""),
          entry: normalizeEntry(value)
        };
      })
      .sort((a, b) => a.entry.localeCompare(b.entry, "en"));
  } catch {
    archiveRecord.error = "archive header could not be read (not a valid ASAR archive?)";
    notes.push(`archive header could not be read: ${archive.label}`);
    return { archive: archiveRecord, findings, notes };
  }

  const fileEntries = [];
  let processed = 0;
  // Bound per-entry stat work even for a hostile archive, while still counting
  // file entries up to a generous multiple of maxEntries (or 1000 minimum).
  const statCap = Math.max(limits.maxEntries * 4, 1000);
  let statCapped = false;
  for (const item of listed) {
    if (processed >= statCap) {
      statCapped = true;
      break;
    }
    processed += 1;
    const { native, entry } = item;
    if (!entry) continue;
    let entryStat;
    try {
      entryStat = asar.statFile(archive.abs, native, false);
    } catch {
      continue;
    }
    if (!entryStat || typeof entryStat !== "object") continue;
    if ("files" in entryStat) continue; // directory
    if ("link" in entryStat) {
      fileEntries.push({ native, entry, size: 0, kind: "link" });
    } else if (typeof entryStat.size === "number") {
      fileEntries.push({
        native,
        entry,
        size: entryStat.size,
        kind: "file",
        unpacked: Boolean(entryStat.unpacked)
      });
    }
  }

  archiveRecord.entries_total = fileEntries.length;
  const selected = fileEntries.slice(0, limits.maxEntries);
  archiveRecord.entries_scanned = selected.length;
  archiveRecord.entries_truncated =
    statCapped || listed.length > processed || fileEntries.length > selected.length;

  for (const item of selected) {
    const { native, entry, size, kind } = item;
    const findingPath = `${archive.label}!${entry}`;
    const flags = {
      map: isSourceMapEntry(entry),
      source: isShippedSourceEntry(entry),
      config: isDevConfigEntry(entry),
      docs: isInternalDocEntry(entry)
    };

    let textScanned = false;
    let mapInfo = null;
    let contentMatches = [];
    let demoMarkerFound = false;

    if (kind === "file" && isTextLikeEntry(entry)) {
      if (size > limits.maxTextBytes) {
        textStats.skipped_size_limit += 1;
      } else if (textStats.files_scanned >= limits.maxTextFiles) {
        textStats.skipped_file_budget += 1;
      } else if (textStats.bytes_scanned + size > limits.maxTotalTextBytes) {
        textStats.skipped_byte_budget += 1;
      } else {
        try {
          const buffer = asar.extractFile(archive.abs, native);
          if (!Buffer.isBuffer(buffer) || buffer.length > limits.maxTextBytes) {
            textStats.skipped_size_limit += 1;
          } else {
            textStats.files_scanned += 1;
            textStats.bytes_scanned += buffer.length;
            textScanned = true;
            const text = buffer.toString("utf8");
            if (flags.map) mapInfo = parseSourceMap(text);
            contentMatches = scanTextContent(text);
            demoMarkerFound = DEMO_MARKER_RE.test(text);
          }
        } catch {
          textStats.skipped_read_error += 1;
        }
      }
    }

    if (flags.map) {
      if (mapInfo && mapInfo.isMap && mapInfo.sources > 0 && mapInfo.contentLen > 0) {
        findings.push(
          makeFinding(
            "NREA-ASAR-001",
            "high",
            "Source map exposing embedded original source inside ASAR archive",
            "source-map-exposure",
            findingPath,
            `Source map references original sources; sourcesContent entries: ${mapInfo.contentLen}.`,
            "Do not ship source maps inside app.asar. Archive them privately for crash symbolication or upload them to an access-controlled error-reporting service."
          )
        );
      } else if (mapInfo && mapInfo.isMap && mapInfo.sources > 0) {
        findings.push(
          makeFinding(
            "NREA-ASAR-001",
            "medium",
            "Source map shipped inside ASAR archive",
            "source-map-exposure",
            findingPath,
            "Source map references original source files (no embedded sourcesContent).",
            "Do not ship source maps inside app.asar. Archive them privately for crash symbolication or upload them to an access-controlled error-reporting service."
          )
        );
      } else {
        findings.push(
          makeFinding(
            "NREA-ASAR-001",
            "medium",
            "Source map shipped inside ASAR archive",
            "source-map-exposure",
            findingPath,
            `Source map entry present (${size}-byte file inside ASAR).`,
            "Do not ship source maps inside app.asar. Archive them privately for crash symbolication or upload them to an access-controlled error-reporting service."
          )
        );
      }
    }

    if (flags.source) {
      findings.push(
        makeFinding(
          "NREA-ASAR-002",
          "high",
          "Source code file shipped inside ASAR archive",
          "source-exposure",
          findingPath,
          `Entry matches shipped-source policy (${size}-byte file inside ASAR).`,
          "Remove source files before packing app.asar; ship only the compiled/minified runtime code needed at runtime. Keep sources in the private repository."
        )
      );
    }

    if (flags.config) {
      findings.push(
        makeFinding(
          "NREA-ASAR-003",
          "high",
          "Development configuration shipped inside ASAR archive",
          "config-exposure",
          findingPath,
          `Development configuration entry present (${size}-byte file inside ASAR). Dev configs often carry internal endpoints, flags, or placeholder credentials.`,
          "Remove development configuration and .env files before packing app.asar; ship only production configuration with no secrets."
        )
      );
    }

    if (flags.docs) {
      findings.push(
        makeFinding(
          "NREA-ASAR-004",
          "medium",
          "Internal developer notes shipped inside ASAR archive",
          "documentation-exposure",
          findingPath,
          `Internal developer notes present (${size}-byte file inside ASAR); design notes reveal business rules to human and AI analysts.`,
          "Keep internal notes in the private repository and exclude them from app.asar."
        )
      );
    }

    if (textScanned && contentMatches.length > 0) {
      let severity = "high";
      for (const match of contentMatches) {
        if (SEVERITY_RANK[match.severity] > SEVERITY_RANK[severity]) severity = match.severity;
      }
      const labels = contentMatches.map((match) => match.label).join(", ");
      findings.push(
        makeFinding(
          "NREA-ASAR-005",
          severity,
          "Possible private key or credential pattern embedded in ASAR text entry",
          "secret-exposure",
          findingPath,
          `Embedded credential pattern matched in extracted text (value redacted): ${labels}.`,
          "Remove the key/credential from the release, rotate it immediately, and move authoritative logic and secrets to a server you control."
        )
      );
    }

    if (textScanned && demoMarkerFound) {
      findings.push(
        makeFinding(
          "NREA-ASAR-006",
          "info",
          "Synthetic placeholder marker observed in ASAR text entry",
          "fixture-verification",
          findingPath,
          "Known synthetic placeholder marker observed in extracted text; placeholder only, not a credential.",
          "Informational only: this marker verifies bounded text extraction on the NREA synthetic fixture."
        )
      );
    }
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
    throw new Error("target must be a release directory or an .asar file");
  }

  const asarModule = await resolveAsarModule(options.asarModule);
  const discovered = discoverAsarFiles(target, limits.maxSearchDepth);
  const archivesFound = discovered.files.length;
  const selectedArchives = discovered.files.slice(0, limits.maxArchives);
  const archivesTruncated = archivesFound > selectedArchives.length;
  const archives = [];
  const findings = [];
  const notes = [];

  if (archivesTruncated) {
    notes.push(
      `archive limit reached: scanned ${selectedArchives.length} of ${archivesFound} .asar files ` +
        `(--max-archives ${limits.maxArchives})`
    );
  }
  if (archivesFound === 0) notes.push("no .asar archives found under target");

  for (const archive of selectedArchives) {
    const result = await scanArchive(archive, asarModule.mod, limits);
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

  findings.sort(
    (a, b) =>
      a.path.localeCompare(b.path, "en") ||
      a.rule_id.localeCompare(b.rule_id, "en")
  );

  return {
    schema_version: "1.0",
    tool: { name: ADAPTER_NAME, version: ADAPTER_VERSION },
    generated_utc: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
    experimental: true,
    root_label: path.basename(target),
    target_kind: discovered.targetKind,
    asar_module: {
      name: "@electron/asar",
      version: asarModule.version,
      license: asarModule.license,
      resolution: asarModule.resolution
    },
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
    asarModule: null,
    help: false
  };
  const limitFlags = {
    "--max-archives": ["maxArchives", false],
    "--max-entries": ["maxEntries", false],
    "--max-text-files": ["maxTextFiles", false],
    "--max-text-bytes": ["maxTextBytes", false],
    "--max-total-text-bytes": ["maxTotalTextBytes", false],
    "--max-archive-bytes": ["maxArchiveBytes", false],
    "--max-search-depth": ["maxSearchDepth", true]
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
    } else if (arg === "--asar-module") {
      opts.asarModule = takeValue();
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
    process.stderr.write(`scan-asar: ${err.message}\n\n${USAGE}`);
    return 2;
  }
  if (opts.help) {
    process.stdout.write(USAGE);
    return 0;
  }
  if (!opts.target) {
    process.stderr.write(`scan-asar: missing <release-dir|archive.asar>\n\n${USAGE}`);
    return 2;
  }
  if (opts.failOn !== "none" && !Object.prototype.hasOwnProperty.call(SEVERITY_RANK, opts.failOn)) {
    process.stderr.write("scan-asar: unknown --fail-on (expected: info, low, medium, high, critical, none)\n");
    return 2;
  }

  try {
    const report = await scanRelease(opts.target, {
      limits: opts.limits,
      asarModule: opts.asarModule
    });
    if (opts.json) {
      const outPath = path.resolve(opts.json);
      mkdirSync(path.dirname(outPath), { recursive: true });
      writeFileSync(outPath, `${JSON.stringify(report, null, 2)}\n`, "utf8");
    }

    const s = report.summary;
    process.stdout.write(
      `electron-asar-adapter (experimental): ${report.archives_scanned}/${report.archives_found} archive(s), ` +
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
        `electron-asar-adapter: ${failing} finding(s) at or above severity "${opts.failOn}"\n`
      );
      return 1;
    }
    return 0;
  } catch (err) {
    process.stderr.write(`electron-asar-adapter: ${err.message}\n`);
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
