#!/usr/bin/env node
// NREA optional Python release audit adapter (experimental).
//
// Scans a release directory or a single .pyc/.pyo file. For release
// directories it flags shipped .py sources, Python bytecode/cache artifacts,
// shipped tests, development configuration, internal docs, debug/source-map
// artifacts and build metadata, and runs a bounded in-memory text scan for
// credential patterns without echoing matched values. For .pyc/.pyo files it
// parses the CPython header (magic, PEP 552 flags / legacy timestamp headers)
// and conservatively scans the marshal payload for printable strings that look
// like absolute build/source paths. It does NOT execute, unmarshal, disassemble
// or decompile bytecode; .pyc bytecode remains recoverable.
//
// Usage:
//   node integrations/python/scan-python.mjs <release-dir|module.pyc> [options]
//
// Exit codes: 0 pass, 1 findings at/above threshold, 2 usage or IO error.

import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  statSync,
  writeFileSync
} from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const ADAPTER_NAME = "nrea-python-release-adapter";
const ADAPTER_VERSION = "0.1.0";
const DEFAULT_FAIL_ON = "high";

export const DEFAULT_LIMITS = Object.freeze({
  maxDirFiles: 5000,
  maxSearchDepth: 8,
  maxTextFiles: 200,
  maxTextBytes: 256 * 1024,
  maxTotalTextBytes: 2 * 1024 * 1024,
  maxPycFiles: 200,
  maxPycBytes: 8 * 1024 * 1024,
  maxPycStrings: 2000,
  maxPycStringLength: 512
});

const SEVERITY_RANK = Object.freeze({ info: 0, low: 1, medium: 2, high: 3, critical: 4 });

// Known CPython bytecode magic numbers (first two bytes, little-endian) and
// their header layout. 3.7+ uses the 16-byte PEP 552 header; 3.3-3.6 uses a
// 12-byte header; 3.0-3.2 uses an 8-byte header. Unknown magics are reported as
// uninspected (fail-closed), never treated as clean.
export const KNOWN_PYC_MAGICS = Object.freeze({
  3131: { version: "3.0", headerBytes: 8 },
  3151: { version: "3.1", headerBytes: 8 },
  3180: { version: "3.2", headerBytes: 8 },
  3230: { version: "3.3", headerBytes: 12 },
  3310: { version: "3.4", headerBytes: 12 },
  3350: { version: "3.5", headerBytes: 12 },
  3351: { version: "3.5", headerBytes: 12 },
  3379: { version: "3.6", headerBytes: 12 },
  3394: { version: "3.7", headerBytes: 16 },
  3413: { version: "3.8", headerBytes: 16 },
  3425: { version: "3.9", headerBytes: 16 },
  3439: { version: "3.10", headerBytes: 16 },
  3495: { version: "3.11", headerBytes: 16 },
  3531: { version: "3.12", headerBytes: 16 },
  3571: { version: "3.13", headerBytes: 16 }
});

const TEXT_EXTENSIONS = new Set([
  ".txt", ".md", ".rst", ".json", ".xml", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf",
  ".properties", ".py", ".pyw", ".pyi", ".ps1", ".sh", ".bat", ".log", ".map", ".pth", ".in"
]);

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

// Conservative path-pattern labels for printable strings in .pyc payloads.
// Matched values are never written to the report (only these labels/counts).
const PYC_PATH_PATTERNS = [
  {
    key: "posix-home",
    label: "POSIX home/user path (/home, /Users, /root)",
    re: /\/(?:home|Users|root)\//
  },
  {
    key: "windows-drive",
    label: "Windows drive-letter path",
    re: /(?:^|[^A-Za-z0-9_])[A-Za-z]:[\\/]/
  },
  {
    key: "workspace-build",
    label: "workspace/build/repo path (/workspace, /build, /repo, /src)",
    re: /\/(?:workspace|workspaces|build|repo|repos|src)\//
  }
];

const USAGE = `Usage: node scan-python.mjs <release-dir|module.pyc> [options]

Options:
  --json <file>                  Write the JSON report to this path
  --fail-on <level>              info | low | medium | high | critical | none (default: ${DEFAULT_FAIL_ON})
  --max-dir-files <n>            Maximum files audited under a release directory (default: ${DEFAULT_LIMITS.maxDirFiles})
  --max-search-depth <n>         Directory recursion depth (default: ${DEFAULT_LIMITS.maxSearchDepth})
  --max-text-files <n>           Maximum text files extracted in memory (default: ${DEFAULT_LIMITS.maxTextFiles})
  --max-text-bytes <n>           Maximum bytes extracted per text file (default: ${DEFAULT_LIMITS.maxTextBytes})
  --max-total-text-bytes <n>     Maximum text bytes extracted per tree (default: ${DEFAULT_LIMITS.maxTotalTextBytes})
  --max-pyc-files <n>            Maximum .pyc/.pyo files inspected (default: ${DEFAULT_LIMITS.maxPycFiles})
  --max-pyc-bytes <n>            Maximum bytes read per .pyc/.pyo file (default: ${DEFAULT_LIMITS.maxPycBytes})
  --max-pyc-strings <n>          Maximum printable strings extracted per .pyc/.pyo (default: ${DEFAULT_LIMITS.maxPycStrings})
  --max-pyc-string-length <n>    Maximum characters kept per extracted string (default: ${DEFAULT_LIMITS.maxPycStringLength})
  -h, --help                     Show this help

Exit codes: 0 pass, 1 findings at/above threshold, 2 usage or IO error.
`;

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

function basenameOf(entry) {
  const parts = String(entry).split("/");
  return parts[parts.length - 1].toLowerCase();
}

function segmentsOf(entry) {
  return String(entry).toLowerCase().split("/");
}

export function isShippedSourceEntry(entry) {
  const lower = String(entry).toLowerCase();
  return lower.endsWith(".py") || lower.endsWith(".pyw");
}

export function isTestEntry(entry) {
  const lower = String(entry).toLowerCase();
  const base = basenameOf(lower);
  if (segmentsOf(lower).some((seg) => seg === "tests" || seg === "test")) return true;
  if (/^test_.*\.py$/.test(base) || /_test\.py$/.test(base) || base === "conftest.py") return true;
  return false;
}

export function bytecodeInfo(entry) {
  const lower = String(entry).toLowerCase();
  const segments = segmentsOf(lower);
  if (segments.includes("__pycache__")) {
    return {
      severity: "medium",
      kind: "pycache",
      title: "Python bytecode cache artifact shipped (__pycache__)",
      evidence: "Path includes a __pycache__ directory. Bytecode cache artifacts are accidental build output and expose recoverable bytecode and source paths."
    };
  }
  if (lower.endsWith(".pyo")) {
    return {
      severity: "medium",
      kind: "pyo",
      title: "Optimized Python bytecode (.pyo) shipped",
      evidence: "Optimized Python bytecode file present. Bytecode remains recoverable and exposes docstrings/identifiers and source paths."
    };
  }
  if (lower.endsWith(".pyc")) {
    return {
      severity: "info",
      kind: "pyc",
      title: "Compiled Python bytecode (.pyc) shipped (advisory)",
      evidence: "Compiled Python bytecode present as a release module. .pyc is not secrecy: bytecode can be disassembled or decompiled and may embed source paths."
    };
  }
  return null;
}

export function devConfigInfo(entry) {
  const lower = String(entry).toLowerCase();
  const base = basenameOf(lower);
  if (base === ".env" || base.endsWith(".env") || base.startsWith(".env.")) {
    return { severity: "high", kind: "env" };
  }
  if (
    /(?:^|[._-])dev(?:elopment)?(?:[._-][^/]*)?\.(?:json|ya?ml|toml|ini|cfg|conf|properties)$/.test(
      base
    )
  ) {
    return { severity: "medium", kind: "dev-config" };
  }
  if (/(?:^|\/)(?:config|settings)\/(?:dev|development|local)\.(?:py|json|ya?ml|toml|ini|cfg|conf|properties)$/.test(lower)) {
    return { severity: "medium", kind: "dev-config" };
  }
  if (base === "local_settings.py") {
    return { severity: "medium", kind: "dev-config" };
  }
  return null;
}

export function isDevConfigEntry(entry) {
  return devConfigInfo(entry) !== null;
}

export function isInternalDocEntry(entry) {
  const lower = String(entry).toLowerCase();
  const base = basenameOf(lower);
  const isDocText = base.endsWith(".md") || base.endsWith(".txt") || base.endsWith(".rst");
  if (!isDocText) return false;
  if (
    base === "dev-notes.md" ||
    base === "design-notes.md" ||
    base === "dev-notes.txt" ||
    base === "design-notes.txt" ||
    base.endsWith("-internal.md") ||
    base.endsWith(".internal.md") ||
    base.endsWith("-internal.txt") ||
    base.endsWith(".internal.txt")
  ) {
    return true;
  }
  return /(?:^|\/)(?:docs|doc|internal)\//.test(lower);
}

export function debugArtifactSeverity(entry) {
  const lower = String(entry).toLowerCase();
  if (lower.endsWith(".pdb")) return "high";
  if (lower.endsWith(".debug") || lower.endsWith(".dbg") || lower.endsWith(".sym")) return "medium";
  if (lower.endsWith(".map")) return "medium";
  return null;
}

export function isBuildMetadataEntry(entry) {
  const lower = String(entry).toLowerCase();
  const base = basenameOf(lower);
  if (/(?:^|\/)[^/]+\.egg-info\//.test(lower)) return true;
  if (
    base === "setup.py" ||
    base === "setup.cfg" ||
    base === "pyproject.toml" ||
    base === "manifest.in" ||
    base === "pkg-info"
  ) {
    return true;
  }
  return false;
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
    "NREA-PY-008",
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
    "NREA-PY-010",
    "info",
    "Synthetic placeholder marker observed in shipped text file",
    "fixture-verification",
    findingPath,
    "Known synthetic placeholder marker observed in extracted text; placeholder only, not a credential.",
    "Informational only: this marker verifies bounded text extraction on the NREA synthetic Python fixture."
  );
}

function addPathFindings(findingPath, entry, size, findings) {
  if (isShippedSourceEntry(entry)) {
    findings.push(
      makeFinding(
        "NREA-PY-001",
        "high",
        "Python source file shipped in release",
        "source-exposure",
        findingPath,
        `File matches shipped Python source policy (${size}-byte file). Source reveals business rules and implementation details.`,
        "Remove Python source files from the release staging output; ship only the compiled/runtime artifacts needed. Keep sources in the private repository."
      )
    );
  }

  const bytecode = bytecodeInfo(entry);
  if (bytecode) {
    findings.push(
      makeFinding(
        "NREA-PY-002",
        bytecode.severity,
        bytecode.title,
        "bytecode-exposure",
        findingPath,
        `${bytecode.evidence} (${size}-byte file).`,
        "Exclude __pycache__ and stray .pyc/.pyo files from release staging. Treat remaining bytecode as inspectable, not secret; move authoritative logic and secrets server-side."
      )
    );
  }

  if (isTestEntry(entry)) {
    findings.push(
      makeFinding(
        "NREA-PY-003",
        "medium",
        "Test files shipped in release",
        "test-exposure",
        findingPath,
        `File matches shipped-test policy (tests/ directory or test file, ${size}-byte file). Tests reveal expected behavior and fixtures.`,
        "Exclude tests/, test files and test configuration from the release artifact."
      )
    );
  }

  const devConfig = devConfigInfo(entry);
  if (devConfig) {
    const isEnv = devConfig.kind === "env";
    findings.push(
      makeFinding(
        "NREA-PY-004",
        devConfig.severity,
        isEnv ? "Environment/configuration file (.env) shipped" : "Python development configuration shipped",
        "config-exposure",
        findingPath,
        `Entry matches ${isEnv ? ".env policy" : "development configuration policy"} (${size}-byte file). Development configuration can leak internal endpoints, flags, or credentials.`,
        "Remove .env and development configuration from the release; ship only production configuration with no secrets."
      )
    );
  }

  if (isInternalDocEntry(entry)) {
    findings.push(
      makeFinding(
        "NREA-PY-005",
        "medium",
        "Internal developer documentation shipped",
        "documentation-exposure",
        findingPath,
        `Internal notes/documentation present (${size}-byte file); design notes reveal business rules to human and AI analysts.`,
        "Keep internal notes and docs in the private repository and exclude them from the release artifact."
      )
    );
  }

  const debugSeverity = debugArtifactSeverity(entry);
  if (debugSeverity) {
    findings.push(
      makeFinding(
        "NREA-PY-006",
        debugSeverity,
        "Debug symbol or source map file shipped",
        "debug-symbol-exposure",
        findingPath,
        `Entry matches debug/source-map policy (${size}-byte file). Debug artifacts make reverse engineering and analysis easier.`,
        "Do not ship .pdb/.debug/.dbg/.sym or .map files in the release tree; archive them privately for debugging."
      )
    );
  }

  if (isBuildMetadataEntry(entry)) {
    findings.push(
      makeFinding(
        "NREA-PY-007",
        "low",
        "Python build metadata shipped (advisory)",
        "build-metadata-exposure",
        findingPath,
        `Entry matches Python build-metadata policy (${size}-byte file). Packaging metadata reveals project layout and build tooling.`,
        "Exclude packaging metadata (setup.py, setup.cfg, pyproject.toml, *.egg-info) from the runtime release unless intentionally required."
      )
    );
  }
}

// ---------------------------------------------------------------------------
// Bounded .pyc inspection (no unmarshal/execution/disassembly/decompilation)
// ---------------------------------------------------------------------------

export function parsePycHeader(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 4) {
    return { ok: false, magic: null, magicHex: null, error: "file is too small to contain a pyc magic number" };
  }
  const magic = buffer.readUInt16LE(0);
  const magicHex = `0x${magic.toString(16).padStart(4, "0")}`;
  const known = KNOWN_PYC_MAGICS[magic];
  if (!known) {
    return {
      ok: false,
      magic,
      magicHex,
      error: `unsupported Python bytecode magic ${magicHex}`
    };
  }
  if (buffer[2] !== 0x0d || buffer[3] !== 0x0a) {
    return {
      ok: false,
      magic,
      magicHex,
      version: known.version,
      error: "invalid pyc magic terminator bytes"
    };
  }
  if (buffer.length < known.headerBytes) {
    return {
      ok: false,
      magic,
      magicHex,
      version: known.version,
      headerBytes: known.headerBytes,
      error: `file is shorter than the ${known.headerBytes}-byte pyc header for Python ${known.version}`
    };
  }
  let flags = null;
  let invalidationMode;
  if (known.headerBytes === 16) {
    flags = buffer.readUInt32LE(4);
    if ((flags & ~0x3) !== 0 || ((flags & 0x2) !== 0 && (flags & 0x1) === 0)) {
      return {
        ok: false,
        magic,
        magicHex,
        version: known.version,
        headerBytes: known.headerBytes,
        flags,
        error: `invalid PEP 552 pyc flags 0x${flags.toString(16)}`
      };
    }
    if ((flags & 0x1) !== 0) {
      invalidationMode = (flags & 0x2) !== 0 ? "checked-hash" : "unchecked-hash";
    } else {
      invalidationMode = "timestamp";
    }
  } else if (known.headerBytes === 12) {
    invalidationMode = "timestamp-legacy-12";
  } else {
    invalidationMode = "timestamp-legacy-8";
  }
  const payload = buffer.subarray(known.headerBytes);
  if (payload.length === 0) {
    return {
      ok: false,
      magic,
      magicHex,
      version: known.version,
      headerBytes: known.headerBytes,
      flags,
      error: "pyc file has no marshal payload"
    };
  }
  if ((payload[0] & 0x7f) !== 0x63) {
    return {
      ok: false,
      magic,
      magicHex,
      version: known.version,
      headerBytes: known.headerBytes,
      flags,
      error: "marshal payload does not start with a code object marker"
    };
  }
  return {
    ok: true,
    magic,
    magicHex,
    version: known.version,
    headerBytes: known.headerBytes,
    flags,
    invalidationMode,
    payloadBytes: payload.length
  };
}

export function extractPrintableStrings(buffer, options = {}) {
  const maxStrings = options.maxStrings ?? DEFAULT_LIMITS.maxPycStrings;
  const maxStringLength = options.maxStringLength ?? DEFAULT_LIMITS.maxPycStringLength;
  const minLength = options.minLength ?? 4;
  const strings = [];
  let truncated = false;
  let current = [];
  let overlong = false;
  let stoppedEarly = false;

  const flush = () => {
    if (current.length >= minLength) {
      if (strings.length >= maxStrings) {
        truncated = true;
      } else {
        if (overlong) truncated = true;
        strings.push(Buffer.from(current).toString("latin1"));
      }
    }
    current = [];
    overlong = false;
  };

  for (let i = 0; i < buffer.length; i += 1) {
    const byte = buffer[i];
    if (byte >= 0x20 && byte <= 0x7e) {
      if (current.length < maxStringLength) {
        current.push(byte);
      } else {
        overlong = true;
      }
    } else {
      flush();
      if (strings.length >= maxStrings) {
        if (i + 1 < buffer.length) stoppedEarly = true;
        break;
      }
    }
  }
  if (!stoppedEarly) {
    if (current.length > 0) flush();
    if (strings.length >= maxStrings && current.length === 0 && overlong) truncated = true;
  }
  if (stoppedEarly) truncated = true;
  return { strings, truncated };
}

export function findPycPathPatterns(strings) {
  const matched = [];
  const keys = new Set();
  let pathLikeStrings = 0;
  for (const value of strings) {
    let any = false;
    for (const pattern of PYC_PATH_PATTERNS) {
      if (pattern.re.test(value)) {
        any = true;
        if (!keys.has(pattern.key)) {
          keys.add(pattern.key);
          matched.push(pattern);
        }
      }
    }
    if (any) pathLikeStrings += 1;
  }
  return { matched, pathLikeStrings };
}

function inspectPycBuffer(buffer, limits) {
  const header = parsePycHeader(buffer);
  const sha256 = createHash("sha256").update(buffer).digest("hex");
  if (!header.ok) {
    return {
      status: "uninspected",
      error: header.error,
      magic: header.magic,
      magic_hex: header.magicHex,
      python_version: header.version ?? null,
      header_bytes: header.headerBytes ?? null,
      invalidation_mode: null,
      flags: header.flags ?? null,
      payload_bytes: 0,
      sha256,
      strings: { extracted: 0, truncated: false, path_like_strings: 0, path_patterns: [] }
    };
  }
  const payload = buffer.subarray(header.headerBytes);
  const extracted = extractPrintableStrings(payload, {
    maxStrings: limits.maxPycStrings,
    maxStringLength: limits.maxPycStringLength
  });
  const patterns = findPycPathPatterns(extracted.strings);
  return {
    status: "inspected",
    magic: header.magic,
    magic_hex: header.magicHex,
    python_version: header.version,
    header_bytes: header.headerBytes,
    invalidation_mode: header.invalidationMode,
    flags: header.flags,
    payload_bytes: header.payloadBytes,
    sha256,
    strings: {
      extracted: extracted.strings.length,
      truncated: extracted.truncated,
      path_like_strings: patterns.pathLikeStrings,
      path_patterns: patterns.matched.map((pattern) => pattern.key)
    }
  };
}

function inspectPycFile(absPath, relLabel, limits) {
  const record = {
    path: relLabel,
    bytes: 0,
    sha256: null,
    status: "uninspected",
    error: null,
    magic: null,
    magic_hex: null,
    python_version: null,
    header_bytes: null,
    invalidation_mode: null,
    flags: null,
    payload_bytes: 0,
    strings: { extracted: 0, truncated: false, path_like_strings: 0, path_patterns: [] }
  };
  let size;
  try {
    size = statSync(absPath).size;
    record.bytes = size;
  } catch {
    record.error = "file could not be stat'ed";
    return record;
  }
  if (size > limits.maxPycBytes) {
    record.error = `file exceeds maxPycBytes limit (${limits.maxPycBytes})`;
    return record;
  }
  let buffer;
  try {
    buffer = readFileSync(absPath);
  } catch {
    record.error = "file could not be read";
    return record;
  }
  if (buffer.length > limits.maxPycBytes) {
    record.bytes = buffer.length;
    record.error = `file exceeds maxPycBytes limit (${limits.maxPycBytes})`;
    return record;
  }
  record.bytes = buffer.length;
  const inspected = inspectPycBuffer(buffer, limits);
  Object.assign(record, inspected);
  return record;
}

function addPycFindings(record, findings, notes) {
  if (record.status === "uninspected") {
    notes.push(`bytecode file could not be audited: ${record.path} (${record.error})`);
    findings.push(
      makeFinding(
        "NREA-PY-009",
        "high",
        "Python bytecode file could not be audited",
        "audit-coverage",
        record.path,
        `Bytecode file was not audited: ${record.error}. The file is not claimed clean.`,
        "Re-run the audit with a supported CPython bytecode version and sufficient --max-pyc-bytes, or rebuild the release from a clean supported Python toolchain."
      )
    );
    return;
  }
  if (record.strings.path_patterns.length > 0) {
    const labels = PYC_PATH_PATTERNS.filter((pattern) =>
      record.strings.path_patterns.includes(pattern.key)
    )
      .map((pattern) => pattern.label)
      .join(", ");
    findings.push(
      makeFinding(
        "NREA-PY-011",
        "medium",
        "Build or source path exposed in compiled Python bytecode",
        "build-path-exposure",
        record.path,
        `Bounded printable-string scan of the .pyc payload found ${record.strings.path_like_strings} string(s) matching source-path pattern(s) (value redacted): ${labels}. Bytecode was not disassembled or decompiled.`,
        "Compile with a normalized relative source path (for example a relative py_compile dfile / build-container path) or rewrite source paths in your packaging pipeline. .pyc bytecode itself remains recoverable and is not secrecy."
      )
    );
  }
}

// ---------------------------------------------------------------------------
// Directory scanning
// ---------------------------------------------------------------------------

function scanReleaseDirectory(target, limits) {
  const files = {
    files_found: 0,
    files_scanned: 0,
    files_truncated: false,
    pycache_dirs: 0,
    pyc_files_found: 0,
    pyc_files_inspected: 0,
    pyc_files_uninspected: 0,
    pyc_files_truncated: false,
    pyc_bytes_inspected: 0,
    text: emptyTextStats()
  };
  const findings = [];
  const notes = [];
  const pyc = [];
  let pycProcessed = 0;
  let pycBudgetFindingAdded = false;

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
        if (dirent.name === "__pycache__") files.pycache_dirs += 1;
        if (depth + 1 <= limits.maxSearchDepth) walk(abs, rel, depth + 1);
      } else if (dirent.isFile()) {
        files.files_found += 1;
        const lowerName = dirent.name.toLowerCase();
        const isBytecode = lowerName.endsWith(".pyc") || lowerName.endsWith(".pyo");
        if (isBytecode) files.pyc_files_found += 1;
        if (files.files_scanned >= limits.maxDirFiles) {
          files.files_truncated = true;
          if (isBytecode) files.pyc_files_truncated = true;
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

        addPathFindings(entry, entry, size, findings);

        if (isBytecode) {
          if (pycProcessed >= limits.maxPycFiles) {
            files.pyc_files_truncated = true;
            if (!pycBudgetFindingAdded) {
              pycBudgetFindingAdded = true;
              findings.push(
                makeFinding(
                  "NREA-PY-009",
                  "high",
                  "Python bytecode file was not audited",
                  "audit-coverage",
                  entry,
                  `Bytecode file was not inspected because maxPycFiles limit (${limits.maxPycFiles}) was reached; additional bytecode files were skipped.`,
                  "Raise --max-pyc-files deliberately or remove stray bytecode artifacts, then re-run the audit."
                )
              );
            }
          } else {
            pycProcessed += 1;
            const record = inspectPycFile(abs, entry, limits);
            pyc.push(record);
            if (record.status === "inspected") {
              files.pyc_files_inspected += 1;
              files.pyc_bytes_inspected += record.bytes;
            } else {
              files.pyc_files_uninspected += 1;
            }
            addPycFindings(record, findings, notes);
          }
        }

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
              } else if (files.text.bytes_scanned + buffer.length > limits.maxTotalTextBytes) {
                files.text.skipped_byte_budget += 1;
              } else {
                files.text.files_scanned += 1;
                files.text.bytes_scanned += buffer.length;
                const text = buffer.toString("utf8");
                const contentMatches = scanTextContent(text);
                if (contentMatches.length > 0) findings.push(makeSecretFinding(entry, contentMatches));
                if (DEMO_MARKER_RE.test(text)) findings.push(makeDemoFinding(entry));
              }
            } catch {
              files.text.skipped_read_error += 1;
            }
          }
        }
      }
    }
  };

  walk(target, "", 0);

  if (files.files_truncated) {
    notes.push(
      `directory file limit reached: audited ${files.files_scanned} of ${files.files_found} files ` +
        `(--max-dir-files ${limits.maxDirFiles})`
    );
  }
  if (files.pyc_files_truncated && pycBudgetFindingAdded) {
    notes.push(
      `bytecode file limit reached: inspected ${files.pyc_files_inspected} of ${files.pyc_files_found} bytecode files ` +
        `(--max-pyc-files ${limits.maxPycFiles})`
    );
  }
  if (files.pycache_dirs > 0) {
    notes.push(
      `${files.pycache_dirs} __pycache__ director${files.pycache_dirs === 1 ? "y" : "ies"} observed`
    );
  }
  if (files.pyc_files_found === 0) {
    notes.push("no .pyc/.pyo bytecode files found under target");
  }
  const text = files.text;
  const skippedTotal =
    text.skipped_size_limit +
    text.skipped_file_budget +
    text.skipped_byte_budget +
    text.skipped_read_error;
  if (skippedTotal > 0) {
    notes.push(
      `text extraction bounds skipped ${skippedTotal} text-like file${skippedTotal === 1 ? "" : "s"} ` +
        `(size=${text.skipped_size_limit}, file_budget=${text.skipped_file_budget}, ` +
        `byte_budget=${text.skipped_byte_budget}, read_error=${text.skipped_read_error})`
    );
  }

  return { files, findings, notes, pyc };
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
    "maxDirFiles",
    "maxTextFiles",
    "maxTextBytes",
    "maxTotalTextBytes",
    "maxPycFiles",
    "maxPycBytes",
    "maxPycStrings",
    "maxPycStringLength"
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
    throw new Error("target must be a release directory or a .pyc file");
  }

  let targetKind;
  let files;
  let findings;
  let notes;
  let pyc;

  if (targetStat.isDirectory()) {
    targetKind = "release-directory";
    const result = scanReleaseDirectory(target, limits);
    files = result.files;
    findings = result.findings;
    notes = result.notes;
    pyc = result.pyc;
  } else {
    const lowerTarget = target.toLowerCase();
    if (!lowerTarget.endsWith(".pyc") && !lowerTarget.endsWith(".pyo")) {
      throw new Error("target must be a release directory or a .pyc file");
    }
    targetKind = "pyc-file";
    const label = normalizeEntry(path.basename(target));
    findings = [];
    notes = [];
    pyc = [];
    addPathFindings(label, label, targetStat.size, findings);
    const record = inspectPycFile(target, label, limits);
    pyc.push(record);
    if (record.status === "uninspected") {
      files = {
        files_found: 1,
        files_scanned: 1,
        files_truncated: false,
        pycache_dirs: 0,
        pyc_files_found: 1,
        pyc_files_inspected: 0,
        pyc_files_uninspected: 1,
        pyc_files_truncated: false,
        pyc_bytes_inspected: 0,
        text: emptyTextStats()
      };
    } else {
      files = {
        files_found: 1,
        files_scanned: 1,
        files_truncated: false,
        pycache_dirs: 0,
        pyc_files_found: 1,
        pyc_files_inspected: 1,
        pyc_files_uninspected: 0,
        pyc_files_truncated: false,
        pyc_bytes_inspected: record.bytes,
        text: emptyTextStats()
      };
    }
    addPycFindings(record, findings, notes);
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
    pyc,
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
    "--max-dir-files": ["maxDirFiles", false],
    "--max-search-depth": ["maxSearchDepth", true],
    "--max-text-files": ["maxTextFiles", false],
    "--max-text-bytes": ["maxTextBytes", false],
    "--max-total-text-bytes": ["maxTotalTextBytes", false],
    "--max-pyc-files": ["maxPycFiles", false],
    "--max-pyc-bytes": ["maxPycBytes", false],
    "--max-pyc-strings": ["maxPycStrings", false],
    "--max-pyc-string-length": ["maxPycStringLength", false]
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
    process.stderr.write(`scan-python: ${err.message}\n\n${USAGE}`);
    return 2;
  }
  if (opts.help) {
    process.stdout.write(USAGE);
    return 0;
  }
  if (!opts.target) {
    process.stderr.write(`scan-python: missing <release-dir|module.pyc>\n\n${USAGE}`);
    return 2;
  }
  if (opts.failOn !== "none" && !Object.prototype.hasOwnProperty.call(SEVERITY_RANK, opts.failOn)) {
    process.stderr.write(
      "scan-python: unknown --fail-on (expected: info, low, medium, high, critical, none)\n"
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
      `python-release-adapter (experimental): ${report.files.files_scanned} file(s), ` +
        `${report.files.pyc_files_inspected}/${report.files.pyc_files_found} bytecode file(s) inspected, ` +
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
        `python-release-adapter: ${failing} finding(s) at or above severity "${opts.failOn}"\n`
      );
      return 1;
    }
    return 0;
  } catch (err) {
    process.stderr.write(`python-release-adapter: ${err.message}\n`);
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
