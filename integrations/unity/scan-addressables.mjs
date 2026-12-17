#!/usr/bin/env node
// NREA optional Unity Addressables release-artifact scanner (experimental).
//
// EXPERIMENTAL:
// Validated against the synthetic JSON/text fixtures under
// fixtures/unity-demo/addressables/ and a real Unity 6000.7.0f1 Addressables
// 4.2.0 JSON-catalog build (including runtime ResourceManagerRuntimeData
// settings.json). Binary catalog data, AssetBundle contents and other
// Addressables versions are not validated. Catalog/settings fields are
// inspected heuristically as JSON; no base64/binary catalog payload is decoded
// or extracted.
//
// What it does:
// - Walks a release directory within strict entry/depth/file/byte bounds and
//   inspects catalog.json, settings.json, catalog.hash and link.xml when present.
// - Parses catalog.json/settings.json with a bounded strict JSON parser that
//   rejects duplicate object keys, invalid UTF-8, BOMs, trailing data, comments,
//   malformed numbers/escapes, deep nesting and oversized nodes/strings.
// - Reports local build/source paths (redacted), remote URL/load-path
//   configuration (sanitized, with URL credentials/query secrets redacted),
//   shipped source maps/dev configs/internal docs, and secret-like markers
//   (values never logged).
// - Fails closed (high finding, nonzero exit at the default threshold) on
//   malformed, oversized, truncated or unreadable inputs and on scan bounds.
// - Never executes, extracts, decompresses, decrypts, evaluates or rewrites
//   inspected artifacts. The only file it writes is the explicit --json report.
//
// Usage:
//   node integrations/unity/scan-addressables.mjs <release-dir|catalog.json> [options]
//
// Exit codes: 0 pass, 1 findings at/above threshold, 2 usage or IO error.

import { createHash } from "node:crypto";
import {
  closeSync,
  existsSync,
  fstatSync,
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

const ADAPTER_NAME = "nrea-unity-addressables-adapter";
const ADAPTER_VERSION = "0.1.0";
const DEFAULT_FAIL_ON = "high";

export const VALIDATION_SCOPE =
  "experimental; validated against synthetic fixtures and a real Unity 6000.7.0f1 Addressables 4.2.0 JSON-catalog build (including runtime ResourceManagerRuntimeData settings); binary catalogs, AssetBundle contents and other Addressables versions not validated";

export const DEFAULT_LIMITS = Object.freeze({
  maxAddressablesFiles: 16,
  maxSearchDepth: 8,
  maxEntriesVisited: 5000,
  maxFiles: 500,
  maxFileBytes: 4 * 1024 * 1024,
  maxTotalBytes: 8 * 1024 * 1024,
  maxTextBytes: 512 * 1024,
  maxTotalTextBytes: 2 * 1024 * 1024,
  maxJsonBytes: 2 * 1024 * 1024,
  maxJsonDepth: 64,
  maxJsonNodes: 100000,
  maxJsonStringLength: 256 * 1024,
  maxSamples: 32,
  maxDisplayLength: 200
});

const SEVERITY_RANK = Object.freeze({ info: 0, low: 1, medium: 2, high: 3, critical: 4 });

const ARTIFACT_NAMES = new Map([
  ["catalog.json", "catalog"],
  ["settings.json", "settings"],
  ["catalog.hash", "catalog_hash"],
  ["link.xml", "link_xml"]
]);

const CATALOG_KEYS = [
  "m_InternalIds",
  "m_ProviderIds",
  "m_ResourceTypes",
  "m_keyData",
  "m_bucketDataString",
  "m_entryDataString",
  "m_buildResultHash",
  "m_InternalIdPrefixes",
  "m_LocatorId",
  "m_InstanceProviderData",
  "m_SceneProviderData",
  "m_ResourceProviderData"
];

const SETTINGS_KEYS = [
  "m_ProfileSettings",
  "m_BuildSettings",
  "m_GroupAssets",
  "m_RemoteCatalogLoadPath",
  "m_RemoteCatalogBuildPath",
  "m_RemoteBuildPath",
  "m_RemoteLoadPath",
  "m_LocalBuildPath",
  "m_LocalLoadPath",
  "m_ContentStateBuildPath",
  "m_DefaultGroup",
  "m_ActiveProfileId"
];

// Addressables 4.x runtime settings (ResourceManagerRuntimeData) emitted as
// settings.json by a real Addressables content build. The legacy editor
// settings keys above remain supported for the synthetic fixtures and older
// editor-shaped settings files.
const RUNTIME_SETTINGS_REQUIRED_KEYS = [
  "m_buildTarget",
  "m_SettingsHash",
  "m_CatalogLocations",
  "m_LogResourceManagerExceptions",
  "m_ExtraInitializationData",
  "m_DisableCatalogUpdateOnStart",
  "m_IsLocalCatalogInBundle",
  "m_CertificateHandlerType",
  "m_AddressablesVersion",
  "m_maxConcurrentWebRequests",
  "m_CatalogRequestsTimeout"
];

const RUNTIME_SETTINGS_ALLOWED_KEYS = new Set([
  ...RUNTIME_SETTINGS_REQUIRED_KEYS,
  "m_CcdManagedData"
]);

const RUNTIME_CATALOG_LOCATION_KEYS = new Set([
  "m_Keys",
  "m_InternalId",
  "m_Provider",
  "m_Dependencies",
  "m_ResourceType",
  "SerializedData"
]);

const RUNTIME_INITIALIZATION_DATA_KEYS = new Set(["m_Id", "m_ObjectType", "m_Data"]);

const RUNTIME_CCD_KEYS = new Set([
  "EnvironmentId",
  "EnvironmentName",
  "BucketId",
  "Badge",
  "State"
]);

const RUNTIME_SETTINGS_VERSION_RE = /^4\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/;

const TEXT_EXTENSIONS = new Set([
  ".txt", ".md", ".json", ".xml", ".config", ".ini", ".yml", ".yaml", ".toml",
  ".properties", ".log", ".map", ".cs", ".js", ".mjs", ".cjs", ".ts", ".html",
  ".css", ".sh", ".ps1", ".bat", ".env"
]);

const CONFIG_EXTENSIONS = new Set([
  ".json", ".yaml", ".yml", ".ini", ".config", ".xml", ".properties", ".toml", ".txt", ".env"
]);

// Patterns are reported by label/severity only. Matched values are never echoed.
const SECRET_PATTERNS = [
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
    key: "provider-token",
    label: "provider API token pattern",
    severity: "high",
    re: /\b(?:fw_[A-Za-z0-9]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AIza[0-9A-Za-z_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|(?:sk|rk)_live_[A-Za-z0-9]{16,})\b/
  },
  {
    key: "jwt",
    label: "JWT-like token pattern",
    severity: "high",
    re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/
  },
  {
    key: "bearer",
    label: "Bearer token pattern",
    severity: "high",
    re: /\bBearer\s+[A-Za-z0-9._~+/-]{16,}\b/i
  }
];

const SECRET_KEY_RE =
  /^(?:apikey|clientsecret|secret|password|passwd|pwd|accesstoken|authtoken|refreshtoken|privatekey|credential|credentials|connectionstring|authorization)$/i;

const TEXT_SECRET_ASSIGNMENT_RE =
  /["']?(?:api[_-]?key|client[_-]?secret|secret|password|passwd|access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key|credential|credentials|connection[_-]?string)["']?\s*[:=]\s*["']([^"'\r\n]{8,})["']/gi;

const USAGE = `Usage: node scan-addressables.mjs <release-dir|artifact-file> [options]

Options:
  --json <file>                        Write the JSON report to this path
  --fail-on <level>                    info | low | medium | high | critical | none (default: ${DEFAULT_FAIL_ON})
  --max-addressables-files <n>         Maximum catalog/settings/hash/link.xml artifacts (default: ${DEFAULT_LIMITS.maxAddressablesFiles})
  --max-search-depth <n>               Directory recursion depth for discovery (default: ${DEFAULT_LIMITS.maxSearchDepth})
  --max-entries-visited <n>            Maximum directory entries visited (default: ${DEFAULT_LIMITS.maxEntriesVisited})
  --max-files <n>                      Maximum non-artifact release files audited (default: ${DEFAULT_LIMITS.maxFiles})
  --max-file-bytes <n>                 Maximum bytes read from any file (default: ${DEFAULT_LIMITS.maxFileBytes})
  --max-total-bytes <n>                Maximum total bytes read across the scan (default: ${DEFAULT_LIMITS.maxTotalBytes})
  --max-text-bytes <n>                 Maximum bytes read from a text file (default: ${DEFAULT_LIMITS.maxTextBytes})
  --max-total-text-bytes <n>           Maximum total text bytes scanned (default: ${DEFAULT_LIMITS.maxTotalTextBytes})
  --max-json-bytes <n>                 Maximum catalog/settings JSON bytes (default: ${DEFAULT_LIMITS.maxJsonBytes})
  --max-json-depth <n>                 Maximum strict JSON nesting depth (default: ${DEFAULT_LIMITS.maxJsonDepth})
  --max-json-nodes <n>                 Maximum strict JSON value nodes (default: ${DEFAULT_LIMITS.maxJsonNodes})
  --max-json-string-length <n>         Maximum decoded JSON string length (default: ${DEFAULT_LIMITS.maxJsonStringLength})
  --max-samples <n>                    Maximum samples listed per report section (default: ${DEFAULT_LIMITS.maxSamples})
  --max-display-length <n>             Maximum sanitized sample length (default: ${DEFAULT_LIMITS.maxDisplayLength})
  -h, --help                           Show this help

Experimental: validated against synthetic fixtures and a real Addressables 4.2.0 JSON-catalog build
(runtime settings included); binary catalogs, AssetBundle contents and other versions are not validated.
Exit codes: 0 pass, 1 findings at/above threshold, 2 usage or IO error.
`;

export class AddressablesFormatError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = "AddressablesFormatError";
    this.details = details;
  }
}

function toPosix(value) {
  return String(value).split(path.sep).join("/");
}

export function normalizeEntry(raw) {
  let value = String(raw).replace(/\\/g, "/");
  value = value.replace(/^[A-Za-z]:/, "").replace(/[\x00-\x1f\x7f]/g, "?");
  const segments = value
    .split("/")
    .filter((seg) => seg !== "" && seg !== "." && seg !== "..")
    .map((seg) => seg.replace(/:/g, "_"));
  return segments.length > 0 ? segments.join("/") : "unknown";
}

function truncateText(text, maxLength) {
  if (text.length <= maxLength) return text;
  if (maxLength <= 3) return text.slice(0, Math.max(0, maxLength));
  return `${text.slice(0, maxLength - 3)}...`;
}

function sanitizeText(raw, maxLength = 200) {
  const clean = String(raw)
    .replace(/[\x00-\x1f\x7f]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  return truncateText(clean, maxLength);
}

function validateLimits(limits) {
  const positive = [
    "maxAddressablesFiles",
    "maxEntriesVisited",
    "maxFiles",
    "maxFileBytes",
    "maxTotalBytes",
    "maxTextBytes",
    "maxTotalTextBytes",
    "maxJsonBytes",
    "maxJsonDepth",
    "maxJsonNodes",
    "maxJsonStringLength",
    "maxSamples",
    "maxDisplayLength"
  ];
  for (const key of positive) {
    if (!Number.isInteger(limits[key]) || limits[key] <= 0) {
      throw new Error(`limit ${key} must be a positive integer`);
    }
  }
  if (!Number.isInteger(limits.maxSearchDepth) || limits.maxSearchDepth < 0) {
    throw new Error("limit maxSearchDepth must be a non-negative integer");
  }
  const caps = {
    maxAddressablesFiles: 64,
    maxSearchDepth: 32,
    maxEntriesVisited: 1000000,
    maxFiles: 100000,
    maxFileBytes: 64 * 1024 * 1024,
    maxTotalBytes: 128 * 1024 * 1024,
    maxTextBytes: 16 * 1024 * 1024,
    maxTotalTextBytes: 64 * 1024 * 1024,
    maxJsonBytes: 16 * 1024 * 1024,
    maxJsonDepth: 256,
    maxJsonNodes: 1000000,
    maxJsonStringLength: 4 * 1024 * 1024,
    maxSamples: 256,
    maxDisplayLength: 1024
  };
  for (const [key, cap] of Object.entries(caps)) {
    if (limits[key] > cap) {
      throw new Error(`limit ${key} must be at most ${cap}`);
    }
  }
}

// ---------------------------------------------------------------------------
// Bounded strict JSON parser (duplicate keys, invalid UTF-8/BOM, depth/nodes/strings)
// ---------------------------------------------------------------------------

export function parseStrictJson(text, options = {}) {
  if (typeof text !== "string") {
    throw new AddressablesFormatError("JSON input must be a string", { reason: "malformed-json" });
  }
  const maxDepth = options.maxDepth ?? DEFAULT_LIMITS.maxJsonDepth;
  const maxNodes = options.maxNodes ?? DEFAULT_LIMITS.maxJsonNodes;
  const maxStringLength = options.maxStringLength ?? DEFAULT_LIMITS.maxJsonStringLength;
  for (const [name, value] of [
    ["maxDepth", maxDepth],
    ["maxNodes", maxNodes],
    ["maxStringLength", maxStringLength]
  ]) {
    if (!Number.isInteger(value) || value <= 0) {
      throw new Error(`${name} must be a positive integer`);
    }
  }

  const n = text.length;
  let pos = 0;
  let nodes = 0;

  const fail = (message, reason = "malformed-json") => {
    throw new AddressablesFormatError(`${message} at offset ${pos}`, { reason, offset: pos });
  };
  const countNode = () => {
    nodes += 1;
    if (nodes > maxNodes) {
      throw new AddressablesFormatError(`JSON node count exceeds maxJsonNodes ${maxNodes}`, {
        reason: "bounds-exceeded",
        offset: pos
      });
    }
  };
  const skipWs = () => {
    while (pos < n) {
      const code = text.charCodeAt(pos);
      if (code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d) pos += 1;
      else break;
    }
  };
  const parseString = () => {
    if (text[pos] !== '"') fail("expected string");
    pos += 1;
    let out = "";
    while (pos < n) {
      const code = text.charCodeAt(pos);
      if (code === 0x22) {
        pos += 1;
        return out;
      }
      if (code === 0x5c) {
        pos += 1;
        if (pos >= n) fail("unterminated escape sequence");
        const esc = text[pos];
        pos += 1;
        if (esc === '"' || esc === "\\" || esc === "/") out += esc;
        else if (esc === "b") out += "\b";
        else if (esc === "f") out += "\f";
        else if (esc === "n") out += "\n";
        else if (esc === "r") out += "\r";
        else if (esc === "t") out += "\t";
        else if (esc === "u") {
          const readHex4 = () => {
            if (pos + 4 > n) fail("incomplete unicode escape");
            const hex = text.slice(pos, pos + 4);
            if (!/^[0-9A-Fa-f]{4}$/.test(hex)) fail("invalid unicode escape");
            pos += 4;
            return Number.parseInt(hex, 16);
          };
          const first = readHex4();
          if (first >= 0xd800 && first <= 0xdbff) {
            if (text[pos] !== "\\" || text[pos + 1] !== "u") {
              fail("unpaired high surrogate in unicode escape");
            }
            pos += 2;
            const second = readHex4();
            if (second < 0xdc00 || second > 0xdfff) {
              fail("invalid low surrogate in unicode escape");
            }
            out += String.fromCharCode(first, second);
          } else if (first >= 0xdc00 && first <= 0xdfff) {
            fail("unpaired low surrogate in unicode escape");
          } else {
            out += String.fromCharCode(first);
          }
        } else {
          fail("invalid escape sequence");
        }
      } else if (code < 0x20) {
        fail("unescaped control character in string");
      } else {
        out += text[pos];
        pos += 1;
      }
      if (out.length > maxStringLength) {
        throw new AddressablesFormatError(
          `JSON string length exceeds maxJsonStringLength ${maxStringLength}`,
          { reason: "bounds-exceeded", offset: pos }
        );
      }
    }
    fail("unterminated string");
  };
  const parseNumber = () => {
    const re = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
    re.lastIndex = pos;
    const match = re.exec(text);
    if (!match || match.index !== pos || match[0].length === 0) fail("invalid number");
    pos += match[0].length;
    const value = Number(match[0]);
    if (!Number.isFinite(value)) fail("number is outside finite range");
    return value;
  };
  const parseValue = (depth) => {
    skipWs();
    if (pos >= n) fail("unexpected end of JSON input");
    const ch = text[pos];

    if (ch === "{") {
      countNode();
      if (depth + 1 > maxDepth) {
        throw new AddressablesFormatError(`JSON nesting depth exceeds maxJsonDepth ${maxDepth}`, {
          reason: "bounds-exceeded",
          offset: pos
        });
      }
      pos += 1;
      skipWs();
      const obj = Object.create(null);
      if (text[pos] === "}") {
        pos += 1;
        return obj;
      }
      const seen = new Set();
      for (;;) {
        skipWs();
        if (text[pos] !== '"') fail("expected object key string");
        const key = parseString();
        if (seen.has(key)) {
          throw new AddressablesFormatError(`duplicate object key at offset ${pos}`, {
            reason: "duplicate-key",
            offset: pos
          });
        }
        seen.add(key);
        skipWs();
        if (text[pos] !== ":") fail("expected ':' after object key");
        pos += 1;
        const value = parseValue(depth + 1);
        Object.defineProperty(obj, key, { value, enumerable: true, writable: true, configurable: true });
        skipWs();
        const sep = text[pos];
        if (sep === ",") {
          pos += 1;
          continue;
        }
        if (sep === "}") {
          pos += 1;
          return obj;
        }
        fail("expected ',' or '}' in object");
      }
    }

    if (ch === "[") {
      countNode();
      if (depth + 1 > maxDepth) {
        throw new AddressablesFormatError(`JSON nesting depth exceeds maxJsonDepth ${maxDepth}`, {
          reason: "bounds-exceeded",
          offset: pos
        });
      }
      pos += 1;
      skipWs();
      const arr = [];
      if (text[pos] === "]") {
        pos += 1;
        return arr;
      }
      for (;;) {
        arr.push(parseValue(depth + 1));
        skipWs();
        const sep = text[pos];
        if (sep === ",") {
          pos += 1;
          continue;
        }
        if (sep === "]") {
          pos += 1;
          return arr;
        }
        fail("expected ',' or ']' in array");
      }
    }

    if (ch === '"') {
      countNode();
      return parseString();
    }
    if (ch === "t") {
      countNode();
      if (text.slice(pos, pos + 4) !== "true") fail("invalid literal");
      pos += 4;
      return true;
    }
    if (ch === "f") {
      countNode();
      if (text.slice(pos, pos + 5) !== "false") fail("invalid literal");
      pos += 5;
      return false;
    }
    if (ch === "n") {
      countNode();
      if (text.slice(pos, pos + 4) !== "null") fail("invalid literal");
      pos += 4;
      return null;
    }
    if (ch === "-" || (ch >= "0" && ch <= "9")) {
      countNode();
      return parseNumber();
    }
    fail("unexpected character in JSON");
  };

  const value = parseValue(0);
  skipWs();
  if (pos !== n) fail("trailing data after JSON value");
  return value;
}

function decodeUtf8Strict(buffer, allowBom = false) {
  if (!allowBom && buffer.length >= 3 && buffer[0] === 0xef && buffer[1] === 0xbb && buffer[2] === 0xbf) {
    throw new AddressablesFormatError("UTF-8 byte-order mark is not allowed in strict JSON input", {
      reason: "malformed-encoding"
    });
  }
  if (
    buffer.length >= 2 &&
    ((buffer[0] === 0xff && buffer[1] === 0xfe) || (buffer[0] === 0xfe && buffer[1] === 0xff))
  ) {
    throw new AddressablesFormatError("UTF-16 byte-order mark is not supported", {
      reason: "malformed-encoding"
    });
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(buffer);
  } catch {
    throw new AddressablesFormatError("input is not valid UTF-8", { reason: "malformed-encoding" });
  }
}

function readBoundedFile(abs, maxBytes, budget, limits) {
  let st;
  try {
    st = statSync(abs);
  } catch {
    throw new AddressablesFormatError("file could not be stat'ed", { reason: "io-error" });
  }
  if (!st.isFile()) {
    throw new AddressablesFormatError("target is not a regular file", { reason: "io-error" });
  }
  if (st.size > maxBytes) {
    throw new AddressablesFormatError(
      `file size ${st.size} bytes exceeds limit ${maxBytes}; it was not opened or hashed`,
      { reason: "bounds-exceeded", bytes: st.size }
    );
  }
  if (budget.readBytes + st.size > limits.maxTotalBytes) {
    throw new AddressablesFormatError(
      `reading ${st.size} bytes would exceed maxTotalBytes ${limits.maxTotalBytes}; file was not read`,
      { reason: "bounds-exceeded", bytes: st.size }
    );
  }

  let fd = null;
  try {
    fd = openSync(abs, "r");
    const fst = fstatSync(fd);
    if (!fst.isFile()) {
      throw new AddressablesFormatError("target is not a regular file", { reason: "io-error" });
    }
    if (fst.size > maxBytes) {
      throw new AddressablesFormatError(
        `file size changed to ${fst.size} bytes and exceeds limit ${maxBytes}; it was not hashed`,
        { reason: "bounds-exceeded", bytes: fst.size }
      );
    }
    if (budget.readBytes + fst.size > limits.maxTotalBytes) {
      throw new AddressablesFormatError(
        `reading ${fst.size} bytes would exceed maxTotalBytes ${limits.maxTotalBytes}; file was not read`,
        { reason: "bounds-exceeded", bytes: fst.size }
      );
    }
    const buffer = Buffer.alloc(fst.size);
    let read = 0;
    while (read < fst.size) {
      const n = readSync(fd, buffer, read, fst.size - read, read);
      if (n <= 0) break;
      read += n;
    }
    if (read !== fst.size) {
      throw new AddressablesFormatError(`unexpected end of file (${read} of ${fst.size} bytes)`, {
        reason: "truncated",
        bytes: fst.size
      });
    }
    const extra = Buffer.alloc(1);
    if (readSync(fd, extra, 0, 1, fst.size) > 0) {
      throw new AddressablesFormatError("file changed size while being read; refusing to continue", {
        reason: "bounds-exceeded",
        bytes: fst.size
      });
    }
    budget.readBytes += read;
    return {
      buffer,
      bytes: fst.size,
      sha256: createHash("sha256").update(buffer).digest("hex")
    };
  } catch (err) {
    if (err instanceof AddressablesFormatError) throw err;
    throw new AddressablesFormatError("file could not be read", { reason: "io-error" });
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
// Classification and redaction helpers
// ---------------------------------------------------------------------------

function findDirectSecretPatterns(text) {
  const value = String(text);
  const matches = [];
  for (const pattern of SECRET_PATTERNS) {
    if (pattern.re.test(value)) matches.push(pattern);
  }
  return matches;
}

function isSecretKey(key) {
  const normalized = String(key).trim().toLowerCase().replace(/[^a-z0-9]/g, "");
  return normalized.length > 0 && normalized.length <= 64 && SECRET_KEY_RE.test(normalized);
}

function isPlaceholderSecretValue(value) {
  const text = String(value).trim();
  if (text.length < 8) return true;
  return /^(?:<[^>]*>|\$\{[^}]*\}|\{[^}]*\}|\[redacted[^\]]*\]|changeme|change-me|example|placeholder|none|null|true|false)$/i.test(
    text
  );
}

function isOpaqueTokenLike(value) {
  const text = String(value);
  if (text.length < 24 || text.length > 4096) return false;
  if (!/^[A-Za-z0-9._~+/-]+$/.test(text)) return false;
  return /[A-Za-z]/.test(text) && /[0-9]/.test(text);
}

export function localPathKind(raw) {
  const text = String(raw).trim();
  if (/^file:\/\//i.test(text)) return "file-uri";
  if (/^[A-Za-z]:[\\/]/.test(text)) return "windows-drive";
  if (/^\\\\[^\\/\s]+\\[^\\/\s]+/.test(text)) return "unc";
  if (
    /^\/(?:home|Users|root|tmp|var|etc|opt|mnt|Volumes|private|srv|builds|workspace|github|jenkins)\//.test(
      text
    )
  ) {
    return "posix-absolute";
  }
  return null;
}

export function redactLocalPath(raw, maxLength = DEFAULT_LIMITS.maxDisplayLength) {
  let value = String(raw).trim();
  if (value.length === 0) return "[redacted-local-path]";
  if (findDirectSecretPatterns(value).length > 0) return "[redacted-secret-like]";
  if (value.includes(";")) {
    return sanitizeText(
      value
        .split(";")
        .map((part) => (part.trim() ? redactLocalPath(part, maxLength) : part))
        .join(";"),
      maxLength
    );
  }
  if (/^file:\/\//i.test(value)) value = value.split(/[?#]/)[0];
  value = value.split(/[?#]/)[0];
  value = value.replace(/^\\\\\?\\/, "").replace(/^\/\/\?\/?/, "");

  if (/^file:\/\//i.test(value)) {
    const inner = value.replace(/^file:\/\//i, "").replace(/^\/+/, "");
    const target = /^[A-Za-z]:/.test(inner) ? inner : `/${inner}`;
    const innerRedacted = redactLocalPath(target, maxLength);
    return sanitizeText(
      `[redacted-file-uri]${innerRedacted.replace(/^\[redacted-[^\]]+\]/, "")}`,
      maxLength
    );
  }

  let prefix = "[redacted-local-path]";
  let rest = value;

  if (/^[A-Za-z]:[\\/]/.test(value)) {
    rest = value.replace(/^[A-Za-z]:/, "");
    const norm = rest.replace(/\\/g, "/").replace(/^\/+/, "");
    const home = /^(?:Users|Documents and Settings)\/[^/]+(?:\/|$)/i.exec(norm);
    if (home) {
      prefix = "[redacted-home]";
      rest = norm.slice(home[0].length);
    } else {
      prefix = "[redacted-local-drive]";
      rest = norm;
    }
  } else if (/^\\\\/.test(value) || /^\/\/[^/]/.test(value)) {
    const norm = value.replace(/\\/g, "/").replace(/^\/+/, "");
    const parts = norm.split("/");
    prefix = "[redacted-unc]";
    rest = parts.length > 2 ? parts.slice(2).join("/") : "";
  } else if (/^\/(?:home|Users)\/[^/]+(?:\/|$)/i.test(value)) {
    rest = value.replace(/^\/(?:home|Users)\/[^/]+/i, "");
    prefix = "[redacted-home]";
  } else if (/^\/root(?:\/|$)/i.test(value)) {
    rest = value.replace(/^\/root/i, "");
    prefix = "[redacted-home]";
  } else {
    const rooted = /^\/(tmp|var|etc|opt|mnt|Volumes|private|srv)(?:\/|$)/i.exec(value);
    const buildRoot = /^\/(?:builds|workspace|github|jenkins)(?:\/|$)/i.exec(value);
    if (rooted) {
      prefix = `[redacted-${rooted[1].toLowerCase()}]`;
      rest = value.slice(rooted[0].length);
    } else if (buildRoot) {
      prefix = "[redacted-local-posix]";
      rest = value.slice(buildRoot[0].length);
    }
  }

  rest = rest.replace(/\\/g, "/").replace(/^\/+/, "").replace(/\/{2,}/g, "/");
  const output = rest ? `${prefix}/${rest}` : prefix;
  return sanitizeText(output, maxLength);
}

function extractUrls(text) {
  const raw = String(text);
  const re = /(?:https?|wss?|ftp):\/\/[^\s"'<>\\]+/gi;
  const urls = [];
  let match;
  while ((match = re.exec(raw)) !== null) {
    const url = match[0].replace(/[),.;]+$/, "");
    if (url.length > 0) urls.push(url);
    if (re.lastIndex === match.index) re.lastIndex += 1;
  }
  return urls;
}

export function sanitizeUrl(raw, maxLength = DEFAULT_LIMITS.maxDisplayLength) {
  let parsed;
  try {
    parsed = new URL(String(raw));
  } catch {
    const text = String(raw);
    const credentialsPresent = /\/\/[^/@\s]+@/.test(text);
    const hasQueryValue = /[?&][^=&#\s]+=/.test(text);
    let display = text;
    if (credentialsPresent) display = display.replace(/\/\/[^/@\s]+@/, "//[redacted]@");
    // Malformed URLs fail closed: every query value is redacted.
    display = display.replace(/([?&][^=&#\s]+)=[^&#\s]*/g, "$1=[redacted]");
    if (display.includes("#")) display = `${display.slice(0, display.indexOf("#"))}#[redacted]`;
    return {
      url: sanitizeText(display, maxLength),
      scheme: null,
      host: null,
      path: null,
      valid: false,
      query_redacted: hasQueryValue,
      secret_like_query: hasQueryValue,
      secret_like_component: false,
      credentials_present: credentialsPresent,
      fragment_present: text.includes("#"),
      insecure_http: /^(?:http|ws|ftp):\/\//i.test(text)
    };
  }

  const scheme = parsed.protocol;
  const credentialsPresent = parsed.username !== "" || parsed.password !== "";
  const params = [];
  let queryRedacted = false;
  let secretLikeQuery = false;
  for (const [key, value] of parsed.searchParams) {
    const keySecret = /token|secret|key|signature|sig|password|passwd|auth|credential/i.test(key);
    const valueSecret =
      findDirectSecretPatterns(value).length > 0 || isOpaqueTokenLike(value);
    if (keySecret || valueSecret) {
      queryRedacted = true;
      secretLikeQuery = true;
      params.push(`${encodeURIComponent(key)}=[redacted]`);
    } else {
      params.push(`${encodeURIComponent(key)}=${encodeURIComponent(truncateText(value, 80))}`);
    }
  }

  const pathSecret =
    findDirectSecretPatterns(parsed.pathname).length > 0 ||
    parsed.pathname
      .split("/")
      .filter((segment) => segment.length > 0)
      .some((segment) => {
        if (isOpaqueTokenLike(segment)) return true;
        try {
          return isOpaqueTokenLike(decodeURIComponent(segment));
        } catch {
          return false;
        }
      });
  const pathText = pathSecret ? "/[redacted]" : truncateText(parsed.pathname, 200);
  let display = `${scheme}//${parsed.host}${pathText}`;
  if (params.length > 0) display += `?${params.join("&")}`;
  if (parsed.hash) display += "#[redacted]";

  return {
    url: sanitizeText(display, maxLength),
    scheme: scheme.replace(/:$/, ""),
    host: parsed.host,
    path: pathText,
    valid: true,
    query_redacted: queryRedacted,
    secret_like_query: secretLikeQuery,
    secret_like_component: pathSecret,
    credentials_present: credentialsPresent,
    fragment_present: parsed.hash !== "",
    insecure_http: scheme === "http:" || scheme === "ws:" || scheme === "ftp:"
  };
}

function sanitizeConfigValue(raw, maxLength) {
  const value = String(raw);
  if (findDirectSecretPatterns(value).length > 0) return "[redacted-secret-like]";
  if (
    /\b(?:api[_-]?key|client[_-]?secret|secret|password|passwd|access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key|credential|credentials|connection[_-]?string)\b\s*[:=]\s*\S{8,}/i.test(
      value
    )
  ) {
    return "[redacted-secret-like]";
  }
  TEXT_SECRET_ASSIGNMENT_RE.lastIndex = 0;
  if (TEXT_SECRET_ASSIGNMENT_RE.test(value)) return "[redacted-secret-like]";
  const urls = extractUrls(value);
  let display = value;
  const placeholders = [];
  for (let index = 0; index < urls.length; index += 1) {
    const token = `\u0000URL${index}\u0000`;
    display = display.split(urls[index]).join(token);
    placeholders.push(sanitizeUrl(urls[index], maxLength).url);
  }
  const pathPattern =
    /(?:file:\/\/[^\s;,'"<>]+|\\\\\?\\[A-Za-z]:[\\/][^\s;,'"<>]*|\\\\[^\\/\s]+\\[^\s;,'"<>]*|[A-Za-z]:[\\/][^\s;,'"<>]*|\/(?:home|Users|root|tmp|var|etc|opt|mnt|Volumes|private|srv|builds|workspace|github|jenkins)\/[^\s;,'"<>]*)/g;
  display = display.replace(pathPattern, (match) => redactLocalPath(match, maxLength));
  TEXT_SECRET_ASSIGNMENT_RE.lastIndex = 0;
  if (TEXT_SECRET_ASSIGNMENT_RE.test(display)) return "[redacted-secret-like]";
  for (let index = 0; index < placeholders.length; index += 1) {
    display = display.split(`\u0000URL${index}\u0000`).join(placeholders[index]);
  }
  if (urls.length === 0 && localPathKind(display)) return redactLocalPath(display, maxLength);
  return sanitizeText(display, maxLength);
}

function isPathConfigKey(key) {
  const normalized = String(key).trim().toLowerCase().replace(/[^a-z0-9]/g, "");
  return (
    normalized.length > 0 &&
    normalized.length <= 128 &&
    /(?:remote|loadpath|catalogpath|buildpath|contentstatebuildpath)/.test(normalized)
  );
}

function safeJsonKey(key) {
  const cleaned = String(key).replace(/[^A-Za-z0-9_.-]/g, "_");
  return cleaned.length > 64 ? `${cleaned.slice(0, 61)}...` : cleaned;
}

function isTextLikeEntry(entry) {
  const lower = String(entry).toLowerCase();
  const base = lower.split("/").pop();
  if (base === ".env" || base.startsWith(".env.") || base.endsWith(".env")) return true;
  const dot = base.lastIndexOf(".");
  if (dot < 0) return false;
  return TEXT_EXTENSIONS.has(base.slice(dot));
}

function isSourceMapEntry(entry) {
  return String(entry).toLowerCase().endsWith(".map");
}

function devConfigInfo(entry) {
  const lower = String(entry).toLowerCase();
  const base = lower.split("/").pop();
  const dot = base.lastIndexOf(".");
  const ext = dot >= 0 ? base.slice(dot) : "";
  if (base === ".env" || base.startsWith(".env.") || base.endsWith(".env")) {
    return { severity: "high", kind: "env" };
  }
  if (!CONFIG_EXTENSIONS.has(ext)) return null;
  if (
    base.endsWith(".development.json") ||
    base.endsWith(".dev.json") ||
    base.endsWith(".debug.json")
  ) {
    return { severity: "medium", kind: "dev-config" };
  }
  if (
    base === "dev.json" ||
    base === "development.json" ||
    base === "dev-config.json" ||
    base.startsWith("dev-config.") ||
    base.startsWith("dev.")
  ) {
    return { severity: "medium", kind: "dev-config" };
  }
  const segments = lower.split("/");
  const inConfigDir = segments.includes("config") || segments.includes("configs");
  if (inConfigDir && /(?:^|[._-])(?:dev|development|debug|local)(?:[._-]|$)/.test(base)) {
    return { severity: "medium", kind: "dev-config" };
  }
  return null;
}

function isInternalDocEntry(entry) {
  const lower = String(entry).toLowerCase();
  const base = lower.split("/").pop();
  if (!(base.endsWith(".md") || base.endsWith(".txt") || base.endsWith(".rst") || base.endsWith(".adoc"))) {
    return false;
  }
  if (
    ["dev-notes.md", "design-notes.md", "internal-notes.md", "readme.dev.md", "readme.internal.md", "todo.md"].includes(
      base
    )
  ) {
    return true;
  }
  if (base.endsWith("-internal.md") || base.endsWith(".internal.md") || base.startsWith("dev-notes.")) {
    return true;
  }
  return /(?:^|\/)docs?\/internal\//.test(lower) || /(?:^|\/)internal\//.test(lower);
}

function extractLocalPathsFromLine(line) {
  const patterns = [
    { re: /\bfile:\/\/\/?[^\s"'<>]+/gi, kind: "file-uri", group: 0 },
    { re: /\b[A-Za-z]:[\\/][^\s"'<>]+/g, kind: "windows-drive", group: 0 },
    {
      re: /(?:^|[\s"'=(])(\\\\[^\\/\s"'<>]+\\[^\\/\s"'<>]+(?:\\[^\s"'<>]*)?)/g,
      kind: "unc",
      group: 1
    },
    {
      re: /(?:^|[\s"'=(])(\/(?:home|Users|root|tmp|var|etc|opt|mnt|Volumes|private|srv|builds|workspace|github|jenkins)\/[^\s"'<>),;]+)/g,
      kind: "posix-absolute",
      group: 1
    }
  ];
  const found = [];
  for (const pattern of patterns) {
    pattern.re.lastIndex = 0;
    let match;
    while ((match = pattern.re.exec(line)) !== null) {
      const raw = match[pattern.group];
      if (!raw) continue;
      const offset = pattern.group === 1 ? match[0].indexOf(raw) : 0;
      const start = match.index + offset;
      found.push({ start, end: start + raw.length, raw, kind: pattern.kind });
      if (pattern.re.lastIndex === match.index) pattern.re.lastIndex += 1;
    }
  }
  found.sort((a, b) => a.start - b.start || b.end - a.end);
  const selected = [];
  let lastEnd = -1;
  for (const item of found) {
    if (item.start < lastEnd) continue;
    selected.push(item);
    lastEnd = item.end;
  }
  return selected;
}

// ---------------------------------------------------------------------------
// State collection and text scanning
// ---------------------------------------------------------------------------

function createScanState(limits) {
  return {
    maxSamples: limits.maxSamples,
    maxDisplayLength: limits.maxDisplayLength,
    local_paths: [],
    local_paths_total: 0,
    remote_urls: [],
    remote_urls_total: 0,
    load_path_config: [],
    load_path_config_total: 0,
    secret_like: [],
    secret_like_total: 0,
    sources: {
      local: new Map(),
      remote: new Map(),
      secret: new Map()
    }
  };
}

function getSourceStat(map, source, factory) {
  if (!map.has(source)) map.set(source, factory());
  return map.get(source);
}

function recordLocalPath(state, source, location, raw, kindOverride = null) {
  const kind = kindOverride || localPathKind(raw) || "local-path";
  const redacted_value = redactLocalPath(raw, state.maxDisplayLength);
  state.local_paths_total += 1;
  if (state.local_paths.length < state.maxSamples) {
    state.local_paths.push({ source, location, kind, redacted_value });
  }
  const stat = getSourceStat(state.sources.local, source, () => ({ count: 0, samples: [] }));
  stat.count += 1;
  if (stat.samples.length < 6) stat.samples.push({ location, kind, redacted_value });
}

function recordSecretLike(state, source, location, label, severity) {
  state.secret_like_total += 1;
  const sample = { source, location, label, severity, redacted: "[redacted-secret-like]" };
  if (state.secret_like.length < state.maxSamples) state.secret_like.push(sample);
  const stat = getSourceStat(state.sources.secret, source, () => ({
    count: 0,
    labels: new Set(),
    maxSeverity: "low",
    samples: []
  }));
  stat.count += 1;
  stat.labels.add(label);
  if (SEVERITY_RANK[severity] > SEVERITY_RANK[stat.maxSeverity]) stat.maxSeverity = severity;
  if (stat.samples.length < 8) stat.samples.push({ location, label, redacted: "[redacted-secret-like]" });
}

function recordRemoteUrl(state, source, location, raw) {
  const info = sanitizeUrl(raw, state.maxDisplayLength);
  state.remote_urls_total += 1;
  if (state.remote_urls.length < state.maxSamples) {
    state.remote_urls.push({ source, location, ...info });
  }
  const stat = getSourceStat(state.sources.remote, source, () => ({
    urlCount: 0,
    remoteConfigCount: 0,
    urls: [],
    configs: [],
    highReasons: new Set()
  }));
  stat.urlCount += 1;
  if (stat.urls.length < 6) {
    stat.urls.push({
      location,
      url: info.url,
      insecure_http: info.insecure_http,
      credentials_present: info.credentials_present,
      secret_like_query: info.secret_like_query,
      secret_like_component: info.secret_like_component,
      valid: info.valid
    });
  }
  if (info.insecure_http) stat.highReasons.add("insecure-http");
  if (info.credentials_present) {
    stat.highReasons.add("url-credentials");
    recordSecretLike(state, source, location, "URL userinfo credentials", "high");
  }
  if (info.secret_like_query || info.secret_like_component) {
    stat.highReasons.add("secret-like-url-component");
    recordSecretLike(state, source, location, "secret-like URL component", "high");
  }
}

function recordLoadPathConfig(state, source, location, key, rawValue) {
  const keyLabel = sanitizeText(String(key), 80);
  const urls = extractUrls(rawValue);
  const isUrl = urls.length > 0;
  const remote = /remote/i.test(keyLabel) || isUrl;
  const value = sanitizeConfigValue(rawValue, state.maxDisplayLength);
  state.load_path_config_total += 1;
  if (state.load_path_config.length < state.maxSamples) {
    state.load_path_config.push({ source, location, key: keyLabel, remote, is_url: isUrl, value });
  }
  if (remote) {
    const stat = getSourceStat(state.sources.remote, source, () => ({
      urlCount: 0,
      remoteConfigCount: 0,
      urls: [],
      configs: [],
      highReasons: new Set()
    }));
    stat.remoteConfigCount += 1;
    if (stat.configs.length < 6) {
      stat.configs.push({ location, key: keyLabel, remote, is_url: isUrl, value });
    }
  }
}

function scanLooseText(source, text, state, options = {}) {
  const scanPaths = options.scanPaths !== false;
  const lines = text.split(/\r\n|\n|\r/);
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    const lineNo = index + 1;
    const location = `line ${lineNo}`;
    for (const pattern of SECRET_PATTERNS) {
      if (pattern.re.test(line)) {
        recordSecretLike(state, source, location, pattern.label, pattern.severity);
      }
    }
    TEXT_SECRET_ASSIGNMENT_RE.lastIndex = 0;
    let match;
    while ((match = TEXT_SECRET_ASSIGNMENT_RE.exec(line)) !== null) {
      if (!isPlaceholderSecretValue(match[1])) {
        recordSecretLike(state, source, location, "secret-like key/value assignment", "high");
      }
      if (TEXT_SECRET_ASSIGNMENT_RE.lastIndex === match.index) TEXT_SECRET_ASSIGNMENT_RE.lastIndex += 1;
    }
    if (scanPaths) {
      for (const item of extractLocalPathsFromLine(line)) {
        recordLocalPath(state, source, location, item.raw, item.kind);
      }
    }
  }
}

function analyzeAddressablesJson(root, source, limits, state) {
  const counts = { strings: 0, objects: 0, arrays: 0, max_depth: 0 };
  const stack = [{ value: root, jsonPath: "$", depth: 0, parentKey: null }];

  while (stack.length > 0) {
    const item = stack.pop();
    const { value, jsonPath, depth, parentKey } = item;
    if (depth > counts.max_depth) counts.max_depth = depth;

    if (typeof value === "string") {
      counts.strings += 1;
      if (parentKey && isSecretKey(parentKey) && !isPlaceholderSecretValue(value)) {
        recordSecretLike(state, source, jsonPath, "secret-like key/value", "high");
        continue;
      }
      const urls = extractUrls(value);
      for (const url of urls) recordRemoteUrl(state, source, jsonPath, url);
      const pathKind = localPathKind(value);
      if (pathKind) recordLocalPath(state, source, jsonPath, value, pathKind);
      for (const pattern of findDirectSecretPatterns(value)) {
        recordSecretLike(state, source, jsonPath, pattern.label, pattern.severity);
      }
      if (parentKey && isPathConfigKey(parentKey)) {
        recordLoadPathConfig(state, source, jsonPath, parentKey, value);
      }
      continue;
    }

    if (Array.isArray(value)) {
      counts.arrays += 1;
      if (depth + 1 > limits.maxJsonDepth) continue;
      for (let index = value.length - 1; index >= 0; index -= 1) {
        stack.push({
          value: value[index],
          jsonPath: `${jsonPath}[${index}]`,
          depth: depth + 1,
          parentKey
        });
      }
      continue;
    }

    if (value && typeof value === "object") {
      counts.objects += 1;
      const hasId = Object.prototype.hasOwnProperty.call(value, "m_Id");
      const hasValue = Object.prototype.hasOwnProperty.call(value, "m_Value");
      if (
        hasId &&
        hasValue &&
        typeof value.m_Id === "string" &&
        typeof value.m_Value === "string" &&
        isPathConfigKey(value.m_Id)
      ) {
        recordLoadPathConfig(state, source, `${jsonPath}.m_Value`, value.m_Id, value.m_Value);
      }
      // Addressables 4.x runtime settings catalog locations
      // (ResourceLocationData): record the catalog load/internal id as a
      // load-path configuration entry. URLs/local paths are also handled by
      // the generic string inspection below.
      if (
        typeof value.m_InternalId === "string" &&
        Array.isArray(value.m_Keys) &&
        typeof value.m_Provider === "string" &&
        value.m_ResourceType &&
        typeof value.m_ResourceType === "object" &&
        !Array.isArray(value.m_ResourceType)
      ) {
        recordLoadPathConfig(
          state,
          source,
          `${jsonPath}.m_InternalId`,
          "CatalogLocation.InternalId",
          value.m_InternalId
        );
      }
      if (depth + 1 > limits.maxJsonDepth) continue;
      const keys = Object.keys(value);
      for (let index = keys.length - 1; index >= 0; index -= 1) {
        const key = keys[index];
        stack.push({
          value: value[key],
          jsonPath: `${jsonPath}.${safeJsonKey(key)}`,
          depth: depth + 1,
          parentKey: key
        });
      }
    }
  }
  return counts;
}

// ---------------------------------------------------------------------------
// Artifact and loose-file scanning
// ---------------------------------------------------------------------------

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

function emptyArtifactRecord(candidate) {
  return {
    path: candidate.label,
    kind: candidate.kind,
    bytes: 0,
    sha256: null,
    complete: false,
    limited_reasons: [],
    error: null,
    json: null,
    hash: null,
    xml: null
  };
}

function hasRecognizableKeys(obj, keys) {
  return keys.some((key) => Object.prototype.hasOwnProperty.call(obj, key));
}

function isJsonObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isStringArray(value) {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function isSerializedType(value) {
  if (!isJsonObject(value)) return false;
  const keys = Object.keys(value);
  return (
    keys.length === 2 &&
    keys.includes("m_AssemblyName") &&
    keys.includes("m_ClassName") &&
    typeof value.m_AssemblyName === "string" &&
    typeof value.m_ClassName === "string"
  );
}

function validateRuntimeCatalogLocation(item, index) {
  if (!isJsonObject(item)) {
    return `m_CatalogLocations[${index}] must be an object`;
  }
  for (const key of Object.keys(item)) {
    if (!RUNTIME_CATALOG_LOCATION_KEYS.has(key)) {
      return `m_CatalogLocations[${index}] has an unexpected field`;
    }
  }
  if (!isStringArray(item.m_Keys)) return `m_CatalogLocations[${index}].m_Keys must be an array of strings`;
  if (typeof item.m_InternalId !== "string") {
    return `m_CatalogLocations[${index}].m_InternalId must be a string`;
  }
  if (typeof item.m_Provider !== "string") {
    return `m_CatalogLocations[${index}].m_Provider must be a string`;
  }
  if (!isStringArray(item.m_Dependencies)) {
    return `m_CatalogLocations[${index}].m_Dependencies must be an array of strings`;
  }
  if (!isSerializedType(item.m_ResourceType)) {
    return `m_CatalogLocations[${index}].m_ResourceType must be a SerializedType object`;
  }
  if (Object.prototype.hasOwnProperty.call(item, "SerializedData")) {
    if (
      !Array.isArray(item.SerializedData) ||
      !item.SerializedData.every((byte) => Number.isInteger(byte) && byte >= 0 && byte <= 255)
    ) {
      return `m_CatalogLocations[${index}].SerializedData must be an array of byte values (0-255)`;
    }
  }
  return null;
}

function validateRuntimeInitializationData(item, index) {
  if (!isJsonObject(item)) return `m_ExtraInitializationData[${index}] must be an object`;
  for (const key of Object.keys(item)) {
    if (!RUNTIME_INITIALIZATION_DATA_KEYS.has(key)) {
      return `m_ExtraInitializationData[${index}] has an unexpected field`;
    }
  }
  if (typeof item.m_Id !== "string") return `m_ExtraInitializationData[${index}].m_Id must be a string`;
  if (!isSerializedType(item.m_ObjectType)) {
    return `m_ExtraInitializationData[${index}].m_ObjectType must be a SerializedType object`;
  }
  if (Object.prototype.hasOwnProperty.call(item, "m_Data") && typeof item.m_Data !== "string") {
    return `m_ExtraInitializationData[${index}].m_Data must be a string`;
  }
  return null;
}

function validateRuntimeCcdData(value) {
  if (!isJsonObject(value)) return "m_CcdManagedData must be an object";
  for (const key of Object.keys(value)) {
    if (!RUNTIME_CCD_KEYS.has(key)) return "m_CcdManagedData has an unexpected field";
  }
  for (const key of ["EnvironmentId", "EnvironmentName", "BucketId", "Badge"]) {
    if (Object.prototype.hasOwnProperty.call(value, key) && typeof value[key] !== "string") {
      return `m_CcdManagedData.${key} must be a string`;
    }
  }
  if (
    Object.prototype.hasOwnProperty.call(value, "State") &&
    (!Number.isInteger(value.State) || value.State < 0 || value.State > 2)
  ) {
    return "m_CcdManagedData.State must be an integer 0-2";
  }
  return null;
}

function validateRuntimeSettings(parsed) {
  for (const key of Object.keys(parsed)) {
    if (!RUNTIME_SETTINGS_ALLOWED_KEYS.has(key)) {
      return {
        error: "runtime settings contains unexpected top-level field(s); refusing to claim clean",
        reason: "unrecognized-shape"
      };
    }
  }
  for (const key of RUNTIME_SETTINGS_REQUIRED_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(parsed, key)) {
      return {
        error: `runtime settings is missing required field ${key}; refusing to claim clean`,
        reason: "unrecognized-shape"
      };
    }
  }
  if (
    typeof parsed.m_AddressablesVersion !== "string" ||
    !RUNTIME_SETTINGS_VERSION_RE.test(parsed.m_AddressablesVersion)
  ) {
    return {
      error:
        "runtime settings m_AddressablesVersion is not a supported Addressables 4.x version; refusing to claim clean",
      reason: "unsupported-settings-version"
    };
  }
  if (typeof parsed.m_buildTarget !== "string" || parsed.m_buildTarget.length === 0) {
    return {
      error: "runtime settings m_buildTarget must be a non-empty string",
      reason: "invalid-shape"
    };
  }
  if (typeof parsed.m_SettingsHash !== "string") {
    return { error: "runtime settings m_SettingsHash must be a string", reason: "invalid-shape" };
  }
  for (const key of [
    "m_LogResourceManagerExceptions",
    "m_DisableCatalogUpdateOnStart",
    "m_IsLocalCatalogInBundle"
  ]) {
    if (typeof parsed[key] !== "boolean") {
      return { error: `runtime settings ${key} must be a boolean`, reason: "invalid-shape" };
    }
  }
  if (
    !Number.isInteger(parsed.m_maxConcurrentWebRequests) ||
    parsed.m_maxConcurrentWebRequests < 1 ||
    parsed.m_maxConcurrentWebRequests > 1024
  ) {
    return {
      error: "runtime settings m_maxConcurrentWebRequests must be an integer 1-1024",
      reason: "invalid-shape"
    };
  }
  if (!Number.isInteger(parsed.m_CatalogRequestsTimeout) || parsed.m_CatalogRequestsTimeout < 0) {
    return {
      error: "runtime settings m_CatalogRequestsTimeout must be a non-negative integer",
      reason: "invalid-shape"
    };
  }
  if (!isSerializedType(parsed.m_CertificateHandlerType)) {
    return {
      error: "runtime settings m_CertificateHandlerType must be a SerializedType object",
      reason: "invalid-shape"
    };
  }
  if (!Array.isArray(parsed.m_CatalogLocations)) {
    return { error: "runtime settings m_CatalogLocations must be an array", reason: "invalid-shape" };
  }
  for (let index = 0; index < parsed.m_CatalogLocations.length; index += 1) {
    const error = validateRuntimeCatalogLocation(parsed.m_CatalogLocations[index], index);
    if (error) return { error, reason: "invalid-shape" };
  }
  if (!Array.isArray(parsed.m_ExtraInitializationData)) {
    return {
      error: "runtime settings m_ExtraInitializationData must be an array",
      reason: "invalid-shape"
    };
  }
  for (let index = 0; index < parsed.m_ExtraInitializationData.length; index += 1) {
    const error = validateRuntimeInitializationData(parsed.m_ExtraInitializationData[index], index);
    if (error) return { error, reason: "invalid-shape" };
  }
  if (Object.prototype.hasOwnProperty.call(parsed, "m_CcdManagedData")) {
    const error = validateRuntimeCcdData(parsed.m_CcdManagedData);
    if (error) return { error, reason: "invalid-shape" };
  }
  return {
    schema: "runtime",
    addressables_version: parsed.m_AddressablesVersion,
    build_target: parsed.m_buildTarget,
    catalog_location_count: parsed.m_CatalogLocations.length
  };
}

function classifySettingsSchema(parsed) {
  if (hasRecognizableKeys(parsed, SETTINGS_KEYS)) {
    return { ok: true, schema: "legacy-editor" };
  }
  if (hasRecognizableKeys(parsed, RUNTIME_SETTINGS_REQUIRED_KEYS)) {
    const result = validateRuntimeSettings(parsed);
    if (result.error) return { ok: false, ...result };
    return { ok: true, ...result };
  }
  return {
    ok: false,
    error: "settings.json lacks recognizable Addressables settings fields; refusing to claim clean",
    reason: "unrecognized-shape"
  };
}

function scanArtifact(candidate, limits, budget, state) {
  const record = emptyArtifactRecord(candidate);
  const findings = [];
  const notes = [];

  const fail = (message, reason = "malformed") => {
    record.error = message;
    record.complete = false;
    if (!record.limited_reasons.includes(reason)) record.limited_reasons.push(reason);
    notes.push(`artifact could not be audited (fail-closed): ${candidate.label} (${message})`);
    findings.push(
      makeFinding(
        "NREA-ADDR-008",
        "high",
        "Addressables input could not be audited (fail-closed)",
        "audit-coverage",
        candidate.label,
        `Artifact was not audited (fail-closed): ${message}. No clean or exposure claim is made for this artifact.`,
        "Audit an intact, bounded catalog.json/settings.json/catalog.hash/link.xml and re-run within the configured --max-* bounds. Malformed, duplicate-key, oversized or truncated input is reported as uninspected, never clean."
      )
    );
    return { artifact: record, findings, notes };
  };

  let st;
  try {
    st = statSync(candidate.abs);
  } catch {
    return fail("artifact could not be stat'ed", "io-error");
  }
  record.bytes = st.size;
  if (!st.isFile()) return fail("artifact is not a regular file", "io-error");

  if (candidate.kind === "catalog" || candidate.kind === "settings") {
    const limit = Math.min(limits.maxFileBytes, limits.maxJsonBytes);
    if (st.size > limit) {
      return fail(
        `JSON artifact size ${st.size} bytes exceeds limit ${limit}; it was not opened or hashed`,
        "bounds-exceeded"
      );
    }
    let read;
    try {
      read = readBoundedFile(candidate.abs, limit, budget, limits);
    } catch (err) {
      if (err instanceof AddressablesFormatError) {
        return fail(err.message, err.details?.reason || "read-error");
      }
      return fail("artifact could not be read", "read-error");
    }
    record.bytes = read.bytes;
    record.sha256 = read.sha256;

    let text;
    try {
      text = decodeUtf8Strict(read.buffer, false);
    } catch (err) {
      if (err instanceof AddressablesFormatError) {
        return fail(err.message, err.details?.reason || "malformed-encoding");
      }
      return fail("artifact could not be decoded", "malformed-encoding");
    }

    let parsed;
    try {
      parsed = parseStrictJson(text, {
        maxDepth: limits.maxJsonDepth,
        maxNodes: limits.maxJsonNodes,
        maxStringLength: limits.maxJsonStringLength
      });
    } catch (err) {
      if (err instanceof AddressablesFormatError) {
        return fail(`strict JSON parse failed (${err.details?.reason || "malformed-json"}): ${err.message}`, err.details?.reason || "malformed-json");
      }
      return fail("strict JSON parse failed", "malformed-json");
    }

    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return fail(`${candidate.kind} root must be a JSON object`, "invalid-shape");
    }
    if (candidate.kind === "catalog" && !hasRecognizableKeys(parsed, CATALOG_KEYS)) {
      return fail(
        "catalog.json lacks recognizable Addressables catalog fields; refusing to claim clean",
        "unrecognized-shape"
      );
    }
    let settingsSchema = null;
    if (candidate.kind === "settings") {
      settingsSchema = classifySettingsSchema(parsed);
      if (!settingsSchema.ok) return fail(settingsSchema.error, settingsSchema.reason);
    }

    const summary = analyzeAddressablesJson(parsed, candidate.label, limits, state);
    record.json = {
      root_type: "object",
      strings_inspected: summary.strings,
      objects_inspected: summary.objects,
      arrays_inspected: summary.arrays,
      max_depth: summary.max_depth,
      ...(settingsSchema ? { settings_schema: settingsSchema.schema } : {}),
      ...(settingsSchema?.schema === "runtime"
        ? {
            addressables_version: settingsSchema.addressables_version,
            build_target: settingsSchema.build_target,
            catalog_location_count: settingsSchema.catalog_location_count
          }
        : {})
    };
    if (settingsSchema?.schema === "runtime") {
      notes.push(
        `runtime settings schema validated (ResourceManagerRuntimeData, Addressables ${settingsSchema.addressables_version}, target ${settingsSchema.build_target}, ${settingsSchema.catalog_location_count} catalog location(s)); catalog location SerializedData byte arrays are validated but not decoded`
      );
    }
    record.complete = true;
    const schemaEvidence =
      settingsSchema?.schema === "runtime"
        ? ` Settings schema: runtime ResourceManagerRuntimeData (Addressables ${settingsSchema.addressables_version}, target ${settingsSchema.build_target}, ${settingsSchema.catalog_location_count} catalog location(s)); catalog location SerializedData byte arrays are validated but not decoded.`
        : settingsSchema?.schema === "legacy-editor"
          ? " Settings schema: legacy-editor shape."
          : "";
    findings.push(
      makeFinding(
        "NREA-ADDR-001",
        "info",
        "Unity Addressables artifact parsed (experimental)",
        "addressables-summary",
        candidate.label,
        `Strict JSON accepted for ${candidate.kind} artifact (${record.bytes} bytes, SHA-256 ${record.sha256}); root object; inspected ${summary.strings} string value(s), ${summary.objects} object(s) and ${summary.arrays} array(s) (max depth ${summary.max_depth}).${schemaEvidence} Experimental check; see validation_scope for measured coverage (binary catalogs and AssetBundle contents are not audited).`,
        "Informational only: use the reported local paths, remote configuration, shipped files and redacted markers to review release hygiene. Do not treat this experimental adapter as proof of a real Addressables build layout."
      )
    );
    return { artifact: record, findings, notes };
  }

  if (candidate.kind === "catalog_hash") {
    const limit = Math.min(limits.maxFileBytes, limits.maxTextBytes);
    if (st.size > limit) {
      return fail(
        `catalog.hash size ${st.size} bytes exceeds limit ${limit}; it was not opened or hashed`,
        "bounds-exceeded"
      );
    }
    let read;
    try {
      read = readBoundedFile(candidate.abs, limit, budget, limits);
    } catch (err) {
      if (err instanceof AddressablesFormatError) {
        return fail(err.message, err.details?.reason || "read-error");
      }
      return fail("catalog.hash could not be read", "read-error");
    }
    record.bytes = read.bytes;
    record.sha256 = read.sha256;
    let text;
    try {
      text = decodeUtf8Strict(read.buffer, false);
    } catch (err) {
      if (err instanceof AddressablesFormatError) {
        return fail(err.message, err.details?.reason || "malformed-encoding");
      }
      return fail("catalog.hash could not be decoded", "malformed-encoding");
    }
    const trimmed = text.trim();
    if (trimmed.length === 0) {
      return fail("catalog.hash is empty", "malformed-hash");
    }
    const hashLike = /^[A-Fa-f0-9]{16,128}$/.test(trimmed);
    if (!hashLike) {
      record.hash = { hash_like: false, value_preview: "[redacted-non-hash]", chars: trimmed.length };
      return fail("catalog.hash is malformed (expected 16-128 hexadecimal characters)", "malformed-hash");
    }
    record.hash = { hash_like: true, value_preview: trimmed, chars: trimmed.length };
    record.complete = true;
    findings.push(
      makeFinding(
        "NREA-ADDR-001",
        "info",
        "Unity Addressables catalog.hash inspected (experimental)",
        "addressables-summary",
        candidate.label,
        `catalog.hash inspected (${record.bytes} bytes, SHA-256 ${record.sha256}); contains ${trimmed.length} hexadecimal character(s) and looks hash-like. No hash comparison against a real Addressables build is performed by this experimental adapter.`,
        "Informational only: keep catalog.hash aligned with the shipped catalog and verify it in your release pipeline."
      )
    );
    return { artifact: record, findings, notes };
  }

  if (candidate.kind === "link_xml") {
    const limit = Math.min(limits.maxFileBytes, limits.maxTextBytes);
    if (st.size > limit) {
      return fail(
        `link.xml size ${st.size} bytes exceeds limit ${limit}; it was not opened or hashed`,
        "bounds-exceeded"
      );
    }
    let read;
    try {
      read = readBoundedFile(candidate.abs, limit, budget, limits);
    } catch (err) {
      if (err instanceof AddressablesFormatError) {
        return fail(err.message, err.details?.reason || "read-error");
      }
      return fail("link.xml could not be read", "read-error");
    }
    record.bytes = read.bytes;
    record.sha256 = read.sha256;
    let text;
    try {
      text = decodeUtf8Strict(read.buffer, true);
    } catch (err) {
      if (err instanceof AddressablesFormatError) {
        return fail(err.message, err.details?.reason || "malformed-encoding");
      }
      return fail("link.xml could not be decoded", "malformed-encoding");
    }
    const trimmed = text.trim();
    const looksLikeLinker =
      trimmed.startsWith("<") &&
      /<linker(?:\s|>|\/)/i.test(text) &&
      (/<\/linker>\s*$/i.test(trimmed) || /<linker\b[^>]*\/>\s*$/i.test(trimmed));
    if (!looksLikeLinker) {
      return fail("link.xml is malformed (expected a <linker> XML document)", "malformed-xml");
    }
    const xml = {
      root: "linker",
      doctype_present: /<!DOCTYPE/i.test(text),
      entity_declaration_present: /<!ENTITY/i.test(text),
      preserve_assembly_count: (text.match(/<assembly\b/gi) || []).length,
      preserve_type_count: (text.match(/<type\b/gi) || []).length
    };
    record.xml = xml;
    if (xml.doctype_present || xml.entity_declaration_present) {
      notes.push(
        `link.xml ${candidate.label}: DOCTYPE/ENTITY declaration(s) observed and not parsed or expanded`
      );
    }
    scanLooseText(candidate.label, text, state, { scanPaths: true });
    record.complete = true;
    findings.push(
      makeFinding(
        "NREA-ADDR-001",
        "info",
        "Unity Addressables link.xml inspected (experimental)",
        "addressables-summary",
        candidate.label,
        `link.xml inspected (${record.bytes} bytes, SHA-256 ${record.sha256}); linker root present, ${xml.preserve_assembly_count} assembly element(s), ${xml.preserve_type_count} type element(s), doctype_present=${xml.doctype_present}, entity_declaration_present=${xml.entity_declaration_present}. XML is not executed and entities are not expanded.`,
        "Informational only: link.xml is a Unity linker preservation file; review it as release metadata and do not rely on it for secrecy."
      )
    );
    return { artifact: record, findings, notes };
  }

  return fail("unknown artifact kind", "unsupported-artifact");
}

function scanOtherFile(candidate, limits, budget, textBudget, reasons, state) {
  const findings = [];
  const notes = [];
  let nonText = false;
  let size = 0;
  try {
    size = statSync(candidate.abs).size;
  } catch {
    reasons.add("unreadable-file");
    notes.push(`release file could not be stat'ed: ${candidate.label}`);
    return { findings, notes, nonText };
  }

  if (isSourceMapEntry(candidate.label)) {
    findings.push(
      makeFinding(
        "NREA-ADDR-004",
        "medium",
        "Source map shipped in Addressables release tree",
        "debug-symbol-exposure",
        candidate.label,
        `File matches source-map policy (*.map, ${size} bytes). Source maps can expose original source paths, names and structure to human and AI analysts.`,
        "Remove *.map files from the shipped release tree; archive them privately for debugging."
      )
    );
  }

  const devConfig = devConfigInfo(candidate.label);
  if (devConfig) {
    const isEnv = devConfig.kind === "env";
    findings.push(
      makeFinding(
        "NREA-ADDR-005",
        devConfig.severity,
        isEnv
          ? "Environment/configuration file (.env) shipped in Addressables release tree"
          : "Development configuration shipped in Addressables release tree",
        "config-exposure",
        candidate.label,
        `File matches ${isEnv ? ".env" : "dev-config"} policy (${size} bytes). Development configuration can expose internal endpoints, flags or credentials.`,
        "Remove .env and development/debug/local configuration files from the release; ship only production runtime configuration with no secrets."
      )
    );
  }

  if (isInternalDocEntry(candidate.label)) {
    findings.push(
      makeFinding(
        "NREA-ADDR-006",
        "medium",
        "Internal developer documentation shipped in Addressables release tree",
        "documentation-exposure",
        candidate.label,
        `File matches internal-documentation policy (${size} bytes). Internal notes can reveal business rules, build details or internal endpoints.`,
        "Keep internal notes in the private repository and exclude them from the shipped release tree."
      )
    );
  }

  if (!isTextLikeEntry(candidate.label)) {
    nonText = true;
    return { findings, notes, nonText };
  }

  if (size > limits.maxTextBytes) {
    reasons.add("max-text-bytes");
    notes.push(
      `text inspection skipped (${size} bytes exceeds maxTextBytes ${limits.maxTextBytes}): ${candidate.label}`
    );
    return { findings, notes, nonText };
  }
  if (size > limits.maxFileBytes) {
    reasons.add("max-file-bytes");
    notes.push(
      `text inspection skipped (${size} bytes exceeds maxFileBytes ${limits.maxFileBytes}): ${candidate.label}`
    );
    return { findings, notes, nonText };
  }
  if (budget.readBytes + size > limits.maxTotalBytes) {
    reasons.add("max-total-bytes");
    notes.push(
      `text inspection skipped (would exceed maxTotalBytes ${limits.maxTotalBytes}): ${candidate.label}`
    );
    return { findings, notes, nonText };
  }
  if (textBudget.bytes + size > limits.maxTotalTextBytes) {
    reasons.add("max-total-text-bytes");
    notes.push(
      `text inspection skipped (would exceed maxTotalTextBytes ${limits.maxTotalTextBytes}): ${candidate.label}`
    );
    return { findings, notes, nonText };
  }

  let read;
  try {
    read = readBoundedFile(candidate.abs, Math.min(limits.maxFileBytes, limits.maxTextBytes), budget, limits);
  } catch (err) {
    if (err instanceof AddressablesFormatError) {
      if (err.details?.reason === "bounds-exceeded") reasons.add("max-total-bytes");
      else reasons.add("unreadable-file");
      notes.push(`text inspection failed closed: ${candidate.label} (${err.message})`);
    } else {
      reasons.add("unreadable-file");
      notes.push(`text inspection failed closed: ${candidate.label}`);
    }
    return { findings, notes, nonText };
  }
  const nextTextBytes = textBudget.bytes + read.bytes;
  if (nextTextBytes > limits.maxTotalTextBytes) {
    reasons.add("max-total-text-bytes");
    notes.push(
      `text inspection skipped after read (would exceed maxTotalTextBytes ${limits.maxTotalTextBytes}): ${candidate.label}`
    );
    return { findings, notes, nonText };
  }
  textBudget.bytes = nextTextBytes;

  let text;
  try {
    text = decodeUtf8Strict(read.buffer, true);
  } catch (err) {
    reasons.add("malformed-text-encoding");
    notes.push(`text inspection failed closed (invalid encoding): ${candidate.label}`);
    return { findings, notes, nonText };
  }
  scanLooseText(candidate.label, text, state, { scanPaths: true });
  return { findings, notes, nonText };
}

// ---------------------------------------------------------------------------
// Discovery and report assembly
// ---------------------------------------------------------------------------

function discoverRelease(targetAbs, limits) {
  const artifacts = [];
  const others = [];
  const reasons = new Set();
  const budget = { visited: 0 };

  const walk = (dirAbs, relPrefix, depth) => {
    let entries;
    try {
      entries = readdirSync(dirAbs, { withFileTypes: true });
    } catch {
      reasons.add("unreadable-directory");
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name, "en"));
    for (const dirent of entries) {
      if (budget.visited >= limits.maxEntriesVisited) {
        reasons.add("max-entries-visited");
        return;
      }
      budget.visited += 1;
      if (dirent.isSymbolicLink()) continue;
      const abs = path.join(dirAbs, dirent.name);
      const rel = relPrefix ? `${relPrefix}/${dirent.name}` : dirent.name;
      const label = normalizeEntry(rel);

      if (dirent.isDirectory()) {
        if (dirent.name.toLowerCase() === ".git") continue;
        if (depth + 1 > limits.maxSearchDepth) {
          reasons.add("max-search-depth");
          continue;
        }
        walk(abs, rel, depth + 1);
        continue;
      }
      if (!dirent.isFile()) continue;

      const kind = ARTIFACT_NAMES.get(dirent.name.toLowerCase());
      if (kind) artifacts.push({ abs, label, kind });
      else others.push({ abs, label });
    }
  };

  walk(targetAbs, "", 0);
  artifacts.sort((a, b) => a.label.localeCompare(b.label, "en"));
  others.sort((a, b) => a.label.localeCompare(b.label, "en"));
  return {
    artifacts,
    others,
    reasons: [...reasons].sort(),
    entriesVisited: budget.visited
  };
}

function buildStateFindings(state) {
  const findings = [];

  for (const source of [...state.sources.local.keys()].sort((a, b) => a.localeCompare(b, "en"))) {
    const stat = state.sources.local.get(source);
    const sampleText = stat.samples
      .map((sample) => `${sample.location}=${sample.redacted_value}`)
      .join("; ");
    findings.push(
      makeFinding(
        "NREA-ADDR-002",
        "medium",
        "Local build or source path embedded in Addressables release artifact",
        "local-path-exposure",
        source,
        `${stat.count} local absolute path(s) detected in ${source}; redacted sample(s): ${sampleText}. Paths are redacted (drive/user/home prefixes removed) and raw values are not logged.`,
        "Rebuild Addressables content without machine-specific build/source paths; use runtime placeholders or relative paths and verify the catalog/settings in a clean build environment."
      )
    );
  }

  for (const source of [...state.sources.remote.keys()].sort((a, b) => a.localeCompare(b, "en"))) {
    const stat = state.sources.remote.get(source);
    if (stat.urlCount === 0 && stat.remoteConfigCount === 0) continue;
    const highRisk = stat.highReasons.size > 0;
    const parts = [];
    if (stat.urlCount > 0) {
      parts.push(
        `${stat.urlCount} remote URL(s) (sanitized): ${stat.urls
          .map((url) => `${url.location}=${url.url}`)
          .join("; ")}`
      );
    }
    if (stat.remoteConfigCount > 0) {
      parts.push(
        `${stat.remoteConfigCount} remote load/build-path config entr${
          stat.remoteConfigCount === 1 ? "y" : "ies"
        }: ${stat.configs
          .map((config) => `${config.location} (${config.key})=${config.value}`)
          .join("; ")}`
      );
    }
    if (highRisk) parts.push(`risk flags: ${[...stat.highReasons].sort().join(", ")}`);
    findings.push(
      makeFinding(
        "NREA-ADDR-003",
        highRisk ? "high" : "low",
        "Remote Addressables URL or load-path configuration embedded in release artifact",
        "remote-configuration",
        source,
        `Remote Addressables configuration observed: ${parts.join("; ")}. URL credentials, secret-like query/path components and fragments are redacted and never logged.`,
        "Review whether the release should expose this remote endpoint/load-path configuration; prefer HTTPS, avoid embedded credentials or secret-like query parameters, and keep authoritative content and secrets server-side."
      )
    );
  }

  for (const source of [...state.sources.secret.keys()].sort((a, b) => a.localeCompare(b, "en"))) {
    const stat = state.sources.secret.get(source);
    findings.push(
      makeFinding(
        "NREA-ADDR-007",
        stat.maxSeverity,
        "Secret-like marker embedded in shipped Addressables artifact or text (redacted)",
        "secret-exposure",
        source,
        `${stat.count} secret-like marker(s) detected and redacted (${[...stat.labels]
          .sort()
          .join(", ")}). Matched values are never logged; only redacted placeholders are reported.`,
        "Remove secrets from release artifacts and text files, rotate any exposed credentials immediately, and move authoritative logic and secrets to a server you control."
      )
    );
  }

  return findings;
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
    throw new Error("target must be a directory or an Addressables artifact file");
  }

  const rootLabel = normalizeEntry(path.basename(target));
  const notes = [];
  const reasons = new Set();
  let targetKind;
  let artifactsFound = [];
  let othersFound = [];
  let entriesVisited = 0;

  if (targetStat.isFile()) {
    targetKind = "artifact-file";
    const kind = ARTIFACT_NAMES.get(path.basename(target).toLowerCase());
    if (!kind) {
      throw new Error("target file must be catalog.json, settings.json, catalog.hash or link.xml");
    }
    artifactsFound = [{ abs: target, label: rootLabel, kind }];
    notes.push(
      "single artifact file target: other Addressables artifacts and release-tree files were not inspected"
    );
  } else {
    targetKind = "release-directory";
    const discovered = discoverRelease(target, limits);
    artifactsFound = discovered.artifacts;
    othersFound = discovered.others;
    entriesVisited = discovered.entriesVisited;
    for (const reason of discovered.reasons) reasons.add(reason);
  }

  const selectedArtifacts = artifactsFound.slice(0, limits.maxAddressablesFiles);
  const artifactsTruncated = artifactsFound.length > selectedArtifacts.length;
  if (artifactsTruncated) {
    reasons.add("max-addressables-files");
    notes.push(
      `artifact limit reached: scanned ${selectedArtifacts.length} of ${artifactsFound.length} Addressables artifacts (--max-addressables-files ${limits.maxAddressablesFiles})`
    );
  }
  const selectedOthers = othersFound.slice(0, limits.maxFiles);
  const othersTruncated = othersFound.length > selectedOthers.length;
  if (othersTruncated) {
    reasons.add("max-files");
    notes.push(
      `file limit reached: scanned ${selectedOthers.length} of ${othersFound.length} release files (--max-files ${limits.maxFiles})`
    );
  }
  if (reasons.has("max-entries-visited")) {
    notes.push(
      `directory entry limit reached: visited ${entriesVisited} entries (--max-entries-visited ${limits.maxEntriesVisited})`
    );
  }
  if (reasons.has("max-search-depth")) {
    notes.push(`directory search depth limit reached (--max-search-depth ${limits.maxSearchDepth})`);
  }
  if (reasons.has("unreadable-directory")) {
    notes.push("a directory could not be read; discovery is incomplete");
  }

  const state = createScanState(limits);
  const budget = { readBytes: 0 };
  const textBudget = { bytes: 0 };
  const artifacts = [];
  const findings = [];
  let nonTextFiles = 0;

  for (const candidate of selectedArtifacts) {
    const result = scanArtifact(candidate, limits, budget, state);
    artifacts.push(result.artifact);
    findings.push(...result.findings);
    notes.push(...result.notes);
  }

  for (const candidate of selectedOthers) {
    const result = scanOtherFile(candidate, limits, budget, textBudget, reasons, state);
    findings.push(...result.findings);
    notes.push(...result.notes);
    if (result.nonText) nonTextFiles += 1;
  }

  if (nonTextFiles > 0) {
    notes.push(
      `${nonTextFiles} non-text file(s) were not opened; only path-policy checks were applied to them`
    );
  }

  if (targetKind === "release-directory") {
    const hasCatalog = artifactsFound.some((item) => item.kind === "catalog");
    const hasSettings = artifactsFound.some((item) => item.kind === "settings");
    const hasHash = artifactsFound.some((item) => item.kind === "catalog_hash");
    const hasLinkXml = artifactsFound.some((item) => item.kind === "link_xml");
    if (!hasCatalog) {
      notes.push("no catalog.json found under target");
      findings.push(
        makeFinding(
          "NREA-ADDR-009",
          "low",
          "No Unity Addressables catalog.json found under target",
          "audit-coverage",
          rootLabel,
          "No catalog.json was found within the configured discovery bounds (fail-closed low). No claim is made that the target is a clean Unity Addressables release.",
          "Point the scanner at a directory containing the Addressables catalog.json (for example under aa/ or ServerData/) or at a single Addressables artifact file."
        )
      );
    } else {
      if (!hasSettings) {
        notes.push("settings.json not present under target; catalog inspected without Addressables settings");
      }
      if (!hasHash) notes.push("catalog.hash not present under target");
      if (!hasLinkXml) notes.push("link.xml not present under target");
    }
  }

  findings.push(...buildStateFindings(state));

  const truncatedReasons = [...reasons].sort();
  if (truncatedReasons.length > 0) {
    findings.push(
      makeFinding(
        "NREA-ADDR-008",
        "high",
        "Addressables release inspection incomplete (fail-closed bounds or IO)",
        "audit-coverage",
        rootLabel,
        `Release inspection was incomplete (fail-closed): ${truncatedReasons.join(", ")}. Entries visited: ${entriesVisited}; files audited: ${selectedArtifacts.length + selectedOthers.length} of ${artifactsFound.length + othersFound.length}. Missing findings do not mean the release is clean.`,
        "Re-run the audit on a narrower target or raise the relevant --max-* bounds deliberately; skipped or truncated content was not audited."
      )
    );
  }

  findings.sort(
    (a, b) => a.path.localeCompare(b.path, "en") || a.rule_id.localeCompare(b.rule_id, "en")
  );

  const filesFound = artifactsFound.length + othersFound.length;
  const filesScanned = selectedArtifacts.length + selectedOthers.length;
  const scanComplete = truncatedReasons.length === 0 && artifacts.every((artifact) => artifact.complete);

  return {
    schema_version: "1.0",
    tool: { name: ADAPTER_NAME, version: ADAPTER_VERSION },
    generated_utc: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
    experimental: true,
    validation_scope: VALIDATION_SCOPE,
    root_label: rootLabel,
    target_kind: targetKind,
    limits: { ...limits },
    entries_visited: entriesVisited,
    scan_complete: scanComplete,
    scan_truncated_reasons: truncatedReasons,
    files_found: filesFound,
    files_scanned: filesScanned,
    files_truncated: artifactsTruncated || othersTruncated,
    non_text_files_observed: nonTextFiles,
    artifacts_found: artifactsFound.length,
    artifacts_scanned: artifacts.length,
    artifacts_truncated: artifactsTruncated,
    artifacts,
    local_paths: state.local_paths,
    local_paths_total: state.local_paths_total,
    remote_urls: state.remote_urls,
    remote_urls_total: state.remote_urls_total,
    load_path_config: state.load_path_config,
    load_path_config_total: state.load_path_config_total,
    secret_like: state.secret_like,
    secret_like_total: state.secret_like_total,
    findings,
    summary: summarizeFindings(findings),
    notes
  };
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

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
    "--max-addressables-files": ["maxAddressablesFiles", false],
    "--max-search-depth": ["maxSearchDepth", true],
    "--max-entries-visited": ["maxEntriesVisited", false],
    "--max-files": ["maxFiles", false],
    "--max-file-bytes": ["maxFileBytes", false],
    "--max-total-bytes": ["maxTotalBytes", false],
    "--max-text-bytes": ["maxTextBytes", false],
    "--max-total-text-bytes": ["maxTotalTextBytes", false],
    "--max-json-bytes": ["maxJsonBytes", false],
    "--max-json-depth": ["maxJsonDepth", false],
    "--max-json-nodes": ["maxJsonNodes", false],
    "--max-json-string-length": ["maxJsonStringLength", false],
    "--max-samples": ["maxSamples", false],
    "--max-display-length": ["maxDisplayLength", false]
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
    process.stderr.write(`scan-addressables: ${err.message}\n\n${USAGE}`);
    return 2;
  }
  if (opts.help) {
    process.stdout.write(USAGE);
    return 0;
  }
  if (!opts.target) {
    process.stderr.write(`scan-addressables: missing <release-dir|artifact-file>\n\n${USAGE}`);
    return 2;
  }
  if (opts.failOn !== "none" && !Object.prototype.hasOwnProperty.call(SEVERITY_RANK, opts.failOn)) {
    process.stderr.write(
      "scan-addressables: unknown --fail-on (expected: info, low, medium, high, critical, none)\n"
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
      `unity-addressables-adapter (experimental): ${report.artifacts_scanned}/${report.artifacts_found} artifact(s), ` +
        `${report.files_scanned}/${report.files_found} file(s), ` +
        `${s.total} finding(s) [critical=${s.critical} high=${s.high} medium=${s.medium} low=${s.low} info=${s.info}]\n`
    );
    for (const artifact of report.artifacts) {
      const state = artifact.error
        ? `error: ${artifact.error}`
        : artifact.complete
          ? "inspected"
          : "partial";
      process.stdout.write(`  artifact ${artifact.path}: kind=${artifact.kind} ${state}\n`);
    }
    for (const finding of report.findings) {
      process.stdout.write(
        `  - [${finding.severity}] ${finding.rule_id} ${finding.path}: ${finding.title}\n`
      );
    }
    for (const note of report.notes) process.stdout.write(`  note: ${note}\n`);
    if (opts.json) process.stdout.write(`report: ${toPosix(opts.json)}\n`);

    const failing = countAtOrAbove(report.findings, opts.failOn);
    if (failing > 0) {
      process.stderr.write(
        `unity-addressables-adapter: ${failing} finding(s) at or above severity "${opts.failOn}"\n`
      );
      return 1;
    }
    return 0;
  } catch (err) {
    process.stderr.write(`unity-addressables-adapter: ${err.message}\n`);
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
