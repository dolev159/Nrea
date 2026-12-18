#!/usr/bin/env node
// NREA runtime/build-time artifact verifier for Node >= 20. No external dependencies.
//
// Verifies nrea-manifest.json (file presence, size, SHA-256, unexpected files) and,
// when present, nrea-manifest.sig.json (Ed25519 over the canonical manifest bytes,
// matching nrea-integrity canonical_manifest_bytes / nrea verify).
// The signature is only "trusted" when the caller supplies the expected public key.
//
// CLI:
//   node verify-manifest.mjs <artifact-dir> [--public-key <hex-or-json-file>]
//        [--require-signature] [--json]
//
// Exit codes: 0 ok, 1 verification failed, 2 usage/error.

import { createHash, createPublicKey, verify as cryptoVerify } from "node:crypto";
import {
  closeSync,
  existsSync,
  lstatSync,
  openSync,
  readFileSync,
  readSync,
  readdirSync,
  realpathSync,
  statSync
} from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath, pathToFileURL } from "node:url";

const MANIFEST_FILE = "nrea-manifest.json";
const SIGNATURE_FILE = "nrea-manifest.sig.json";
const METADATA_PREFIX = "nrea-";
// DER SubjectPublicKeyInfo prefix for a raw 32-byte Ed25519 public key.
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const HEX64 = /^[0-9a-f]{64}$/i;
const HEX128 = /^[0-9a-f]{128}$/i;
const SHA256_LOWER = /^[0-9a-f]{64}$/;
const MAX_JSON_DEPTH = 64;
const MAX_PATH_LENGTH = 4096;
const MAX_MANIFEST_BYTES = 16 * 1024 * 1024;
const MAX_SIGNATURE_BYTES = 64 * 1024;
const MAX_FILES = 100000;
const MAX_ISSUES = 10000;
const MAX_FILE_BYTES = 2 * 1024 * 1024 * 1024;
const MAX_TOTAL_BYTES = 16 * 1024 * 1024 * 1024;

const USAGE = `Usage: node verify-manifest.mjs <artifact-dir> [options]

Options:
  --public-key <hex-or-json-file>   Trusted Ed25519 public key (64-char hex or JSON file with "public_key")
  --require-signature               Require a valid signature and trusted --public-key
  --json                            Print the verification report as JSON
  -h, --help                        Show this help

For publisher verification, use --require-signature with an independently
trusted --public-key. Prefix paths starting with a dash with ./ (e.g. ./-key.json).

Exit codes: 0 ok, 1 verification failed, 2 usage or IO error.
`;

export function isMetadataFile(relPath) {
  return !relPath.includes("/") && relPath.startsWith(METADATA_PREFIX);
}

function sha256Hex(data) {
  return createHash("sha256").update(data).digest("hex");
}

export function hashFileBounded(abs, maxBytes) {
  const st = lstatSync(abs);
  if (st.isSymbolicLink()) throw new Error("refusing symlink");
  if (!st.isFile()) throw new Error("not a regular file");
  if (st.size > maxBytes) throw new Error(`file exceeds ${maxBytes}-byte bound`);
  const fd = openSync(abs, "r");
  try {
    const hash = createHash("sha256");
    const buf = Buffer.allocUnsafe(1024 * 1024);
    let total = 0;
    for (;;) {
      const n = readSync(fd, buf, 0, buf.length, null);
      if (n === 0) break;
      total += n;
      if (total > maxBytes) throw new Error(`file exceeds ${maxBytes}-byte bound`);
      hash.update(buf.subarray(0, n));
    }
    return { size: total, sha256: hash.digest("hex") };
  } finally {
    closeSync(fd);
  }
}

class JsonNumber {
  constructor(raw) {
    this.raw = raw;
  }
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value) && !(value instanceof JsonNumber);
}

function decodeUtf8Strict(bytes) {
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new Error("invalid UTF-8");
  }
  if (text.charCodeAt(0) === 0xfeff) {
    throw new Error("unexpected UTF-8 BOM");
  }
  return text;
}

/**
 * Minimal strict, bounded JSON parser. Rejects duplicate object keys, trailing data,
 * unpaired surrogates and excessive nesting (matching serde_json for NREA manifests).
 * Numbers are returned as JsonNumber so integer fields can be validated exactly.
 */
function parseJsonStrict(bytes) {
  const text = decodeUtf8Strict(bytes);
  let pos = 0;
  let depth = 0;
  const fail = (message) => {
    throw new Error(message);
  };
  const isDigit = (ch) => ch >= "0" && ch <= "9";

  function skipWs() {
    while (pos < text.length) {
      const ch = text[pos];
      if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r") pos += 1;
      else break;
    }
  }

  function parseString() {
    pos += 1; // opening quote
    let out = "";
    while (true) {
      if (pos >= text.length) fail("unterminated string");
      const ch = text[pos];
      pos += 1;
      if (ch === '"') return out;
      const code = ch.charCodeAt(0);
      if (code < 0x20) fail("unescaped control character in string");
      if (ch !== "\\") {
        out += ch;
        continue;
      }
      if (pos >= text.length) fail("unterminated escape sequence");
      const esc = text[pos];
      pos += 1;
      switch (esc) {
        case '"':
          out += '"';
          break;
        case "\\":
          out += "\\";
          break;
        case "/":
          out += "/";
          break;
        case "b":
          out += "\b";
          break;
        case "f":
          out += "\f";
          break;
        case "n":
          out += "\n";
          break;
        case "r":
          out += "\r";
          break;
        case "t":
          out += "\t";
          break;
        case "u": {
          if (pos + 4 > text.length) fail("truncated unicode escape");
          const hex = text.slice(pos, pos + 4);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) fail("invalid unicode escape");
          pos += 4;
          const unit = Number.parseInt(hex, 16);
          if (unit >= 0xd800 && unit <= 0xdbff) {
            if (text[pos] === "\\" && text[pos + 1] === "u") {
              if (pos + 6 > text.length) fail("truncated unicode escape");
              const hex2 = text.slice(pos + 2, pos + 6);
              if (!/^[0-9a-fA-F]{4}$/.test(hex2)) fail("invalid unicode escape");
              const low = Number.parseInt(hex2, 16);
              if (!(low >= 0xdc00 && low <= 0xdfff)) fail("invalid surrogate pair in string");
              pos += 6;
              out += String.fromCharCode(unit, low);
            } else {
              fail("unpaired surrogate in string");
            }
          } else if (unit >= 0xdc00 && unit <= 0xdfff) {
            fail("unpaired surrogate in string");
          } else {
            out += String.fromCharCode(unit);
          }
          break;
        }
        default:
          fail("invalid escape sequence in string");
      }
    }
  }

  function parseNumber() {
    const start = pos;
    if (text[pos] === "-") {
      pos += 1;
      if (pos >= text.length) fail("invalid number");
    }
    if (text[pos] === "0") {
      pos += 1;
    } else if (text[pos] >= "1" && text[pos] <= "9") {
      pos += 1;
      while (pos < text.length && isDigit(text[pos])) pos += 1;
    } else {
      fail("invalid number");
    }
    if (pos < text.length && text[pos] === ".") {
      pos += 1;
      if (pos >= text.length || !isDigit(text[pos])) fail("invalid number fraction");
      while (pos < text.length && isDigit(text[pos])) pos += 1;
    }
    if (pos < text.length && (text[pos] === "e" || text[pos] === "E")) {
      pos += 1;
      if (pos < text.length && (text[pos] === "+" || text[pos] === "-")) pos += 1;
      if (pos >= text.length || !isDigit(text[pos])) fail("invalid number exponent");
      while (pos < text.length && isDigit(text[pos])) pos += 1;
    }
    return new JsonNumber(text.slice(start, pos));
  }

  function parseObject() {
    depth += 1;
    if (depth > MAX_JSON_DEPTH) fail("JSON nesting too deep");
    pos += 1; // '{'
    const obj = Object.create(null);
    skipWs();
    if (text[pos] === "}") {
      pos += 1;
      depth -= 1;
      return obj;
    }
    while (true) {
      skipWs();
      if (text[pos] !== '"') fail("expected object key string");
      const key = parseString();
      if (Object.prototype.hasOwnProperty.call(obj, key)) fail("duplicate object key");
      skipWs();
      if (text[pos] !== ":") fail("expected ':' after object key");
      pos += 1;
      skipWs();
      obj[key] = parseValue();
      skipWs();
      if (pos >= text.length) fail("unterminated object");
      const ch = text[pos];
      if (ch === ",") {
        pos += 1;
        continue;
      }
      if (ch === "}") {
        pos += 1;
        depth -= 1;
        return obj;
      }
      fail("expected ',' or '}' in object");
    }
  }

  function parseArray() {
    depth += 1;
    if (depth > MAX_JSON_DEPTH) fail("JSON nesting too deep");
    pos += 1; // '['
    const arr = [];
    skipWs();
    if (text[pos] === "]") {
      pos += 1;
      depth -= 1;
      return arr;
    }
    while (true) {
      skipWs();
      arr.push(parseValue());
      skipWs();
      if (pos >= text.length) fail("unterminated array");
      const ch = text[pos];
      if (ch === ",") {
        pos += 1;
        continue;
      }
      if (ch === "]") {
        pos += 1;
        depth -= 1;
        return arr;
      }
      fail("expected ',' or ']' in array");
    }
  }

  function parseValue() {
    if (pos >= text.length) fail("unexpected end of JSON");
    const ch = text[pos];
    if (ch === "{") return parseObject();
    if (ch === "[") return parseArray();
    if (ch === '"') return parseString();
    if (ch === "t") {
      if (!text.startsWith("true", pos)) fail("invalid JSON literal");
      pos += 4;
      return true;
    }
    if (ch === "f") {
      if (!text.startsWith("false", pos)) fail("invalid JSON literal");
      pos += 5;
      return false;
    }
    if (ch === "n") {
      if (!text.startsWith("null", pos)) fail("invalid JSON literal");
      pos += 4;
      return null;
    }
    if (ch === "-" || isDigit(ch)) return parseNumber();
    fail("unexpected character in JSON");
  }

  skipWs();
  if (pos >= text.length) fail("empty JSON document");
  const value = parseValue();
  skipWs();
  if (pos !== text.length) fail("trailing data after JSON value");
  return value;
}

function requireString(obj, key) {
  const value = obj[key];
  if (typeof value !== "string") {
    throw new Error(`missing or non-string field: ${key}`);
  }
  return value;
}

function requireNonNegativeSafeInt(obj, key) {
  const value = obj[key];
  if (!(value instanceof JsonNumber)) {
    throw new Error(`missing or non-integer field: ${key}`);
  }
  if (!/^(0|[1-9][0-9]*)$/.test(value.raw)) {
    throw new Error(`field is not a non-negative integer: ${key}`);
  }
  const number = Number(value.raw);
  if (!Number.isSafeInteger(number)) {
    throw new Error(`integer field out of range: ${key}`);
  }
  return number;
}

function isWindowsReservedName(segment) {
  const base = segment.split(".")[0].replace(/ +$/, "").toUpperCase();
  return /^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$/.test(base);
}

function isSafeManifestPath(p) {
  if (typeof p !== "string" || p.length === 0 || p.length > MAX_PATH_LENGTH) return false;
  if (p.includes("\\") || p.includes("\0") || p.includes(":")) return false;
  if (p.startsWith("/")) return false;
  for (let i = 0; i < p.length; i += 1) {
    const code = p.charCodeAt(i);
    if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) return false;
  }
  const parts = p.split("/");
  if (parts.some((seg) => seg === "" || seg === "." || seg === "..")) return false;
  if (parts.some((seg) => seg.endsWith(".") || seg.endsWith(" "))) return false;
  if (parts.some(isWindowsReservedName)) return false;
  return true;
}

function compareUtf8(a, b) {
  return Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

function jsonQuote(value) {
  let out = '"';
  for (let i = 0; i < value.length; i += 1) {
    const ch = value[i];
    const code = value.charCodeAt(i);
    if (ch === '"') {
      out += '\\"';
    } else if (ch === "\\") {
      out += "\\\\";
    } else if (ch === "\b") {
      out += "\\b";
    } else if (ch === "\f") {
      out += "\\f";
    } else if (ch === "\n") {
      out += "\\n";
    } else if (ch === "\r") {
      out += "\\r";
    } else if (ch === "\t") {
      out += "\\t";
    } else if (code < 0x20) {
      out += `\\u${code.toString(16).padStart(4, "0")}`;
    } else if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) throw new Error("unpaired surrogate in string");
      out += ch + value[i + 1];
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw new Error("unpaired surrogate in string");
    } else {
      out += ch;
    }
  }
  return `${out}"`;
}

/**
 * Canonical manifest bytes matching nrea-integrity canonical_manifest_bytes:
 * serde_json::to_string_pretty of the Manifest struct with files sorted by path
 * (UTF-8 byte order), file_count and total_bytes recomputed, fixed field order,
 * two-space indentation and a trailing newline.
 */
export function canonicalManifestBytes(manifest) {
  if (!manifest || !Array.isArray(manifest.files)) {
    throw new Error("manifest files must be an array");
  }
  const sorted = manifest.files
    .map((rec) => ({ path: rec.path, size: rec.size, sha256: rec.sha256 }))
    .sort((a, b) => compareUtf8(a.path, b.path));
  let totalBytes = 0n;
  for (const rec of sorted) {
    if (!Number.isSafeInteger(rec.size) || rec.size < 0) {
      throw new Error("manifest entry size must be a non-negative safe integer");
    }
    totalBytes += BigInt(rec.size);
  }
  const lines = [
    "{",
    '  "schema_version": "1.0",',
    '  "algorithm": "sha256",',
    `  "file_count": ${sorted.length},`,
    `  "total_bytes": ${totalBytes.toString()},`
  ];
  if (sorted.length === 0) {
    lines.push('  "files": []');
  } else {
    lines.push('  "files": [');
    sorted.forEach((rec, index) => {
      lines.push("    {");
      lines.push(`      "path": ${jsonQuote(rec.path)},`);
      lines.push(`      "size": ${rec.size},`);
      lines.push(`      "sha256": ${jsonQuote(rec.sha256)}`);
      lines.push(`    }${index + 1 < sorted.length ? "," : ""}`);
    });
    lines.push("  ]");
  }
  lines.push("}");
  return Buffer.from(`${lines.join("\n")}\n`, "utf8");
}

function parseManifest(manifestBytes, issues) {
  const before = issues.length;
  let parsed;
  try {
    parsed = parseJsonStrict(manifestBytes);
  } catch (e) {
    issues.push(makeIssue("manifest_invalid", MANIFEST_FILE, `cannot parse manifest: ${e.message}`));
    return null;
  }
  if (!isPlainObject(parsed)) {
    issues.push(makeIssue("manifest_invalid", MANIFEST_FILE, "manifest must be a JSON object"));
    return null;
  }
  let schema;
  let algorithm;
  let fileCount;
  let totalBytes;
  try {
    schema = requireString(parsed, "schema_version");
    algorithm = requireString(parsed, "algorithm");
    fileCount = requireNonNegativeSafeInt(parsed, "file_count");
    totalBytes = requireNonNegativeSafeInt(parsed, "total_bytes");
  } catch (e) {
    issues.push(makeIssue("manifest_invalid", MANIFEST_FILE, e.message));
    return null;
  }
  if (schema !== "1.0") {
    issues.push(
      makeIssue("manifest_invalid", MANIFEST_FILE, `unsupported manifest schema_version ${JSON.stringify(schema)}`)
    );
  }
  if (algorithm !== "sha256") {
    issues.push(
      makeIssue("manifest_invalid", MANIFEST_FILE, `unsupported manifest algorithm ${JSON.stringify(algorithm)}`)
    );
  }
  const filesRaw = parsed.files;
  if (!Array.isArray(filesRaw)) {
    issues.push(makeIssue("manifest_invalid", MANIFEST_FILE, "manifest files must be an array"));
    return null;
  }
  if (filesRaw.length > MAX_FILES) {
    issues.push(
      makeIssue("manifest_invalid", MANIFEST_FILE, `manifest lists more than ${MAX_FILES} files`)
    );
    return null;
  }
  const seen = new Set();
  const files = [];
  for (let i = 0; i < filesRaw.length; i += 1) {
    const rec = filesRaw[i];
    if (!isPlainObject(rec)) {
      issues.push(makeIssue("manifest_invalid", MANIFEST_FILE, `files[${i}] is not an object`));
      continue;
    }
    if (!isSafeManifestPath(rec.path)) {
      issues.push(
        makeIssue("manifest_invalid", MANIFEST_FILE, `files[${i}] has an unsafe or invalid path: ${JSON.stringify(rec.path)}`)
      );
      continue;
    }
    let size;
    try {
      size = requireNonNegativeSafeInt(rec, "size");
    } catch {
      issues.push(makeIssue("manifest_invalid", MANIFEST_FILE, `files[${i}] (${rec.path}) has an invalid size`));
      continue;
    }
    if (typeof rec.sha256 !== "string" || !SHA256_LOWER.test(rec.sha256)) {
      issues.push(makeIssue("manifest_invalid", MANIFEST_FILE, `files[${i}] (${rec.path}) has an invalid sha256`));
      continue;
    }
    if (seen.has(rec.path)) {
      issues.push(makeIssue("manifest_invalid", MANIFEST_FILE, `duplicate manifest entry for ${rec.path}`));
      continue;
    }
    seen.add(rec.path);
    files.push({ path: rec.path, size, sha256: rec.sha256 });
  }
  if (issues.length === before) {
    if (fileCount !== files.length) {
      issues.push(
        makeIssue(
          "manifest_invalid",
          MANIFEST_FILE,
          `manifest file_count ${fileCount} does not match files length ${files.length}`
        )
      );
    }
    let computedTotal = 0;
    let overflow = false;
    for (const rec of files) {
      computedTotal += rec.size;
      if (!Number.isSafeInteger(computedTotal)) {
        overflow = true;
        break;
      }
    }
    if (overflow) {
      issues.push(makeIssue("manifest_invalid", MANIFEST_FILE, "manifest total_bytes overflow"));
    } else if (totalBytes !== computedTotal) {
      issues.push(
        makeIssue(
          "manifest_invalid",
          MANIFEST_FILE,
          `manifest total_bytes ${totalBytes} does not match sum of file sizes ${computedTotal}`
        )
      );
    }
  }
  if (issues.length !== before) return null;
  return { files };
}

function normalizeHexKey(input) {
  const trimmed = String(input).trim();
  if (HEX64.test(trimmed)) return trimmed.toLowerCase();
  throw new Error("public key is not 64 hex characters (32 bytes)");
}

/**
 * Accept a 64-char hex key, a path to a hex or JSON public key file, or a
 * Buffer/Uint8Array of 32 raw bytes.
 */
export function loadPublicKeyHex(spec) {
  if (Buffer.isBuffer(spec) || spec instanceof Uint8Array) {
    if (spec.length !== 32) throw new Error("ed25519 public key must be 32 bytes");
    return Buffer.from(spec).toString("hex");
  }
  if (typeof spec !== "string") throw new Error("public key must be hex, a file path, or 32 bytes");
  const trimmed = spec.trim();
  if (HEX64.test(trimmed)) return trimmed.toLowerCase();
  const text = readFileSync(trimmed, "utf8").trim();
  if (HEX64.test(text)) return text.toLowerCase();
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (e) {
    throw new Error(`cannot parse public key file: ${e.message}`);
  }
  if (!parsed || typeof parsed.public_key !== "string") {
    throw new Error("public key file has no public_key field");
  }
  return normalizeHexKey(parsed.public_key);
}

function walkFiles(root) {
  const out = [];
  const visit = (absDir, relPrefix) => {
    const entries = readdirSync(absDir, { withFileTypes: true });
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const entry of entries) {
      const rel = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
      const abs = path.join(absDir, entry.name);
      if (entry.isDirectory()) {
        if (entry.name === ".git" && !relPrefix) continue;
        visit(abs, rel);
      } else if (entry.isSymbolicLink()) {
        // Refuse to follow symlinks; only regular files under the artifact root are verified.
        continue;
      } else if (entry.isFile()) {
        try {
          if (lstatSync(abs).isSymbolicLink()) continue;
        } catch {
          continue;
        }
        if (isMetadataFile(rel)) continue;
        if (out.length >= MAX_FILES) throw new Error(`artifact contains more than ${MAX_FILES} files`);
        out.push(rel);
      }
    }
  };
  visit(root, "");
  return out;
}

function makeIssue(kind, filePath, detail) {
  return { kind, path: filePath, detail };
}

/**
 * Verify an artifact directory.
 *
 * @param {string} artifactDir Directory containing nrea-manifest.json (and optionally nrea-manifest.sig.json)
 * @param {object} [opts]
 * @param {string|Buffer|Uint8Array} [opts.publicKey] Trusted Ed25519 public key: hex, file path, or 32 bytes
 * @param {boolean} [opts.requireSignature] Require a valid signature from a supplied trusted key
 * @returns {object} Verification report
 */
export function verifyArtifact(artifactDir, opts = {}) {
  if (typeof artifactDir !== "string" || artifactDir.length === 0) {
    throw new Error("artifact directory is required");
  }
  const root = path.resolve(artifactDir);
  if (!existsSync(root) || !statSync(root).isDirectory()) {
    throw new Error(`artifact directory does not exist: ${artifactDir}`);
  }

  const requireSignature = Boolean(opts.requireSignature);
  const issues = [];
  const rawIssuePush = issues.push.bind(issues);
  Object.defineProperty(issues, "push", {
    value: (item) => {
      if (issues.length < MAX_ISSUES) rawIssuePush(item);
    },
    enumerable: false
  });
  const notes = [];
  let filesExpected = 0;
  let filesVerified = 0;
  let filesMissing = 0;
  let filesModified = 0;
  let filesUnexpected = 0;
  let manifestPresent = false;
  let manifestOk = false;
  let signaturePresent = false;
  let signatureOk = null;
  let signatureTrusted = null;

  const manifestPath = path.join(root, MANIFEST_FILE);
  const sigPath = path.join(root, SIGNATURE_FILE);

  let manifestBytes = null;
  let manifest = null;
  let canonicalBytes = null;

  let manifestLstat = null;
  try {
    manifestLstat = lstatSync(manifestPath);
  } catch {
    manifestLstat = null;
  }
  if (!manifestLstat || manifestLstat.isSymbolicLink() || !manifestLstat.isFile()) {
    issues.push(makeIssue("manifest_invalid", MANIFEST_FILE, "manifest file is missing or not a regular file"));
  } else if (manifestLstat.size > MAX_MANIFEST_BYTES) {
    issues.push(makeIssue("manifest_invalid", MANIFEST_FILE, `manifest exceeds ${MAX_MANIFEST_BYTES} bytes`));
  } else {
    manifestPresent = true;
    try {
      manifestBytes = readFileSync(manifestPath);
    } catch (e) {
      issues.push(makeIssue("manifest_invalid", MANIFEST_FILE, `cannot read manifest: ${e.message}`));
    }
  }

  if (manifestBytes) {
    manifest = parseManifest(manifestBytes, issues);
    if (manifest) {
      try {
        canonicalBytes = canonicalManifestBytes(manifest);
      } catch (e) {
        issues.push(
          makeIssue("manifest_invalid", MANIFEST_FILE, `cannot canonicalize manifest: ${e.message}`)
        );
        manifest = null;
      }
    }
  }

  if (manifest) {
    const expected = new Map();
    for (const rec of manifest.files) {
      expected.set(rec.path, {
        path: rec.path,
        size: rec.size,
        sha256: rec.sha256.toLowerCase()
      });
    }
    filesExpected = expected.size;

    const present = new Map();
    let walked = [];
    try {
      walked = walkFiles(root);
    } catch (e) {
      issues.push(makeIssue("manifest_invalid", MANIFEST_FILE, `cannot walk artifact: ${e.message}`));
    }
    let totalBytes = 0;
    for (const rel of walked) {
      const abs = path.join(root, ...rel.split("/"));
      let actual;
      try {
        actual = hashFileBounded(abs, MAX_FILE_BYTES);
      } catch (e) {
        issues.push(makeIssue("missing", rel, `unreadable file: ${e.message}`));
        continue;
      }
      totalBytes += actual.size;
      if (totalBytes > MAX_TOTAL_BYTES) {
        issues.push(makeIssue("manifest_invalid", MANIFEST_FILE, `artifact exceeds ${MAX_TOTAL_BYTES} total bytes`));
        break;
      }
      present.set(rel, actual);
    }

    for (const [rel, rec] of expected) {
      const actual = present.get(rel);
      if (!actual) {
        filesMissing += 1;
        issues.push(
          makeIssue("missing", rel, "file listed in manifest is missing from artifact")
        );
        continue;
      }
      if (actual.size !== rec.size || actual.sha256 !== rec.sha256) {
        filesModified += 1;
        issues.push(
          makeIssue(
            "modified",
            rel,
            `expected sha256 ${rec.sha256} (${rec.size} bytes), found ${actual.sha256} (${actual.size} bytes)`
          )
        );
      } else {
        filesVerified += 1;
      }
    }

    for (const rel of present.keys()) {
      if (!expected.has(rel)) {
        filesUnexpected += 1;
        issues.push(makeIssue("unexpected", rel, "file is not listed in the manifest"));
      }
    }
    manifestOk = !issues.some((i) => i.kind === "manifest_invalid");
  }

  // Signature verification.
  let trustedKeyHex = null;
  let trustedKeyError = null;
  if (opts.publicKey !== undefined && opts.publicKey !== null && opts.publicKey !== "") {
    try {
      trustedKeyHex = loadPublicKeyHex(opts.publicKey);
    } catch (e) {
      trustedKeyError = e.message;
    }
  }

  let sigLstat = null;
  try {
    sigLstat = lstatSync(sigPath);
  } catch {
    sigLstat = null;
  }
  if (sigLstat && !sigLstat.isSymbolicLink() && sigLstat.isFile()) {
    signaturePresent = true;
    const fail = (detail) => {
      signatureOk = false;
      if (trustedKeyHex) signatureTrusted = false;
      issues.push(makeIssue("signature_invalid", SIGNATURE_FILE, detail));
    };
    if (!manifest || !canonicalBytes) {
      signatureOk = false;
      if (trustedKeyHex) signatureTrusted = false;
      issues.push(
        makeIssue("signature_invalid", SIGNATURE_FILE, "cannot verify signature without a valid manifest")
      );
    } else {
      let env = null;
      let parseError = null;
      try {
        if (sigLstat.size > MAX_SIGNATURE_BYTES) {
          throw new Error(`signature exceeds ${MAX_SIGNATURE_BYTES} bytes`);
        }
        env = parseJsonStrict(readFileSync(sigPath));
      } catch (e) {
        parseError = e;
      }
      if (parseError) {
        fail(`parse signature: ${parseError.message}`);
      } else if (!isPlainObject(env)) {
        fail("signature envelope must be a JSON object");
      } else if (typeof env.schema_version !== "string") {
        fail("signature envelope has no schema_version");
      } else if (env.schema_version !== "1.0") {
        fail("unsupported signature schema_version");
      } else if (env.algorithm !== "ed25519") {
        fail(`unsupported signature algorithm: ${JSON.stringify(env.algorithm)}`);
      } else if (typeof env.public_key !== "string" || !HEX64.test(env.public_key)) {
        fail("bad public key hex");
      } else if (typeof env.signature !== "string" || !HEX128.test(env.signature)) {
        fail("bad signature hex");
      } else if (typeof env.manifest_sha256 !== "string" || !HEX64.test(env.manifest_sha256)) {
        fail("bad manifest_sha256 hex");
      } else {
        const embeddedHex = env.public_key.toLowerCase();
        const actualManifestHash = sha256Hex(canonicalBytes);
        if (actualManifestHash !== env.manifest_sha256.toLowerCase()) {
          fail("manifest_sha256 in signature envelope does not match canonical manifest bytes");
        } else if (trustedKeyError) {
          signatureTrusted = false;
          fail(`cannot load trusted public key: ${trustedKeyError}`);
        } else if (trustedKeyHex && trustedKeyHex !== embeddedHex) {
          signatureTrusted = false;
          fail("signature was made with a different public key than the trusted key");
        } else {
          try {
            const keyObj = createPublicKey({
              key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(embeddedHex, "hex")]),
              format: "der",
              type: "spki"
            });
            const sigBytes = Buffer.from(env.signature, "hex");
            const valid = cryptoVerify(null, canonicalBytes, keyObj, sigBytes);
            if (valid) {
              signatureOk = true;
              if (trustedKeyHex) {
                signatureTrusted = true;
              } else if (requireSignature) {
                issues.push(makeIssue(
                  "signature_untrusted", SIGNATURE_FILE,
                  "Signature is valid only against the embedded key. Pass --public-key to establish trust."
                ));
              } else {
                signatureTrusted = null;
                notes.push(
                  "Signature is cryptographically valid against the embedded public key, but no trusted --public-key was supplied. Pass --public-key to establish trust."
                );
              }
            } else {
              signatureOk = false;
              signatureTrusted = trustedKeyHex ? false : null;
              issues.push(
                makeIssue("signature_invalid", SIGNATURE_FILE, "Ed25519 signature verification failed")
              );
            }
          } catch (e) {
            signatureOk = false;
            if (trustedKeyHex) signatureTrusted = false;
            issues.push(makeIssue("signature_invalid", SIGNATURE_FILE, `bad public key: ${e.message}`));
          }
        }
      }
    }
  } else {
    if (trustedKeyError) {
      signatureTrusted = false;
      issues.push(
        makeIssue("signature_invalid", SIGNATURE_FILE, `cannot load trusted public key: ${trustedKeyError}`)
      );
    }
    if (requireSignature) {
      issues.push(
        makeIssue(
          "unsigned",
          SIGNATURE_FILE,
          "policy requires a signed manifest but no signature file was found"
        )
      );
    } else {
      notes.push(
        "Manifest is unsigned; integrity only (no authenticity). Use protect --sign-key to sign."
      );
    }
  }

  const sigFailure =
    signatureOk === false ||
    signatureTrusted === false ||
    (requireSignature && signatureTrusted !== true);
  const ok =
    manifestPresent &&
    manifestOk &&
    filesMissing === 0 &&
    filesModified === 0 &&
    filesUnexpected === 0 &&
    !sigFailure &&
    !issues.some((i) => i.kind === "manifest_invalid");

  return {
    schema_version: "1.0",
    ok,
    manifest_present: manifestPresent,
    manifest_ok: manifestOk,
    signature_present: signaturePresent,
    signature_ok: signatureOk,
    signature_trusted: signatureTrusted,
    files_expected: filesExpected,
    files_verified: filesVerified,
    files_missing: filesMissing,
    files_modified: filesModified,
    files_unexpected: filesUnexpected,
    issues,
    notes
  };
}

function parseArgs(argv) {
  const opts = {
    dir: null,
    publicKey: null,
    requireSignature: false,
    json: false,
    help: false
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const takeValue = () => {
      const value = argv[i + 1];
      if (!value?.trim() || value.startsWith("-")) {
        throw new Error(`missing value for ${arg}`);
      }
      i += 1;
      return value;
    };
    switch (arg) {
      case "-h":
      case "--help":
        opts.help = true;
        break;
      case "--public-key":
        opts.publicKey = takeValue();
        break;
      case "--require-signature":
        opts.requireSignature = true;
        break;
      case "--json":
        opts.json = true;
        break;
      default:
        if (arg.startsWith("-")) throw new Error(`unknown option: ${arg}`);
        if (opts.dir !== null) throw new Error(`unexpected argument: ${arg}`);
        opts.dir = arg;
        break;
    }
  }
  return opts;
}

function main(argv) {
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (e) {
    process.stderr.write(`error: ${e.message}\n\n${USAGE}`);
    return 2;
  }
  if (opts.help) {
    process.stdout.write(USAGE);
    return 0;
  }
  if (!opts.dir) {
    process.stderr.write(`error: missing <artifact-dir>\n\n${USAGE}`);
    return 2;
  }
  let report;
  try {
    report = verifyArtifact(opts.dir, {
      publicKey: opts.publicKey,
      requireSignature: opts.requireSignature
    });
  } catch (e) {
    process.stderr.write(`error: ${e.message}\n`);
    return 2;
  }
  if (opts.json) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    const status = report.ok ? "OK" : "FAILED";
    process.stdout.write(
      `verify '${opts.dir}': ${status} (expected ${report.files_expected}, verified ${report.files_verified}, missing ${report.files_missing}, modified ${report.files_modified}, unexpected ${report.files_unexpected}, signature: ${
        !report.signature_present
          ? "unsigned"
          : report.signature_ok
            ? report.signature_trusted === true
              ? "valid+trusted"
              : "valid (untrusted key)"
            : "invalid"
      })\n`
    );
    for (const issue of report.issues) {
      process.stdout.write(`  [${issue.kind}] ${issue.path}: ${issue.detail}\n`);
    }
    for (const note of report.notes) {
      process.stdout.write(`  note: ${note}\n`);
    }
  }
  return report.ok ? 0 : 1;
}

function isInvokedDirectly() {
  if (!process.argv[1]) return false;
  try {
    return realpathSync(fileURLToPath(import.meta.url)) === realpathSync(process.argv[1]);
  } catch {
    return import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
  }
}

if (isInvokedDirectly()) {
  process.exitCode = main(process.argv.slice(2));
}
