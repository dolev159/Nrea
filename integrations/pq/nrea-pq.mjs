#!/usr/bin/env node
// Experimental post-quantum manifest signature tool for NREA (ML-DSA-65, NIST FIPS 204).
// Node stdlib only (no npm dependencies). Requires a Node/OpenSSL build with ml-dsa-65 support.
//
// This is a SEPARATE, OPTIONAL artifact (nrea-manifest.pq.sig.json) over the same canonical
// manifest bytes as the Ed25519 signature (nrea-manifest.sig.json). It does not change the
// Rust core or its Ed25519 verification, and it does not provide absolute protection.
//
// CLI:
//   node nrea-pq.mjs keygen --out-dir <dir> [--json]
//   node nrea-pq.mjs sign <artifact-dir> --key <private-key.json> [--out <file>] [--force] [--json]
//   node nrea-pq.mjs verify <artifact-dir> --public-key <public-key.json> [--require-pq] [--json]
//   node nrea-pq.mjs capabilities [--json]   (alias: info)
//
// Exit codes: 0 ok, 1 verification/sign failure, 2 usage/IO error.

import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign as cryptoSign,
  verify as cryptoVerify
} from "node:crypto";
import {
  closeSync,
  constants as fsConstants,
  fsyncSync,
  fstatSync,
  linkSync,
  lstatSync,
  mkdirSync,
  openSync,
  readSync,
  realpathSync,
  renameSync,
  statSync,
  unlinkSync,
  writeSync
} from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath, pathToFileURL } from "node:url";

import { canonicalManifestBytes } from "../javascript/verify-manifest.mjs";

export const SCHEMA_VERSION = "1.0";
export const ALGORITHM = "ml-dsa-65";
export const MANIFEST_FILE = "nrea-manifest.json";
export const PQ_SIGNATURE_FILE = "nrea-manifest.pq.sig.json";
export const PUBLIC_KEY_FILE = "ml-dsa-65-public.json";
export const PRIVATE_KEY_FILE = "ml-dsa-65-private.json";
export const ML_DSA_65_SIGNATURE_BYTES = 3309;
export const KEY_ID_HEX_LENGTH = 16;

export const MAX_MANIFEST_BYTES = 16 * 1024 * 1024;
export const MAX_KEY_FILE_BYTES = 64 * 1024;
export const MAX_SIGNATURE_FILE_BYTES = 64 * 1024;
export const MAX_SIGNATURE_BASE64_LENGTH = 8192;
export const MAX_SPKI_HEX_LENGTH = 8192;
export const MAX_KEY_DER_BYTES = 8192;
export const MAX_PKCS8_BASE64_LENGTH = 16384;
export const MAX_FILES = 100000;
export const MAX_JSON_DEPTH = 64;
export const MAX_PATH_LENGTH = 4096;
export const MAX_ISSUES = 10000;

const KEY_ID_RE = /^[0-9a-f]{16}$/i;
const HEX_RE = /^[0-9a-fA-F]+$/;
const HEX64_RE = /^[0-9a-f]{64}$/i;
const SHA256_LOWER_RE = /^[0-9a-f]{64}$/;
const BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

const USAGE = `Usage: node nrea-pq.mjs <command> [options]

Experimental post-quantum (ML-DSA-65) manifest signatures for NREA.
Node stdlib only. Separate artifact: ${PQ_SIGNATURE_FILE}.

Commands:
  keygen --out-dir <dir> [--json]
      Generate an ML-DSA-65 keypair. Writes ${PUBLIC_KEY_FILE} and
      ${PRIVATE_KEY_FILE} into <dir>. Refuses to overwrite existing files.

  sign <artifact-dir> --key <private-key.json> [--out <file>] [--force] [--json]
      Sign the canonical manifest bytes (${MANIFEST_FILE}) and write
      ${PQ_SIGNATURE_FILE} (or --out). Refuses to overwrite without --force.

  verify <artifact-dir> --public-key <public-key.json> [--require-pq] [--json]
      Verify the ML-DSA-65 signature over the canonical manifest bytes using a
      caller-supplied trusted public key. Checks the manifest structure and
      canonicalization only; file integrity is checked by 'nrea verify' or
      integrations/javascript/verify-manifest.mjs.

  capabilities [--json]   (alias: info)
      Report whether node:crypto supports ${ALGORITHM}.

Exit codes: 0 ok, 1 verification or signing failure, 2 usage or IO error.
`;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

export class CliError extends Error {
  constructor(message, exitCode = 2) {
    super(message);
    this.name = "CliError";
    this.exitCode = exitCode;
    this.showUsage = false;
  }
}

class UsageError extends CliError {
  constructor(message) {
    super(message, 2);
    this.name = "UsageError";
    this.showUsage = true;
  }
}

class VerificationError extends CliError {
  constructor(message) {
    super(message, 1);
    this.name = "VerificationError";
  }
}

class SignError extends CliError {
  constructor(message) {
    super(message, 1);
    this.name = "SignError";
  }
}

// ---------------------------------------------------------------------------
// ML-DSA-65 support probe
// ---------------------------------------------------------------------------

let supportCache = null;

export function probeMlDsaSupport() {
  if (supportCache !== null) return supportCache;
  try {
    const { publicKey, privateKey } = generateKeyPairSync(ALGORITHM);
    if (publicKey.asymmetricKeyType !== ALGORITHM || privateKey.asymmetricKeyType !== ALGORITHM) {
      supportCache = { supported: false, reason: "unexpected key type from node:crypto" };
      return supportCache;
    }
    const message = Buffer.from("nrea-ml-dsa-65-probe", "utf8");
    const sig = cryptoSign(null, message, privateKey);
    const ok =
      Buffer.isBuffer(sig) &&
      sig.length === ML_DSA_65_SIGNATURE_BYTES &&
      cryptoVerify(null, message, publicKey, sig) === true;
    supportCache = ok
      ? { supported: true, reason: null }
      : { supported: false, reason: "sign/verify probe failed" };
  } catch (e) {
    supportCache = {
      supported: false,
      reason: e && e.message ? e.message : "node:crypto rejected ml-dsa-65"
    };
  }
  return supportCache;
}

export function requireMlDsaSupport() {
  const probe = probeMlDsaSupport();
  if (!probe.supported) {
    throw new CliError(
      `node:crypto does not support ${ALGORITHM} (${probe.reason}); a Node/OpenSSL build with ML-DSA support is required`,
      2
    );
  }
}

export function capabilities() {
  const probe = probeMlDsaSupport();
  return {
    schema_version: SCHEMA_VERSION,
    algorithm: ALGORITHM,
    supported: probe.supported,
    reason: probe.reason,
    signature_bytes: ML_DSA_65_SIGNATURE_BYTES,
    node_version: process.version,
    experimental: true
  };
}

// ---------------------------------------------------------------------------
// Strict bounded JSON parser (rejects duplicate keys, BOM, trailing data,
// unpaired surrogates and excessive nesting). Numbers are kept as JsonNumber.
// ---------------------------------------------------------------------------

export class JsonNumber {
  constructor(raw) {
    this.raw = raw;
  }
}

export function isPlainObject(value) {
  return (
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    !(value instanceof JsonNumber)
  );
}

function decodeUtf8Strict(bytes) {
  // Reject a UTF-8 BOM explicitly: TextDecoder would otherwise strip it silently.
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    throw new Error("unexpected UTF-8 BOM");
  }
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

export function parseJsonStrict(bytes) {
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

// ---------------------------------------------------------------------------
// Bounded file helpers (no symlink following, no absolute paths in errors)
// ---------------------------------------------------------------------------

function sha256Hex(data) {
  return createHash("sha256").update(data).digest("hex");
}

export function sanitizePath(p) {
  const resolved = path.resolve(String(p));
  const rel = path.relative(process.cwd(), resolved);
  if (rel === "") return ".";
  if (rel && !rel.startsWith("..") && !path.isAbsolute(rel)) {
    return rel.split(path.sep).join("/");
  }
  return path.basename(resolved);
}

function lstatSafe(absPath) {
  try {
    return lstatSync(absPath);
  } catch (e) {
    if (e && e.code === "ENOENT") return null;
    throw e;
  }
}

/**
 * Read a regular, non-symlink file with a hard byte bound.
 * Returns { ok: true, bytes } or { ok: false, code, detail } where code is one of
 * missing | symlink | not_file | too_large | io.
 */
export function readRegularFileBounded(absPath, maxBytes) {
  let pre;
  try {
    pre = lstatSync(absPath);
  } catch (e) {
    if (e && e.code === "ENOENT") return { ok: false, code: "missing", detail: "file not found" };
    return { ok: false, code: "io", detail: `I/O error (${(e && e.code) || "unknown"})` };
  }
  if (pre.isSymbolicLink()) return { ok: false, code: "symlink", detail: "refusing symlink" };
  if (!pre.isFile()) return { ok: false, code: "not_file", detail: "not a regular file" };
  if (pre.size > maxBytes) {
    return { ok: false, code: "too_large", detail: `exceeds ${maxBytes}-byte bound` };
  }
  let fd;
  try {
    fd = openSync(absPath, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
  } catch (e) {
    if (e && e.code === "ENOENT") return { ok: false, code: "missing", detail: "file not found" };
    if (e && e.code === "ELOOP") return { ok: false, code: "symlink", detail: "refusing symlink" };
    return { ok: false, code: "io", detail: `cannot open (${(e && e.code) || "unknown"})` };
  }
  try {
    let st;
    try {
      st = fstatSync(fd);
    } catch (e) {
      return { ok: false, code: "io", detail: `cannot stat (${(e && e.code) || "unknown"})` };
    }
    if (!st.isFile()) return { ok: false, code: "not_file", detail: "not a regular file" };
    if (st.size > maxBytes) {
      return { ok: false, code: "too_large", detail: `exceeds ${maxBytes}-byte bound` };
    }
    const chunks = [];
    let total = 0;
    const buf = Buffer.allocUnsafe(Math.max(1, Math.min(64 * 1024, maxBytes + 1)));
    for (;;) {
      let n;
      try {
        n = readSync(fd, buf, 0, buf.length, null);
      } catch (e) {
        return { ok: false, code: "io", detail: `read failed (${(e && e.code) || "unknown"})` };
      }
      if (n === 0) break;
      total += n;
      if (total > maxBytes) {
        return { ok: false, code: "too_large", detail: `exceeds ${maxBytes}-byte bound` };
      }
      chunks.push(Buffer.from(buf.subarray(0, n)));
    }
    return { ok: true, bytes: Buffer.concat(chunks, total) };
  } finally {
    try {
      closeSync(fd);
    } catch {
      // ignore close failure
    }
  }
}

export function readBoundedRegularFile(absPath, maxBytes, label) {
  const res = readRegularFileBounded(absPath, maxBytes);
  if (!res.ok) throw new CliError(`cannot read ${label}: ${res.detail}`, 2);
  return res.bytes;
}

function assertArtifactDir(artifactDir) {
  if (typeof artifactDir !== "string" || artifactDir.length === 0) {
    throw new CliError("artifact directory is required", 2);
  }
  const root = path.resolve(artifactDir);
  let st;
  try {
    st = statSync(root);
  } catch {
    throw new CliError("artifact directory does not exist or is not readable", 2);
  }
  if (!st.isDirectory()) throw new CliError("artifact path is not a directory", 2);
  return root;
}

function decodeBase64Strict(value, maxChars) {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > maxChars ||
    value.length % 4 !== 0 ||
    !BASE64_RE.test(value)
  ) {
    return null;
  }
  let buf;
  try {
    buf = Buffer.from(value, "base64");
  } catch {
    return null;
  }
  if (buf.length === 0) return null;
  if (buf.toString("base64") !== value) return null;
  return buf;
}

// ---------------------------------------------------------------------------
// Manifest validation and canonicalization (matches nrea-integrity / nrea verify)
// ---------------------------------------------------------------------------

function requireStringField(obj, key) {
  const value = obj[key];
  if (typeof value !== "string") throw new Error(`missing or non-string field: ${key}`);
  return value;
}

function requireNonNegativeSafeIntField(obj, key) {
  const value = obj[key];
  if (!(value instanceof JsonNumber)) throw new Error(`missing or non-integer field: ${key}`);
  if (!/^(0|[1-9][0-9]*)$/.test(value.raw)) {
    throw new Error(`field is not a non-negative integer: ${key}`);
  }
  const number = Number(value.raw);
  if (!Number.isSafeInteger(number)) throw new Error(`integer field out of range: ${key}`);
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

/**
 * Strictly validate raw manifest bytes (schema_version, algorithm, file_count,
 * total_bytes, safe paths, sha256 format, no duplicates). Returns { files }.
 */
function quoteLimited(value, max = 80) {
  let text;
  try {
    text = JSON.stringify(value);
  } catch {
    text = "<unprintable>";
  }
  if (typeof text !== "string") text = String(text);
  return text.length > max ? `${text.slice(0, max)}...(truncated)` : text;
}

export function validateManifestBytes(bytes) {
  let parsed;
  try {
    parsed = parseJsonStrict(bytes);
  } catch (e) {
    throw new Error(`cannot parse manifest: ${e.message}`);
  }
  if (!isPlainObject(parsed)) throw new Error("manifest must be a JSON object");
  const schema = requireStringField(parsed, "schema_version");
  const algorithm = requireStringField(parsed, "algorithm");
  const fileCount = requireNonNegativeSafeIntField(parsed, "file_count");
  const totalBytes = requireNonNegativeSafeIntField(parsed, "total_bytes");
  if (schema !== SCHEMA_VERSION) {
    throw new Error(`unsupported manifest schema_version ${quoteLimited(schema)}`);
  }
  if (algorithm !== "sha256") {
    throw new Error(`unsupported manifest algorithm ${quoteLimited(algorithm)}`);
  }
  const filesRaw = parsed.files;
  if (!Array.isArray(filesRaw)) throw new Error("manifest files must be an array");
  if (filesRaw.length > MAX_FILES) {
    throw new Error(`manifest lists more than ${MAX_FILES} files`);
  }
  const seen = new Set();
  const files = [];
  for (let i = 0; i < filesRaw.length; i += 1) {
    const rec = filesRaw[i];
    if (!isPlainObject(rec)) throw new Error(`files[${i}] is not an object`);
    if (!isSafeManifestPath(rec.path)) {
      throw new Error(`files[${i}] has an unsafe or invalid path`);
    }
    let size;
    try {
      size = requireNonNegativeSafeIntField(rec, "size");
    } catch {
      throw new Error(`files[${i}] has an invalid size`);
    }
    if (typeof rec.sha256 !== "string" || !SHA256_LOWER_RE.test(rec.sha256)) {
      throw new Error(`files[${i}] has an invalid sha256`);
    }
    if (seen.has(rec.path)) throw new Error(`duplicate manifest entry for ${rec.path}`);
    seen.add(rec.path);
    files.push({ path: rec.path, size, sha256: rec.sha256 });
  }
  if (fileCount !== files.length) {
    throw new Error(`manifest file_count ${fileCount} does not match files length ${files.length}`);
  }
  let computedTotal = 0n;
  for (const rec of files) computedTotal += BigInt(rec.size);
  if (computedTotal > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new Error("manifest total_bytes overflow");
  }
  if (BigInt(totalBytes) !== computedTotal) {
    throw new Error(
      `manifest total_bytes ${totalBytes} does not match sum of file sizes ${computedTotal.toString()}`
    );
  }
  return { files };
}

function loadManifestFromArtifact(root) {
  const manifestPath = path.join(root, MANIFEST_FILE);
  const res = readRegularFileBounded(manifestPath, MAX_MANIFEST_BYTES);
  if (!res.ok) {
    if (res.code === "too_large") {
      throw new VerificationError(`manifest exceeds ${MAX_MANIFEST_BYTES} bytes`);
    }
    if (res.code === "missing") {
      throw new VerificationError("manifest file is missing or not a regular file");
    }
    throw new VerificationError(`manifest file is invalid: ${res.detail}`);
  }
  let manifest;
  try {
    manifest = validateManifestBytes(res.bytes);
  } catch (e) {
    throw new VerificationError(e.message);
  }
  let canonicalBytes;
  try {
    canonicalBytes = canonicalManifestBytes(manifest);
  } catch (e) {
    throw new VerificationError(`cannot canonicalize manifest: ${e.message}`);
  }
  return {
    manifest,
    canonicalBytes,
    manifestSha256: sha256Hex(canonicalBytes)
  };
}

/** Exported for tests: canonical bytes + sha256 for an artifact manifest. */
export function loadArtifactManifest(artifactDir) {
  const root = assertArtifactDir(artifactDir);
  const info = loadManifestFromArtifact(root);
  return {
    manifest: info.manifest,
    canonicalBytes: info.canonicalBytes,
    manifestSha256: info.manifestSha256
  };
}

// ---------------------------------------------------------------------------
// Key helpers
// ---------------------------------------------------------------------------

export function computeKeyId(spkiDer) {
  return sha256Hex(spkiDer).slice(0, KEY_ID_HEX_LENGTH);
}

function importPublicKeyFromSpkiDer(der) {
  const key = createPublicKey({ key: der, format: "der", type: "spki" });
  if (key.asymmetricKeyType !== ALGORITHM) {
    throw new Error(`key type is ${key.asymmetricKeyType || "unknown"}, expected ${ALGORITHM}`);
  }
  return key;
}

function importPrivateKeyFromPkcs8Der(der) {
  const key = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  if (key.asymmetricKeyType !== ALGORITHM) {
    throw new Error(`key type is ${key.asymmetricKeyType || "unknown"}, expected ${ALGORITHM}`);
  }
  return key;
}

export function loadTrustedPublicKey(keyPath) {
  if (typeof keyPath !== "string" || keyPath.length === 0) {
    throw new CliError("--public-key <public-key.json> is required", 2);
  }
  const abs = path.resolve(keyPath);
  const bytes = readBoundedRegularFile(abs, MAX_KEY_FILE_BYTES, "public key file");
  let doc;
  try {
    doc = parseJsonStrict(bytes);
  } catch (e) {
    throw new CliError(`invalid public key file: ${e.message}`, 2);
  }
  if (!isPlainObject(doc)) throw new CliError("invalid public key file: expected a JSON object", 2);
  if (doc.schema_version !== SCHEMA_VERSION) {
    throw new CliError("invalid public key file: unsupported schema_version", 2);
  }
  if (doc.algorithm !== ALGORITHM) {
    throw new CliError(`invalid public key file: unsupported algorithm (expected ${ALGORITHM})`, 2);
  }
  if (typeof doc.key_id !== "string" || !KEY_ID_RE.test(doc.key_id)) {
    throw new CliError("invalid public key file: bad key_id", 2);
  }
  const hex = doc.public_key_spki_hex;
  if (
    typeof hex !== "string" ||
    hex.length === 0 ||
    hex.length > MAX_SPKI_HEX_LENGTH ||
    hex.length % 2 !== 0 ||
    !HEX_RE.test(hex)
  ) {
    throw new CliError("invalid public key file: bad public_key_spki_hex", 2);
  }
  const spkiDer = Buffer.from(hex, "hex");
  if (spkiDer.length === 0 || spkiDer.length > MAX_KEY_DER_BYTES) {
    throw new CliError("invalid public key file: SPKI DER out of bounds", 2);
  }
  let keyObj;
  try {
    keyObj = importPublicKeyFromSpkiDer(spkiDer);
  } catch (e) {
    throw new CliError(`invalid public key file: ${e.message}`, 2);
  }
  const keyId = computeKeyId(spkiDer);
  if (keyId !== doc.key_id.toLowerCase()) {
    throw new CliError("invalid public key file: key_id does not match SPKI SHA-256", 2);
  }
  return {
    keyObj,
    spkiDer,
    spkiHex: spkiDer.toString("hex"),
    keyId
  };
}

export function loadPrivateKeyFile(keyPath) {
  if (typeof keyPath !== "string" || keyPath.length === 0) {
    throw new CliError("--key <private-key.json> is required", 2);
  }
  const abs = path.resolve(keyPath);
  const bytes = readBoundedRegularFile(abs, MAX_KEY_FILE_BYTES, "private key file");
  let doc;
  try {
    doc = parseJsonStrict(bytes);
  } catch (e) {
    // Parser messages are static and never contain file contents.
    throw new CliError(`invalid private key file: ${e.message}`, 2);
  }
  if (!isPlainObject(doc)) throw new CliError("invalid private key file: expected a JSON object", 2);
  if (doc.schema_version !== SCHEMA_VERSION) {
    throw new CliError("invalid private key file: unsupported schema_version", 2);
  }
  if (doc.algorithm !== ALGORITHM) {
    throw new CliError(`invalid private key file: unsupported algorithm (expected ${ALGORITHM})`, 2);
  }
  if (typeof doc.key_id !== "string" || !KEY_ID_RE.test(doc.key_id)) {
    throw new CliError("invalid private key file: bad key_id", 2);
  }
  const pkcs8 = decodeBase64Strict(doc.private_key_pkcs8_base64, MAX_PKCS8_BASE64_LENGTH);
  if (!pkcs8) throw new CliError("invalid private key file: bad private_key_pkcs8_base64", 2);
  if (pkcs8.length > MAX_KEY_DER_BYTES) {
    throw new CliError("invalid private key file: PKCS8 DER out of bounds", 2);
  }
  let privateKey;
  try {
    privateKey = importPrivateKeyFromPkcs8Der(pkcs8);
  } catch (e) {
    throw new CliError(`invalid private key file: ${e.message}`, 2);
  }
  let spkiDer;
  let publicKeyObj;
  try {
    publicKeyObj = createPublicKey(privateKey);
    spkiDer = publicKeyObj.export({ type: "spki", format: "der" });
  } catch {
    throw new CliError("invalid private key file: cannot derive public key", 2);
  }
  const keyId = computeKeyId(spkiDer);
  if (keyId !== doc.key_id.toLowerCase()) {
    throw new CliError("invalid private key file: key_id does not match its public key", 2);
  }
  return {
    privateKey,
    publicKeyObj,
    spkiDer,
    spkiHex: spkiDer.toString("hex"),
    keyId
  };
}

// ---------------------------------------------------------------------------
// Atomic writes (no symlink following, exclusive key creation)
// ---------------------------------------------------------------------------

function writeExclusive(absPath, data, mode) {
  let fd;
  let created = false;
  try {
    try {
      fd = openSync(absPath, "wx", mode);
      created = true;
    } catch (e) {
      if (e && e.code === "EEXIST") {
        throw new CliError("output file already exists; refusing to overwrite", 2);
      }
      throw new CliError(`cannot create output file (${(e && e.code) || "error"})`, 2);
    }
    try {
      writeSync(fd, data);
      fsyncSync(fd);
    } catch (e) {
      throw new CliError(`cannot write output file (${(e && e.code) || "error"})`, 2);
    }
  } catch (e) {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // ignore
      }
    }
    if (created) {
      try {
        unlinkSync(absPath);
      } catch {
        // ignore
      }
    }
    throw e;
  }
  try {
    closeSync(fd);
  } catch (e) {
    try {
      unlinkSync(absPath);
    } catch {
      // ignore
    }
    throw new CliError(`cannot close output file (${(e && e.code) || "error"})`, 2);
  }
}

function writeFileAtomicNoFollow(outPath, data, force) {
  const dir = path.dirname(outPath);
  const base = path.basename(outPath);
  const tmpPath = path.join(dir, `.${base}.tmp-${process.pid}-${randomBytes(8).toString("hex")}`);
  let fd;
  let tmpExists = false;
  try {
    try {
      fd = openSync(tmpPath, "wx", 0o644);
      tmpExists = true;
    } catch (e) {
      throw new CliError(`cannot create temporary output file (${(e && e.code) || "error"})`, 2);
    }
    try {
      writeSync(fd, data);
      fsyncSync(fd);
    } catch (e) {
      throw new CliError(`cannot write temporary output file (${(e && e.code) || "error"})`, 2);
    }
    try {
      closeSync(fd);
    } catch (e) {
      throw new CliError(`cannot close temporary output file (${(e && e.code) || "error"})`, 2);
    }
    fd = undefined;

    // Re-check destination immediately before rename (never replace a symlink).
    const again = lstatSafe(outPath);
    if (again) {
      if (again.isSymbolicLink()) throw new CliError("refusing to write to symlink output", 2);
      if (!again.isFile()) throw new CliError("output path exists and is not a regular file", 2);
      if (!force) throw new CliError("signature file already exists; use --force to overwrite", 2);
    }
    try {
      if (force) {
        renameSync(tmpPath, outPath);
      } else {
        linkSync(tmpPath, outPath);
        unlinkSync(tmpPath);
      }
    } catch (e) {
      if (!force && e && e.code === "EEXIST") {
        throw new CliError("signature file already exists; use --force to overwrite", 2);
      }
      throw new CliError(`cannot finalize output file (${(e && e.code) || "error"})`, 2);
    }
    tmpExists = false;
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // ignore
      }
    }
    if (tmpExists) {
      try {
        unlinkSync(tmpPath);
      } catch {
        // ignore
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

export function keygen(outDir) {
  requireMlDsaSupport();
  if (typeof outDir !== "string" || outDir.length === 0) {
    throw new UsageError("keygen requires --out-dir <dir>");
  }
  const dir = path.resolve(outDir);
  let dirStat = null;
  try {
    dirStat = lstatSync(dir);
  } catch (e) {
    if (!e || e.code !== "ENOENT") throw new CliError("cannot access output directory", 2);
  }
  if (dirStat) {
    if (dirStat.isSymbolicLink()) throw new CliError("refusing symlink output directory", 2);
    if (!dirStat.isDirectory()) throw new CliError("output path is not a directory", 2);
  } else {
    try {
      mkdirSync(dir, { recursive: true });
    } catch (e) {
      throw new CliError(`cannot create output directory (${(e && e.code) || "error"})`, 2);
    }
  }
  const pubPath = path.join(dir, PUBLIC_KEY_FILE);
  const privPath = path.join(dir, PRIVATE_KEY_FILE);
  for (const [p, label] of [
    [pubPath, "public key file"],
    [privPath, "private key file"]
  ]) {
    let st = null;
    try {
      st = lstatSync(p);
    } catch (e) {
      if (!e || e.code !== "ENOENT") throw new CliError(`cannot access ${label}`, 2);
    }
    if (st) throw new CliError(`${label} already exists; refusing to overwrite`, 2);
  }

  const { publicKey, privateKey } = generateKeyPairSync(ALGORITHM);
  const spki = publicKey.export({ type: "spki", format: "der" });
  const pkcs8 = privateKey.export({ type: "pkcs8", format: "der" });
  const keyId = computeKeyId(spki);
  const pubDoc = {
    schema_version: SCHEMA_VERSION,
    algorithm: ALGORITHM,
    key_id: keyId,
    public_key_spki_hex: spki.toString("hex")
  };
  const privDoc = {
    schema_version: SCHEMA_VERSION,
    algorithm: ALGORITHM,
    key_id: keyId,
    private_key_pkcs8_base64: pkcs8.toString("base64")
  };
  const pubBytes = Buffer.from(`${JSON.stringify(pubDoc, null, 2)}\n`, "utf8");
  const privBytes = Buffer.from(`${JSON.stringify(privDoc, null, 2)}\n`, "utf8");

  let createdPub = false;
  let createdPriv = false;
  try {
    writeExclusive(pubPath, pubBytes, 0o644);
    createdPub = true;
    writeExclusive(privPath, privBytes, 0o600);
    createdPriv = true;
  } catch (e) {
    if (createdPub) {
      try {
        unlinkSync(pubPath);
      } catch {
        // ignore cleanup failure
      }
    }
    if (createdPriv) {
      try {
        unlinkSync(privPath);
      } catch {
        // ignore cleanup failure
      }
    }
    if (e instanceof CliError) throw e;
    throw new CliError(`cannot write key files (${(e && e.code) || "error"})`, 2);
  }

  return {
    ok: true,
    schema_version: SCHEMA_VERSION,
    algorithm: ALGORITHM,
    key_id: keyId,
    public_key_file: sanitizePath(pubPath),
    private_key_file: sanitizePath(privPath)
  };
}

export function signArtifact(artifactDir, opts = {}) {
  requireMlDsaSupport();
  const root = assertArtifactDir(artifactDir);
  const force = Boolean(opts.force);
  const keyInfo = loadPrivateKeyFile(opts.keyPath);

  let manifestInfo;
  try {
    manifestInfo = loadManifestFromArtifact(root);
  } catch (e) {
    if (e instanceof CliError) throw new SignError(e.message);
    throw new SignError("cannot load artifact manifest");
  }

  const outPath = opts.outPath ? path.resolve(opts.outPath) : path.join(root, PQ_SIGNATURE_FILE);
  const existing = lstatSafe(outPath);
  if (existing) {
    if (existing.isSymbolicLink()) throw new CliError("refusing to write to symlink output", 2);
    if (!existing.isFile()) throw new CliError("output path exists and is not a regular file", 2);
    if (!force) throw new CliError("signature file already exists; use --force to overwrite", 2);
  }

  let sigBytes;
  try {
    sigBytes = cryptoSign(null, manifestInfo.canonicalBytes, keyInfo.privateKey);
  } catch {
    throw new SignError("ML-DSA-65 signing failed");
  }
  if (!Buffer.isBuffer(sigBytes) || sigBytes.length !== ML_DSA_65_SIGNATURE_BYTES) {
    throw new SignError("ML-DSA-65 signature has unexpected length");
  }
  let selfOk = false;
  try {
    selfOk = cryptoVerify(null, manifestInfo.canonicalBytes, keyInfo.publicKeyObj, sigBytes) === true;
  } catch {
    selfOk = false;
  }
  if (!selfOk) throw new SignError("generated signature failed self-verification");

  const createdUtc = opts.now instanceof Date ? opts.now.toISOString() : new Date().toISOString();
  const envelope = {
    schema_version: SCHEMA_VERSION,
    algorithm: ALGORITHM,
    key_id: keyInfo.keyId,
    public_key_spki_hex: keyInfo.spkiHex,
    manifest_sha256: manifestInfo.manifestSha256,
    signature_base64: sigBytes.toString("base64"),
    created_utc: createdUtc
  };
  const outBytes = Buffer.from(`${JSON.stringify(envelope, null, 2)}\n`, "utf8");
  writeFileAtomicNoFollow(outPath, outBytes, force);

  return {
    ok: true,
    schema_version: SCHEMA_VERSION,
    algorithm: ALGORITHM,
    key_id: keyInfo.keyId,
    manifest_sha256: manifestInfo.manifestSha256,
    signature_file: sanitizePath(outPath),
    signature_bytes: sigBytes.length,
    created_utc: createdUtc
  };
}

function makeIssue(kind, filePath, detail) {
  const text = typeof detail === "string" ? detail : String(detail);
  return {
    kind,
    path: filePath,
    detail: text.length > 500 ? `${text.slice(0, 500)}...(truncated)` : text
  };
}

export function verifyArtifactPq(artifactDir, opts = {}) {
  requireMlDsaSupport();
  const root = assertArtifactDir(artifactDir);
  const requirePq = Boolean(opts.requirePq);
  const trusted = loadTrustedPublicKey(opts.publicKeyPath);

  const issues = [];
  const notes = [];
  let manifestOk = false;
  let manifestSha256 = null;
  let canonicalBytes = null;

  try {
    const info = loadManifestFromArtifact(root);
    manifestOk = true;
    manifestSha256 = info.manifestSha256;
    canonicalBytes = info.canonicalBytes;
  } catch (e) {
    issues.push(
      makeIssue("manifest_invalid", MANIFEST_FILE, e instanceof CliError ? e.message : "invalid manifest")
    );
  }

  let signaturePresent = false;
  let signatureOk = null;
  let envelopeKeyId = null;
  const sigPath = path.join(root, PQ_SIGNATURE_FILE);
  const sigRead = readRegularFileBounded(sigPath, MAX_SIGNATURE_FILE_BYTES);

  if (!sigRead.ok) {
    if (sigRead.code === "missing") {
      if (requirePq) {
        issues.push(
          makeIssue(
            "unsigned",
            PQ_SIGNATURE_FILE,
            "policy requires a post-quantum signature but no signature file was found"
          )
        );
      } else {
        notes.push("No post-quantum signature file found; run 'nrea-pq sign' to create one.");
      }
    } else {
      signaturePresent = true;
      signatureOk = false;
      issues.push(
        makeIssue("signature_invalid", PQ_SIGNATURE_FILE, `cannot read signature file: ${sigRead.detail}`)
      );
    }
  } else {
    signaturePresent = true;
    const fail = (detail) => {
      signatureOk = false;
      issues.push(makeIssue("signature_invalid", PQ_SIGNATURE_FILE, detail));
    };
    if (!manifestOk || !canonicalBytes) {
      signatureOk = false;
      issues.push(
        makeIssue(
          "signature_invalid",
          PQ_SIGNATURE_FILE,
          "cannot verify signature without a valid manifest"
        )
      );
    } else {
      let env = null;
      let parseError = null;
      try {
        env = parseJsonStrict(sigRead.bytes);
      } catch (e) {
        parseError = e;
      }
      if (parseError) {
        fail(`parse signature: ${parseError.message}`);
      } else if (!isPlainObject(env)) {
        fail("signature envelope must be a JSON object");
      } else if (env.schema_version !== SCHEMA_VERSION) {
        fail(`unsupported signature schema_version: ${quoteLimited(env.schema_version)}`);
      } else if (env.algorithm !== ALGORITHM) {
        fail(`unsupported signature algorithm: ${quoteLimited(env.algorithm)}`);
      } else if (typeof env.key_id !== "string" || !KEY_ID_RE.test(env.key_id)) {
        fail("bad key_id");
      } else if (
        typeof env.public_key_spki_hex !== "string" ||
        env.public_key_spki_hex.length === 0 ||
        env.public_key_spki_hex.length > MAX_SPKI_HEX_LENGTH ||
        env.public_key_spki_hex.length % 2 !== 0 ||
        !HEX_RE.test(env.public_key_spki_hex)
      ) {
        fail("bad public_key_spki_hex");
      } else if (typeof env.manifest_sha256 !== "string" || !HEX64_RE.test(env.manifest_sha256)) {
        fail("bad manifest_sha256");
      } else if (
        typeof env.signature_base64 !== "string" ||
        env.signature_base64.length === 0 ||
        env.signature_base64.length > MAX_SIGNATURE_BASE64_LENGTH
      ) {
        fail("bad signature_base64");
      } else if (
        env.created_utc !== undefined &&
        (typeof env.created_utc !== "string" ||
          !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/.test(env.created_utc) ||
          Number.isNaN(Date.parse(env.created_utc)) ||
          new Date(Date.parse(env.created_utc)).toISOString().slice(0, 10) !== env.created_utc.slice(0, 10))
      ) {
        fail("bad created_utc");
      } else {
        envelopeKeyId = env.key_id.toLowerCase();
        const envSpkiHex = env.public_key_spki_hex.toLowerCase();
        const envManifestSha = env.manifest_sha256.toLowerCase();
        const sigBytes = decodeBase64Strict(env.signature_base64, MAX_SIGNATURE_BASE64_LENGTH);
        if (envelopeKeyId !== trusted.keyId) {
          fail("signature key_id does not match the trusted public key");
        } else if (envSpkiHex !== trusted.spkiHex) {
          fail("signature public key does not match the trusted public key");
        } else if (envManifestSha !== manifestSha256) {
          fail("manifest_sha256 in signature envelope does not match canonical manifest bytes");
        } else if (!sigBytes) {
          fail("signature_base64 is not canonical base64");
        } else if (sigBytes.length !== ML_DSA_65_SIGNATURE_BYTES) {
          fail(
            `signature must be ${ML_DSA_65_SIGNATURE_BYTES} bytes, got ${sigBytes.length}`
          );
        } else {
          let valid = false;
          let verifyError = null;
          try {
            valid = cryptoVerify(null, canonicalBytes, trusted.keyObj, sigBytes) === true;
          } catch (e) {
            verifyError = e;
          }
          if (verifyError) {
            fail("ML-DSA-65 signature verification error");
          } else if (valid) {
            signatureOk = true;
          } else {
            fail("ML-DSA-65 signature verification failed");
          }
        }
      }
    }
  }

  const ok = manifestOk && (signaturePresent ? signatureOk === true : !requirePq);
  notes.push(
    "Post-quantum verification covers only the ML-DSA-65 signature over the canonical manifest bytes; file integrity is checked by 'nrea verify' or integrations/javascript/verify-manifest.mjs."
  );

  return {
    schema_version: SCHEMA_VERSION,
    ok,
    algorithm: ALGORITHM,
    artifact_dir: sanitizePath(root),
    manifest_ok: manifestOk,
    manifest_sha256: manifestSha256,
    signature_file: PQ_SIGNATURE_FILE,
    signature_present: signaturePresent,
    signature_ok: signatureOk,
    signature_trusted: signatureOk === true ? true : signaturePresent ? false : null,
    trusted_key_id: trusted.keyId,
    key_id: envelopeKeyId,
    file_integrity: "not_checked",
    issues: issues.slice(0, MAX_ISSUES),
    notes
  };
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

function parseCommandArgs(command, argv) {
  const opts = { json: false, help: false, force: false, requirePq: false };
  const positionals = [];
  const takeValue = (i, arg) => {
    if (i + 1 >= argv.length) throw new UsageError(`missing value for ${arg}`);
    return argv[i + 1];
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    switch (arg) {
      case "-h":
      case "--help":
        opts.help = true;
        break;
      case "--json":
        opts.json = true;
        break;
      case "--force":
        if (command !== "sign") throw new UsageError(`unknown option: ${arg}`);
        opts.force = true;
        break;
      case "--require-pq":
        if (command !== "verify") throw new UsageError(`unknown option: ${arg}`);
        opts.requirePq = true;
        break;
      case "--out-dir":
        if (command !== "keygen") throw new UsageError(`unknown option: ${arg}`);
        opts.outDir = takeValue(i, arg);
        i += 1;
        break;
      case "--key":
        if (command !== "sign") throw new UsageError(`unknown option: ${arg}`);
        opts.keyPath = takeValue(i, arg);
        i += 1;
        break;
      case "--out":
        if (command !== "sign") throw new UsageError(`unknown option: ${arg}`);
        opts.outPath = takeValue(i, arg);
        i += 1;
        break;
      case "--public-key":
        if (command !== "verify") throw new UsageError(`unknown option: ${arg}`);
        opts.publicKeyPath = takeValue(i, arg);
        i += 1;
        break;
      default:
        if (arg.startsWith("-")) throw new UsageError(`unknown option: ${arg}`);
        positionals.push(arg);
        break;
    }
  }
  if (command === "keygen" || command === "capabilities" || command === "info") {
    if (positionals.length > 0) throw new UsageError(`unexpected argument: ${positionals[0]}`);
  } else if (positionals.length === 0) {
    throw new UsageError(`missing <artifact-dir>`);
  } else if (positionals.length > 1) {
    throw new UsageError(`unexpected argument: ${positionals[1]}`);
  }
  if (positionals.length === 1) opts.dir = positionals[0];
  return opts;
}

function writeJson(value) {
  process.stdout.write(`${JSON.stringify(value, null, 2)}\n`);
}

function runCli(argv) {
  if (argv.length === 0) throw new UsageError("missing command");
  const command = argv[0];
  if (command === "-h" || command === "--help") {
    process.stdout.write(USAGE);
    return 0;
  }
  if (!["keygen", "sign", "verify", "capabilities", "info"].includes(command)) {
    throw new UsageError(`unknown command: ${command}`);
  }
  const opts = parseCommandArgs(command, argv.slice(1));
  if (opts.help) {
    process.stdout.write(USAGE);
    return 0;
  }

  if (command === "capabilities" || command === "info") {
    const report = capabilities();
    if (opts.json) {
      writeJson(report);
    } else {
      process.stdout.write(`algorithm: ${report.algorithm}\n`);
      process.stdout.write(`supported: ${report.supported ? "yes" : "no"}\n`);
      process.stdout.write(`signature_bytes: ${report.signature_bytes}\n`);
      process.stdout.write(`node_version: ${report.node_version}\n`);
      if (!report.supported) process.stdout.write(`reason: ${report.reason}\n`);
      process.stdout.write("status: experimental\n");
    }
    return report.supported ? 0 : 2;
  }

  if (command === "keygen") {
    if (!opts.outDir) throw new UsageError("keygen requires --out-dir <dir>");
    const report = keygen(opts.outDir);
    if (opts.json) {
      writeJson(report);
    } else {
      process.stdout.write("keygen: OK\n");
      process.stdout.write(`algorithm: ${report.algorithm}\n`);
      process.stdout.write(`key_id: ${report.key_id}\n`);
      process.stdout.write(`public_key_file: ${report.public_key_file}\n`);
      process.stdout.write(`private_key_file: ${report.private_key_file}\n`);
    }
    return 0;
  }

  if (command === "sign") {
    if (!opts.keyPath) throw new UsageError("sign requires --key <private-key.json>");
    const report = signArtifact(opts.dir, {
      keyPath: opts.keyPath,
      outPath: opts.outPath,
      force: opts.force
    });
    if (opts.json) {
      writeJson(report);
    } else {
      process.stdout.write("sign: OK\n");
      process.stdout.write(`algorithm: ${report.algorithm}\n`);
      process.stdout.write(`key_id: ${report.key_id}\n`);
      process.stdout.write(`manifest_sha256: ${report.manifest_sha256}\n`);
      process.stdout.write(`signature_file: ${report.signature_file}\n`);
      process.stdout.write(`signature_bytes: ${report.signature_bytes}\n`);
      process.stdout.write(`created_utc: ${report.created_utc}\n`);
    }
    return 0;
  }

  // verify
  if (!opts.publicKeyPath) throw new UsageError("verify requires --public-key <public-key.json>");
  const report = verifyArtifactPq(opts.dir, {
    publicKeyPath: opts.publicKeyPath,
    requirePq: opts.requirePq
  });
  if (opts.json) {
    writeJson(report);
  } else {
    process.stdout.write(`verify: ${report.ok ? "OK" : "FAILED"}\n`);
    process.stdout.write(`algorithm: ${report.algorithm}\n`);
    process.stdout.write(`artifact: ${report.artifact_dir}\n`);
    process.stdout.write(`manifest: ${report.manifest_ok ? "ok" : "invalid"}\n`);
    if (report.manifest_sha256) {
      process.stdout.write(`manifest_sha256: ${report.manifest_sha256}\n`);
    }
    const sigState = !report.signature_present
      ? "missing"
      : report.signature_ok === true
        ? "valid+trusted"
        : "invalid";
    process.stdout.write(`signature: ${sigState}\n`);
    process.stdout.write(`trusted_key_id: ${report.trusted_key_id}\n`);
    if (report.key_id) process.stdout.write(`key_id: ${report.key_id}\n`);
    for (const issue of report.issues) {
      process.stdout.write(`  [${issue.kind}] ${issue.path}: ${issue.detail}\n`);
    }
    for (const note of report.notes) {
      process.stdout.write(`  note: ${note}\n`);
    }
  }
  return report.ok ? 0 : 1;
}

export function main(argv) {
  try {
    return runCli(argv);
  } catch (e) {
    if (e instanceof CliError) {
      process.stderr.write(`error: ${e.message}\n`);
      if (e.showUsage) process.stderr.write(`\n${USAGE}`);
      return e.exitCode;
    }
    // Never echo unexpected error messages: they may include paths or file contents.
    const code = e && (e.code || e.name) ? e.code || e.name : "unknown";
    process.stderr.write(`error: unexpected internal error (${code})\n`);
    return 2;
  }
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
