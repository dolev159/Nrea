#!/usr/bin/env node
// NREA experimental post-quantum hybrid file envelope (Node >= 24 stdlib only).
//
// Combines ML-KEM-768 (NIST FIPS 203 key encapsulation) with HKDF-SHA256 and
// AES-256-GCM into a bounded, authenticated envelope for small files/messages.
// This is a separate experimental integration; it does not change the Rust
// `nrea assets` chunked AES-256-GCM format or Ed25519 manifest signatures.
//
// Defensive scope: local encryption/decryption only. No network, no shell, no
// key exfiltration, no anti-debug or analyzer interference. Client-side keys and
// decrypted data remain extractable at runtime; this is not DRM and not an
// absolute protection claim.

import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  decapsulate,
  encapsulate,
  generateKeyPairSync,
  hkdfSync,
  randomBytes
} from "node:crypto";
import {
  closeSync,
  constants as fsConstants,
  existsSync,
  fstatSync,
  linkSync,
  lstatSync,
  mkdirSync,
  openSync,
  readSync,
  renameSync,
  rmSync,
  unlinkSync,
  writeFileSync
} from "node:fs";
import { isPlainObject, parseJsonStrict } from "../pq/nrea-pq.mjs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

export const ENVELOPE_MAGIC = Buffer.from("NREAPQ1\0", "ascii");
export const ENVELOPE_VERSION = 1;
export const ENVELOPE_ALGORITHM_ID = 1;
export const ENVELOPE_ALGORITHM = "ml-kem-768+hkdf-sha256+aes-256-gcm";
export const KEY_ALGORITHM = "ml-kem-768";
export const KEY_ID_BYTES = 16;
export const NONCE_BYTES = 12;
export const TAG_BYTES = 16;
export const ML_KEM_768_CIPHERTEXT_BYTES = 1088;
export const MAX_INPUT_BYTES = 64 * 1024 * 1024;
export const MAX_ENVELOPE_BYTES = MAX_INPUT_BYTES + 64 * 1024;
export const MAX_KEY_FILE_BYTES = 64 * 1024;
export const MAX_JSON_DEPTH = 16;

const HEADER_PREFIX_BYTES = ENVELOPE_MAGIC.length + 1 + 1 + 1 + KEY_ID_BYTES;
const FIXED_HEADER_BYTES = HEADER_PREFIX_BYTES + 4 + ML_KEM_768_CIPHERTEXT_BYTES + NONCE_BYTES + 8;
const HKDF_INFO = Buffer.from("nrea-pq-envelope-v1", "utf8");
const HEX32 = /^[0-9a-f]{32}$/;

export class EnvelopeError extends Error {
  constructor(message, code = "envelope_error") {
    super(message);
    this.name = "EnvelopeError";
    this.code = code;
  }
}

const USAGE = `Usage: node nrea-pq-envelope.mjs <command> [options]

Commands:
  keygen --out-dir <dir> [--force]
  seal <input-file> --public-key <key.json> --out <envelope.nreapq> [--force] [--json]
  open <envelope.nreapq> --private-key <key.json> --out <output-file> [--force] [--json]
  inspect <envelope.nreapq> [--json]
  capabilities [--json]

Exit codes: 0 ok, 1 envelope/authentication failure, 2 usage or IO error.
`;

function ensureMlKemSupport() {
  if (typeof encapsulate !== "function" || typeof decapsulate !== "function") {
    throw new EnvelopeError("this Node runtime does not expose ML-KEM encapsulate/decapsulate", "unsupported-runtime");
  }
}

function sha256Hex(data) {
  return createHash("sha256").update(data).digest("hex");
}

function keyIdFromSpki(spkiDer) {
  return sha256Hex(spkiDer).slice(0, KEY_ID_BYTES * 2);
}

function lstatSafe(filePath) {
  try {
    return lstatSync(filePath);
  } catch (error) {
    if (error && error.code === "ENOENT") return null;
    throw new EnvelopeError(`cannot stat path (${(error && error.code) || "io"})`, "io");
  }
}

export function readBoundedRegularFile(filePath, label, maxBytes) {
  if (typeof filePath !== "string" || filePath.length === 0 || filePath.includes("\0")) {
    throw new EnvelopeError(`${label} path is invalid`, "invalid-path");
  }
  const pre = lstatSafe(filePath);
  if (!pre) throw new EnvelopeError(`${label} not found`, "io");
  if (pre.isSymbolicLink()) throw new EnvelopeError(`${label} must not be a symlink`, "symlink-refused");
  if (!pre.isFile()) throw new EnvelopeError(`${label} is not a regular file`, "not-a-file");
  if (pre.size > maxBytes) throw new EnvelopeError(`${label} exceeds ${maxBytes}-byte bound`, "bounds-exceeded");
  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let fd;
  try {
    fd = openSync(filePath, flags);
  } catch (error) {
    if (error && error.code === "ELOOP") {
      throw new EnvelopeError(`${label} must not be a symlink`, "symlink-refused");
    }
    if (error && error.code === "ENOENT") {
      throw new EnvelopeError(`${label} not found`, "io");
    }
    throw new EnvelopeError(`cannot open ${label} (${(error && error.code) || "io"})`, "io");
  }
  try {
    let st;
    try {
      st = fstatSync(fd);
    } catch (error) {
      throw new EnvelopeError(`cannot stat ${label} (${(error && error.code) || "io"})`, "io");
    }
    if (!st.isFile()) throw new EnvelopeError(`${label} is not a regular file`, "not-a-file");
    if (st.size > maxBytes) throw new EnvelopeError(`${label} exceeds ${maxBytes}-byte bound`, "bounds-exceeded");
    const chunks = [];
    let total = 0;
    const buf = Buffer.allocUnsafe(Math.max(1, Math.min(64 * 1024, maxBytes + 1)));
    for (;;) {
      let n;
      try {
        n = readSync(fd, buf, 0, buf.length, null);
      } catch (error) {
        throw new EnvelopeError(`cannot read ${label} (${(error && error.code) || "io"})`, "io");
      }
      if (n === 0) break;
      total += n;
      if (total > maxBytes) throw new EnvelopeError(`${label} exceeds ${maxBytes}-byte bound`, "bounds-exceeded");
      chunks.push(Buffer.from(buf.subarray(0, n)));
    }
    return Buffer.concat(chunks, total);
  } finally {
    try {
      closeSync(fd);
    } catch {
      // best effort close
    }
  }
}

function checkDestination(filePath, force, label = "output") {
  const st = lstatSafe(filePath);
  if (!st) return false;
  if (st.isSymbolicLink()) throw new EnvelopeError(`refusing to overwrite a symlink ${label}`, "symlink-refused");
  if (!st.isFile()) throw new EnvelopeError(`${label} path exists and is not a regular file`, "not-a-file");
  if (!force) throw new EnvelopeError("output file already exists (use --force to overwrite)", "exists");
  return true;
}

function writeAtomic(filePath, data, force, mode = 0o644) {
  const dir = path.dirname(filePath);
  let dirStat;
  try {
    dirStat = lstatSync(dir);
  } catch (error) {
    if (error && error.code === "ENOENT") throw new EnvelopeError("output directory does not exist", "missing-dir");
    throw new EnvelopeError(`cannot access output directory (${(error && error.code) || "io"})`, "io");
  }
  if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
    throw new EnvelopeError("output directory is not a real directory", "not-a-file");
  }
  checkDestination(filePath, force);
  const tmp = path.join(dir, `.nrea-pq-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}.tmp`);
  try {
    writeFileSync(tmp, data, { flag: "wx", mode });
    if (force) {
      try {
        renameSync(tmp, filePath);
      } catch (error) {
        throw new EnvelopeError(`cannot finalize output (${(error && error.code) || "io"})`, "io");
      }
    } else {
      try {
        linkSync(tmp, filePath);
      } catch (error) {
        if (error && error.code === "EEXIST") {
          throw new EnvelopeError("output file already exists (use --force to overwrite)", "exists");
        }
        throw new EnvelopeError(`cannot finalize output (${(error && error.code) || "io"})`, "io");
      }
      try {
        unlinkSync(tmp);
      } catch {
        // temp cleanup in finally
      }
    }
  } catch (error) {
    if (error instanceof EnvelopeError) throw error;
    throw new EnvelopeError(`cannot write output (${(error && error.code) || "io"})`, "io");
  } finally {
    try {
      rmSync(tmp, { force: true });
    } catch {
      // best effort cleanup
    }
  }
}

function parseStrictJsonFile(filePath, label, maxBytes) {
  const bytes = readBoundedRegularFile(filePath, label, maxBytes);
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    throw new EnvelopeError(`${label} must not contain a BOM`, "invalid-key");
  }
  let parsed;
  try {
    parsed = parseJsonStrict(bytes);
  } catch (error) {
    throw new EnvelopeError(`${label} is not valid JSON: ${String(error.message).slice(0, 200)}`, "invalid-key");
  }
  if (!isPlainObject(parsed)) {
    throw new EnvelopeError(`${label} must be a JSON object`, "invalid-key");
  }
  return parsed;
}

function decodeBase64Strict(value, label) {
  if (typeof value !== "string" || value.length === 0 || value.length > MAX_KEY_FILE_BYTES * 2) {
    throw new EnvelopeError(`${label} must be a bounded base64 string`, "invalid-key");
  }
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(value) || value.length % 4 !== 0) {
    throw new EnvelopeError(`${label} is not valid base64`, "invalid-key");
  }
  const decoded = Buffer.from(value, "base64");
  if (decoded.toString("base64") !== value) {
    throw new EnvelopeError(`${label} is not canonical base64`, "invalid-key");
  }
  return decoded;
}

export function loadPublicKeyFile(filePath) {
  ensureMlKemSupport();
  const parsed = parseStrictJsonFile(filePath, "public key file", MAX_KEY_FILE_BYTES);
  if (parsed.schema_version !== "1.0") throw new EnvelopeError("unsupported public key schema_version", "invalid-key");
  if (parsed.algorithm !== KEY_ALGORITHM) throw new EnvelopeError("unsupported public key algorithm", "invalid-key");
  const spki = decodeBase64Strict(parsed.public_key_spki_base64, "public_key_spki_base64");
  let key;
  try {
    key = createPublicKey({ key: spki, format: "der", type: "spki" });
  } catch {
    throw new EnvelopeError("public key DER could not be parsed", "invalid-key");
  }
  if (key.asymmetricKeyType !== KEY_ALGORITHM) throw new EnvelopeError("public key is not ML-KEM-768", "invalid-key");
  const keyId = keyIdFromSpki(spki);
  if (typeof parsed.key_id !== "string" || !HEX32.test(parsed.key_id) || parsed.key_id !== keyId) {
    throw new EnvelopeError("public key_id does not match the public key", "invalid-key");
  }
  return { key, keyId };
}

export function loadPrivateKeyFile(filePath) {
  ensureMlKemSupport();
  const parsed = parseStrictJsonFile(filePath, "private key file", MAX_KEY_FILE_BYTES);
  if (parsed.schema_version !== "1.0") throw new EnvelopeError("unsupported private key schema_version", "invalid-key");
  if (parsed.algorithm !== KEY_ALGORITHM) throw new EnvelopeError("unsupported private key algorithm", "invalid-key");
  const pkcs8 = decodeBase64Strict(parsed.private_key_pkcs8_base64, "private_key_pkcs8_base64");
  let key;
  try {
    key = createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
  } catch {
    throw new EnvelopeError("private key DER could not be parsed", "invalid-key");
  }
  if (key.asymmetricKeyType !== KEY_ALGORITHM) throw new EnvelopeError("private key is not ML-KEM-768", "invalid-key");
  const derivedPublic = createPublicKey(key);
  const spki = derivedPublic.export({ type: "spki", format: "der" });
  const keyId = keyIdFromSpki(spki);
  if (typeof parsed.key_id !== "string" || !HEX32.test(parsed.key_id) || parsed.key_id !== keyId) {
    throw new EnvelopeError("private key_id does not match the private key", "invalid-key");
  }
  return { key, keyId };
}

export function generateKeyPair() {
  ensureMlKemSupport();
  const { publicKey, privateKey } = generateKeyPairSync(KEY_ALGORITHM);
  const spki = publicKey.export({ type: "spki", format: "der" });
  const pkcs8 = privateKey.export({ type: "pkcs8", format: "der" });
  const keyId = keyIdFromSpki(spki);
  return {
    keyId,
    publicKeyJson: {
      schema_version: "1.0",
      algorithm: KEY_ALGORITHM,
      key_id: keyId,
      public_key_spki_base64: spki.toString("base64")
    },
    privateKeyJson: {
      schema_version: "1.0",
      algorithm: KEY_ALGORITHM,
      key_id: keyId,
      public_key_spki_base64: spki.toString("base64"),
      private_key_pkcs8_base64: pkcs8.toString("base64")
    }
  };
}

function deriveAesKey(sharedKey, aad) {
  const salt = createHash("sha256").update(aad).digest();
  const out = hkdfSync("sha256", sharedKey, salt, HKDF_INFO, 32);
  return Buffer.from(out);
}

export function sealBuffer(plaintext, publicKeyInfo) {
  ensureMlKemSupport();
  if (!Buffer.isBuffer(plaintext)) throw new EnvelopeError("plaintext must be a Buffer", "invalid-input");
  if (plaintext.length > MAX_INPUT_BYTES) {
    throw new EnvelopeError(`input exceeds ${MAX_INPUT_BYTES}-byte bound`, "bounds-exceeded");
  }
  const { keyId } = publicKeyInfo;
  if (typeof keyId !== "string" || !HEX32.test(keyId)) throw new EnvelopeError("invalid key id", "invalid-key");
  const { sharedKey, ciphertext: kemCiphertext } = encapsulate(publicKeyInfo.key);
  if (!Buffer.isBuffer(kemCiphertext) || kemCiphertext.length !== ML_KEM_768_CIPHERTEXT_BYTES) {
    throw new EnvelopeError("unexpected ML-KEM-768 ciphertext length", "crypto-error");
  }
  if (!(sharedKey instanceof Uint8Array)) {
    throw new EnvelopeError("unexpected ML-KEM shared key", "crypto-error");
  }
  const nonce = randomBytes(NONCE_BYTES);
  const ciphertextLen = plaintext.length + TAG_BYTES;
  const header = Buffer.alloc(FIXED_HEADER_BYTES);
  let offset = 0;
  ENVELOPE_MAGIC.copy(header, offset);
  offset += ENVELOPE_MAGIC.length;
  header.writeUInt8(ENVELOPE_VERSION, offset);
  offset += 1;
  header.writeUInt8(ENVELOPE_ALGORITHM_ID, offset);
  offset += 1;
  header.writeUInt8(KEY_ID_BYTES, offset);
  offset += 1;
  Buffer.from(keyId, "hex").copy(header, offset);
  offset += KEY_ID_BYTES;
  header.writeUInt32LE(kemCiphertext.length, offset);
  offset += 4;
  Buffer.from(kemCiphertext).copy(header, offset);
  offset += ML_KEM_768_CIPHERTEXT_BYTES;
  nonce.copy(header, offset);
  offset += NONCE_BYTES;
  header.writeBigUInt64LE(BigInt(ciphertextLen), offset);
  offset += 8;
  if (offset !== FIXED_HEADER_BYTES) throw new EnvelopeError("internal header size mismatch", "crypto-error");

  const aesKey = deriveAesKey(Buffer.from(sharedKey), header);
  const cipher = createCipheriv("aes-256-gcm", aesKey, nonce);
  cipher.setAAD(header);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  if (ciphertext.length !== ciphertextLen) throw new EnvelopeError("internal ciphertext size mismatch", "crypto-error");
  return Buffer.concat([header, ciphertext]);
}

export function inspectEnvelopeBuffer(envelope) {
  if (!Buffer.isBuffer(envelope)) throw new EnvelopeError("envelope must be a Buffer", "invalid-input");
  if (envelope.length < FIXED_HEADER_BYTES) throw new EnvelopeError("envelope is truncated", "invalid-envelope");
  if (envelope.length > MAX_ENVELOPE_BYTES) throw new EnvelopeError("envelope exceeds size bound", "bounds-exceeded");
  if (!envelope.subarray(0, ENVELOPE_MAGIC.length).equals(ENVELOPE_MAGIC)) {
    throw new EnvelopeError("bad envelope magic", "invalid-envelope");
  }
  let offset = ENVELOPE_MAGIC.length;
  const version = envelope.readUInt8(offset);
  offset += 1;
  if (version !== ENVELOPE_VERSION) throw new EnvelopeError("unsupported envelope version", "invalid-envelope");
  const algorithmId = envelope.readUInt8(offset);
  offset += 1;
  if (algorithmId !== ENVELOPE_ALGORITHM_ID) throw new EnvelopeError("unsupported envelope algorithm", "invalid-envelope");
  const keyIdLen = envelope.readUInt8(offset);
  offset += 1;
  if (keyIdLen !== KEY_ID_BYTES) throw new EnvelopeError("unexpected key id length", "invalid-envelope");
  const keyId = envelope.subarray(offset, offset + KEY_ID_BYTES).toString("hex");
  offset += KEY_ID_BYTES;
  const kemCiphertextLen = envelope.readUInt32LE(offset);
  offset += 4;
  if (kemCiphertextLen !== ML_KEM_768_CIPHERTEXT_BYTES) {
    throw new EnvelopeError("unexpected ML-KEM ciphertext length", "invalid-envelope");
  }
  offset += kemCiphertextLen;
  const nonce = Buffer.from(envelope.subarray(offset, offset + NONCE_BYTES));
  offset += NONCE_BYTES;
  const ciphertextLenBig = envelope.readBigUInt64LE(offset);
  offset += 8;
  if (ciphertextLenBig > BigInt(MAX_ENVELOPE_BYTES) || ciphertextLenBig < BigInt(TAG_BYTES)) {
    throw new EnvelopeError("envelope ciphertext length is out of bounds", "invalid-envelope");
  }
  const ciphertextLen = Number(ciphertextLenBig);
  if (offset + ciphertextLen !== envelope.length) {
    throw new EnvelopeError("envelope length does not match header", "invalid-envelope");
  }
  return {
    version,
    algorithm: ENVELOPE_ALGORITHM,
    key_id: keyId,
    kem_ciphertext_bytes: kemCiphertextLen,
    ciphertext_bytes: ciphertextLen,
    plaintext_bytes: ciphertextLen - TAG_BYTES,
    header: envelope.subarray(0, offset),
    ciphertext: envelope.subarray(offset),
    nonce
  };
}

export function openBuffer(envelope, privateKeyInfo) {
  ensureMlKemSupport();
  const info = inspectEnvelopeBuffer(envelope);
  if (info.key_id !== privateKeyInfo.keyId) {
    throw new EnvelopeError("envelope key_id does not match the private key", "wrong-key");
  }
  let sharedKey;
  try {
    const kemCiphertext = info.header.subarray(
      HEADER_PREFIX_BYTES + 4,
      HEADER_PREFIX_BYTES + 4 + ML_KEM_768_CIPHERTEXT_BYTES
    );
    sharedKey = Buffer.from(decapsulate(privateKeyInfo.key, kemCiphertext));
  } catch {
    throw new EnvelopeError("ML-KEM decapsulation failed", "crypto-error");
  }
  if (sharedKey.length !== 32) throw new EnvelopeError("unexpected shared key length", "crypto-error");
  const aesKey = deriveAesKey(sharedKey, info.header);
  const tag = info.ciphertext.subarray(info.ciphertext.length - TAG_BYTES);
  const body = info.ciphertext.subarray(0, info.ciphertext.length - TAG_BYTES);
  try {
    const decipher = createDecipheriv("aes-256-gcm", aesKey, info.nonce);
    decipher.setAAD(info.header);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(body), decipher.final()]);
  } catch {
    throw new EnvelopeError("envelope authentication failed", "auth-failed");
  }
}

function parseArgs(argv) {
  const args = [];
  const options = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === "--json") {
      options.json = true;
    } else if (token === "--force") {
      options.force = true;
    } else if (token === "-h" || token === "--help") {
      options.help = true;
    } else if (token.startsWith("--")) {
      const key = token.slice(2);
      const value = argv[i + 1];
      if (value === undefined || value.startsWith("--")) throw new EnvelopeError(`missing value for --${key}`, "usage");
      options[key] = value;
      i += 1;
    } else {
      args.push(token);
    }
  }
  return { args, options };
}

function requireOption(options, name) {
  const value = options[name];
  if (typeof value !== "string" || value.length === 0) throw new EnvelopeError(`missing --${name}`, "usage");
  return value;
}

const COMMAND_SPECS = {
  capabilities: { positionals: 1, options: ["json"] },
  keygen: { positionals: 1, options: ["out-dir", "force", "json"] },
  seal: { positionals: 2, options: ["public-key", "out", "force", "json"] },
  open: { positionals: 2, options: ["private-key", "out", "force", "json"] },
  inspect: { positionals: 2, options: ["json"] }
};

function validateCommandArgs(command, args, options) {
  const spec = COMMAND_SPECS[command];
  if (!spec) throw new EnvelopeError(`unknown command: ${command}`, "usage");
  if (args.length !== spec.positionals) throw new EnvelopeError("unexpected positional arguments", "usage");
  for (const key of Object.keys(options)) {
    if (!spec.options.includes(key)) throw new EnvelopeError(`unknown option: --${key}`, "usage");
  }
}

export function runCli(argv) {
  const { args, options } = parseArgs(argv);
  const command = args[0];
  if (options.help || !command) {
    process.stdout.write(USAGE);
    return options.help ? 0 : 2;
  }
  validateCommandArgs(command, args, options);
  if (command === "capabilities") {
    ensureMlKemSupport();
    const result = {
      measurement: "MEASURED",
      node_version: process.version,
      key_algorithm: KEY_ALGORITHM,
      envelope_algorithm: ENVELOPE_ALGORITHM,
      max_input_bytes: MAX_INPUT_BYTES,
      experimental: true
    };
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    return 0;
  }
  if (command === "keygen") {
    const outDir = requireOption(options, "out-dir");
    const pair = generateKeyPair();
    const dirStat = lstatSafe(outDir);
    if (dirStat) {
      if (dirStat.isSymbolicLink()) throw new EnvelopeError("refusing symlink output directory", "symlink-refused");
      if (!dirStat.isDirectory()) throw new EnvelopeError("output directory path is not a directory", "not-a-file");
    } else {
      try {
        mkdirSync(outDir, { recursive: true });
      } catch (error) {
        throw new EnvelopeError(`cannot create output directory (${(error && error.code) || "io"})`, "io");
      }
    }
    const pubPath = path.join(outDir, "nrea-pq-kem-public.json");
    const privPath = path.join(outDir, "nrea-pq-kem-private.json");
    const force = Boolean(options.force);
    const pubExisted = lstatSafe(pubPath) !== null;
    const privExisted = lstatSafe(privPath) !== null;
    checkDestination(pubPath, force, "public key");
    checkDestination(privPath, force, "private key");
    const pubBefore = pubExisted ? readBoundedRegularFile(pubPath, "public key", MAX_KEY_FILE_BYTES) : null;
    const privBefore = privExisted ? readBoundedRegularFile(privPath, "private key", MAX_KEY_FILE_BYTES) : null;
    try {
      writeAtomic(pubPath, `${JSON.stringify(pair.publicKeyJson, null, 2)}\n`, force, 0o644);
      writeAtomic(privPath, `${JSON.stringify(pair.privateKeyJson, null, 2)}\n`, force, 0o600);
    } catch (error) {
      // Roll back the public key if the private-key write/replace failed so a
      // mismatched keypair is never left behind.
      try {
        if (pubBefore !== null) writeAtomic(pubPath, pubBefore, true, 0o644);
        else rmSync(pubPath, { force: true });
      } catch {
        // best effort rollback; original error is reported
      }
      try {
        if (privBefore !== null) writeAtomic(privPath, privBefore, true, 0o600);
        else rmSync(privPath, { force: true });
      } catch {
        // best effort rollback
      }
      throw error;
    }
    if (options.json) {
      process.stdout.write(`${JSON.stringify({ key_id: pair.keyId, public_key_file: "nrea-pq-kem-public.json", private_key_file: "nrea-pq-kem-private.json" })}\n`);
    } else {
      process.stdout.write(`key_id: ${pair.keyId}\npublic: nrea-pq-kem-public.json\nprivate: nrea-pq-kem-private.json\n`);
    }
    return 0;
  }
  if (command === "seal") {
    const inputPath = args[1];
    if (!inputPath) throw new EnvelopeError("missing input file", "usage");
    const publicKeyPath = requireOption(options, "public-key");
    const outPath = requireOption(options, "out");
    const plaintext = readBoundedRegularFile(inputPath, "input file", MAX_INPUT_BYTES);
    const pub = loadPublicKeyFile(publicKeyPath);
    const envelope = sealBuffer(plaintext, pub);
    writeAtomic(outPath, envelope, Boolean(options.force), 0o644);
    const summary = {
      ok: true,
      key_id: pub.keyId,
      plaintext_bytes: plaintext.length,
      envelope_bytes: envelope.length,
      algorithm: ENVELOPE_ALGORITHM
    };
    process.stdout.write(`${JSON.stringify(summary, null, options.json ? 2 : 0)}\n`);
    return 0;
  }
  if (command === "open") {
    const envelopePath = args[1];
    if (!envelopePath) throw new EnvelopeError("missing envelope file", "usage");
    const privateKeyPath = requireOption(options, "private-key");
    const outPath = requireOption(options, "out");
    const envelope = readBoundedRegularFile(envelopePath, "envelope file", MAX_ENVELOPE_BYTES);
    const priv = loadPrivateKeyFile(privateKeyPath);
    const plaintext = openBuffer(envelope, priv);
    writeAtomic(outPath, plaintext, Boolean(options.force), 0o600);
    const summary = {
      ok: true,
      key_id: priv.keyId,
      plaintext_bytes: plaintext.length,
      envelope_bytes: envelope.length,
      algorithm: ENVELOPE_ALGORITHM
    };
    process.stdout.write(`${JSON.stringify(summary, null, options.json ? 2 : 0)}\n`);
    return 0;
  }
  if (command === "inspect") {
    const envelopePath = args[1];
    if (!envelopePath) throw new EnvelopeError("missing envelope file", "usage");
    const envelope = readBoundedRegularFile(envelopePath, "envelope file", MAX_ENVELOPE_BYTES);
    const info = inspectEnvelopeBuffer(envelope);
    const summary = {
      version: info.version,
      algorithm: info.algorithm,
      key_id: info.key_id,
      kem_ciphertext_bytes: info.kem_ciphertext_bytes,
      ciphertext_bytes: info.ciphertext_bytes,
      plaintext_bytes: info.plaintext_bytes
    };
    process.stdout.write(`${JSON.stringify(summary, null, options.json ? 2 : 0)}\n`);
    return 0;
  }
  throw new EnvelopeError(`unknown command: ${command}`, "usage");
}

function isMain() {
  try {
    return process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
  } catch {
    return false;
  }
}

if (isMain()) {
  try {
    const code = runCli(process.argv.slice(2));
    process.exitCode = code;
  } catch (error) {
    const message = error instanceof EnvelopeError ? error.message : "unexpected error";
    process.stderr.write(`error: ${message}\n`);
    const usageOrIo = new Set([
      "usage",
      "missing-dir",
      "exists",
      "io",
      "invalid-key",
      "invalid-path",
      "symlink-refused",
      "not-a-file",
      "bounds-exceeded",
      "unsupported-runtime"
    ]);
    process.exitCode = error instanceof EnvelopeError && usageOrIo.has(error.code) ? 2 : 1;
  }
}
