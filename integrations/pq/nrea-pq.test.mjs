// Tests for integrations/pq/nrea-pq.mjs (experimental ML-DSA-65 manifest signatures).
// Node stdlib only. Uses temp directories; never commits or prints key material.

import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  verify as cryptoVerify
} from "node:crypto";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  symlinkSync,
  writeFileSync
} from "node:fs";
import os from "node:os";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { canonicalManifestBytes, verifyArtifact } from "../javascript/verify-manifest.mjs";
import * as pq from "./nrea-pq.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "..", "..");
const scriptPath = path.join(here, "nrea-pq.mjs");
const envBin = process.env.NREA_BIN ? process.env.NREA_BIN.trim() : "";
const candidateBin =
  envBin || path.join(repoRoot, "target", "release", process.platform === "win32" ? "nrea.exe" : "nrea");
const hasNrea = existsSync(candidateBin);

const PQ_SIG = "nrea-manifest.pq.sig.json";
const MANIFEST = "nrea-manifest.json";
const PUB_FILE = "ml-dsa-65-public.json";
const PRIV_FILE = "ml-dsa-65-private.json";

let tmpRoot = null;
let keyDir = null;
let pubFile = null;
let privFile = null;
let keyId = null;
let otherKeyDir = null;
let otherPubFile = null;
let otherKeyId = null;
let artifactDir = null;
let manifestObj = null;
let canonicalBytes = null;
let manifestSha = null;
let fixtureCounter = 0;

function sha256Hex(data) {
  return createHash("sha256").update(data).digest("hex");
}

function runCli(args, opts = {}) {
  return spawnSync(process.execPath, [scriptPath, ...args], {
    encoding: "utf8",
    cwd: opts.cwd || repoRoot,
    timeout: 60000
  });
}

function runNrea(args) {
  const res = spawnSync(candidateBin, args, { encoding: "utf8", timeout: 60000 });
  assert.equal(res.status, 0, `nrea ${args.join(" ")} failed: ${res.stderr || res.stdout}`);
  return res;
}

function runCliAsync(args, opts = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [scriptPath, ...args], {
      cwd: opts.cwd || repoRoot,
      windowsHide: true
    });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    child.on("error", reject);
    child.on("close", (status, signal) => {
      resolve({ status, signal, stdout, stderr });
    });
  });
}

// Independent expected canonical bytes (serde_json pretty layout, UTF-8 sorted).
function expectedCanonicalBytes(manifest) {
  const sorted = manifest.files
    .map((rec) => ({ path: rec.path, size: rec.size, sha256: rec.sha256 }))
    .sort((a, b) => Buffer.compare(Buffer.from(a.path, "utf8"), Buffer.from(b.path, "utf8")));
  const totalBytes = sorted.reduce((sum, rec) => sum + BigInt(rec.size), 0n);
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
      lines.push(`      "path": ${JSON.stringify(rec.path)},`);
      lines.push(`      "size": ${rec.size},`);
      lines.push(`      "sha256": ${JSON.stringify(rec.sha256)}`);
      lines.push(`    }${index + 1 < sorted.length ? "," : ""}`);
    });
    lines.push("  ]");
  }
  lines.push("}");
  return Buffer.from(`${lines.join("\n")}\n`, "utf8");
}

function escapeNonAsciiJson(text) {
  return text.replace(/[\u007f-\uffff]/g, (ch) => {
    return `\\u${ch.charCodeAt(0).toString(16).padStart(4, "0")}`;
  });
}

function makeArtifact(name, files) {
  fixtureCounter += 1;
  const dir = path.join(tmpRoot, `${name}-${fixtureCounter}`);
  mkdirSync(dir, { recursive: true });
  const entries = [];
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(dir, ...rel.split("/"));
    mkdirSync(path.dirname(abs), { recursive: true });
    const buf = Buffer.isBuffer(content) ? content : Buffer.from(content, "utf8");
    writeFileSync(abs, buf);
    entries.push({ path: rel, size: buf.length, sha256: sha256Hex(buf) });
  }
  const manifest = {
    schema_version: "1.0",
    algorithm: "sha256",
    file_count: entries.length,
    total_bytes: entries.reduce((sum, e) => sum + e.size, 0),
    files: entries
  };
  writeFileSync(path.join(dir, MANIFEST), `${JSON.stringify(manifest, null, 2)}\n`);
  return { dir, manifest };
}

function copyArtifact(src, name) {
  fixtureCounter += 1;
  const dest = path.join(tmpRoot, `${name}-${fixtureCounter}`);
  cpSync(src, dest, { recursive: true });
  return dest;
}

function readSig(dir) {
  return JSON.parse(readFileSync(path.join(dir, PQ_SIG), "utf8"));
}

function writeSig(dir, value) {
  const text = typeof value === "string" ? value : `${JSON.stringify(value, null, 2)}\n`;
  writeFileSync(path.join(dir, PQ_SIG), text);
}

function noTempFiles(dir) {
  return readdirSync(dir).filter((name) => name.includes(".tmp-"));
}

before(() => {
  tmpRoot = mkdtempSync(path.join(os.tmpdir(), "nrea-pq-test-"));
  keyDir = path.join(tmpRoot, "keys");
  const kg = runCli(["keygen", "--out-dir", keyDir, "--json"]);
  assert.equal(kg.status, 0, kg.stderr || kg.stdout);
  pubFile = path.join(keyDir, PUB_FILE);
  privFile = path.join(keyDir, PRIV_FILE);
  keyId = JSON.parse(readFileSync(pubFile, "utf8")).key_id;

  otherKeyDir = path.join(tmpRoot, "other-keys");
  const kg2 = runCli(["keygen", "--out-dir", otherKeyDir, "--json"]);
  assert.equal(kg2.status, 0, kg2.stderr || kg2.stdout);
  otherPubFile = path.join(otherKeyDir, PUB_FILE);
  otherKeyId = JSON.parse(readFileSync(otherPubFile, "utf8")).key_id;

  // Unsorted manifest entries (canonicalization must sort by UTF-8 path bytes).
  const fixture = makeArtifact("main-artifact", {
    "z.txt": "last\n",
    "app.txt": "hello nrea\n",
    "nested/data.bin": Buffer.from([0, 1, 2, 3, 250, 251])
  });
  artifactDir = fixture.dir;
  manifestObj = fixture.manifest;
  canonicalBytes = canonicalManifestBytes(manifestObj);
  manifestSha = sha256Hex(canonicalBytes);

  const signed = runCli(["sign", artifactDir, "--key", privFile, "--json"]);
  assert.equal(signed.status, 0, signed.stderr || signed.stdout);
});

after(() => {
  if (tmpRoot) rmSync(tmpRoot, { recursive: true, force: true });
});

test("capabilities reports ml-dsa-65 support", () => {
  const res = runCli(["capabilities", "--json"]);
  assert.equal(res.status, 0, res.stderr);
  const report = JSON.parse(res.stdout);
  assert.equal(report.algorithm, "ml-dsa-65");
  assert.equal(report.supported, true);
  assert.equal(report.signature_bytes, 3309);
  assert.equal(report.experimental, true);
  assert.equal(pq.probeMlDsaSupport().supported, true);
  const text = runCli(["info"]);
  assert.equal(text.status, 0);
  assert.match(text.stdout, /supported: yes/);
});

test("keygen creates valid ML-DSA-65 key files with deterministic key_id and no leaked material", () => {
  const pub = JSON.parse(readFileSync(pubFile, "utf8"));
  const priv = JSON.parse(readFileSync(privFile, "utf8"));
  assert.equal(pub.schema_version, "1.0");
  assert.equal(pub.algorithm, "ml-dsa-65");
  assert.equal(priv.schema_version, "1.0");
  assert.equal(priv.algorithm, "ml-dsa-65");
  assert.match(pub.key_id, /^[0-9a-f]{16}$/);
  assert.equal(pub.key_id, priv.key_id);
  assert.equal(pub.key_id, keyId);

  const spki = Buffer.from(pub.public_key_spki_hex, "hex");
  assert.equal(pq.computeKeyId(spki), pub.key_id);
  assert.equal(sha256Hex(spki).slice(0, 16), pub.key_id);
  assert.equal(pq.computeKeyId(spki), pq.computeKeyId(Buffer.from(spki)));

  const pkcs8 = Buffer.from(priv.private_key_pkcs8_base64, "base64");
  assert.equal(pkcs8.toString("base64"), priv.private_key_pkcs8_base64);
  const privateKeyObj = createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
  assert.equal(privateKeyObj.asymmetricKeyType, "ml-dsa-65");
  const derivedSpki = createPublicKey(privateKeyObj).export({ type: "spki", format: "der" });
  assert.deepEqual(derivedSpki, spki);

  // Fresh keygen output must not contain private material or absolute paths.
  const freshDir = path.join(tmpRoot, "fresh-keys");
  const res = runCli(["keygen", "--out-dir", freshDir, "--json"]);
  assert.equal(res.status, 0, res.stderr);
  const freshPriv = JSON.parse(readFileSync(path.join(freshDir, PRIV_FILE), "utf8"));
  const combined = `${res.stdout}${res.stderr}`;
  assert.ok(!combined.includes(freshPriv.private_key_pkcs8_base64));
  assert.ok(!combined.includes(freshPriv.private_key_pkcs8_base64.slice(0, 48)));
  assert.ok(!combined.includes("PRIVATE KEY"));
  assert.ok(!combined.includes(tmpRoot));
  assert.ok(!combined.includes(os.tmpdir()));
});

test("keygen fails on existing files without overwriting and leaves no partial pair", () => {
  const beforePub = readFileSync(pubFile);
  const beforePriv = readFileSync(privFile);
  const again = runCli(["keygen", "--out-dir", keyDir]);
  assert.equal(again.status, 2);
  assert.match(again.stderr, /already exists/);
  assert.deepEqual(readFileSync(pubFile), beforePub);
  assert.deepEqual(readFileSync(privFile), beforePriv);

  // Only a public key file already present: fail before creating a private key.
  const partialDir = path.join(tmpRoot, "partial-keys");
  mkdirSync(partialDir);
  writeFileSync(path.join(partialDir, PUB_FILE), "existing\n");
  const partial = runCli(["keygen", "--out-dir", partialDir]);
  assert.equal(partial.status, 2);
  assert.equal(existsSync(path.join(partialDir, PRIV_FILE)), false);
  assert.equal(readFileSync(path.join(partialDir, PUB_FILE), "utf8"), "existing\n");
});

test("sign produces a valid envelope over canonical manifest bytes and verify accepts it", () => {
  const env = readSig(artifactDir);
  assert.equal(env.schema_version, "1.0");
  assert.equal(env.algorithm, "ml-dsa-65");
  assert.equal(env.key_id, keyId);
  const pub = JSON.parse(readFileSync(pubFile, "utf8"));
  assert.equal(env.public_key_spki_hex, pub.public_key_spki_hex);
  assert.equal(env.manifest_sha256, manifestSha);
  assert.match(env.manifest_sha256, /^[0-9a-f]{64}$/);
  assert.equal(typeof env.created_utc, "string");
  assert.ok(!Number.isNaN(Date.parse(env.created_utc)));
  const sigBytes = Buffer.from(env.signature_base64, "base64");
  assert.equal(sigBytes.length, 3309);
  assert.equal(sigBytes.toString("base64"), env.signature_base64);

  // Canonical bytes agree with verify-manifest.mjs and the manifest helper.
  const helper = pq.loadArtifactManifest(artifactDir);
  assert.deepEqual(helper.canonicalBytes, canonicalBytes);
  assert.equal(helper.manifestSha256, manifestSha);
  const pubKeyObj = createPublicKey({
    key: Buffer.from(env.public_key_spki_hex, "hex"),
    format: "der",
    type: "spki"
  });
  assert.equal(cryptoVerify(null, canonicalBytes, pubKeyObj, sigBytes), true);

  // Canonicalization is independent of manifest file order.
  const reordered = { ...manifestObj, files: [...manifestObj.files].reverse() };
  assert.deepEqual(canonicalManifestBytes(reordered), canonicalBytes);
  assert.equal(
    sha256Hex(pq.loadArtifactManifest(artifactDir).canonicalBytes),
    sha256Hex(canonicalManifestBytes(reordered))
  );

  const res = runCli(["verify", artifactDir, "--public-key", pubFile, "--require-pq", "--json"]);
  assert.equal(res.status, 0, res.stderr || res.stdout);
  const report = JSON.parse(res.stdout);
  assert.equal(report.ok, true);
  assert.equal(report.manifest_ok, true);
  assert.equal(report.signature_present, true);
  assert.equal(report.signature_ok, true);
  assert.equal(report.signature_trusted, true);
  assert.equal(report.key_id, keyId);
  assert.equal(report.trusted_key_id, keyId);
  assert.equal(report.manifest_sha256, manifestSha);
  assert.equal(report.file_integrity, "not_checked");
  assert.deepEqual(report.issues, []);
  assert.ok(report.notes.some((n) => n.includes("file integrity")));
});

test("tampered manifest fails; file content changes are left to verify-manifest.mjs", () => {
  // Manifest entry tampered (structurally valid, different canonical bytes).
  const dir = copyArtifact(artifactDir, "tampered-manifest");
  const manifest = JSON.parse(readFileSync(path.join(dir, MANIFEST), "utf8"));
  const replacement = manifest.files[0].sha256 === "0".repeat(64) ? "1".repeat(64) : "0".repeat(64);
  manifest.files[0].sha256 = replacement;
  writeFileSync(path.join(dir, MANIFEST), `${JSON.stringify(manifest, null, 2)}\n`);
  const res = runCli(["verify", dir, "--public-key", pubFile, "--json"]);
  assert.equal(res.status, 1);
  const report = JSON.parse(res.stdout);
  assert.equal(report.ok, false);
  assert.equal(report.manifest_ok, true);
  assert.equal(report.signature_ok, false);
  assert.ok(report.issues.some((i) => i.detail.includes("manifest_sha256")));

  // Invalid manifest JSON fails closed too.
  const bad = copyArtifact(artifactDir, "bad-manifest");
  writeFileSync(path.join(bad, MANIFEST), "{ not json");
  const badRes = runCli(["verify", bad, "--public-key", pubFile]);
  assert.equal(badRes.status, 1);
  assert.match(badRes.stdout, /FAILED/);
  assert.match(badRes.stdout, /manifest_invalid/);

  // Separation: changing an artifact file does not affect PQ signature (manifest unchanged),
  // but verify-manifest.mjs detects the modified file.
  const contentDir = copyArtifact(artifactDir, "modified-content");
  writeFileSync(path.join(contentDir, "app.txt"), "tampered content\n");
  const pqRes = runCli(["verify", contentDir, "--public-key", pubFile, "--require-pq"]);
  assert.equal(pqRes.status, 0, pqRes.stdout);
  const classic = verifyArtifact(contentDir, { requireSignature: false });
  assert.equal(classic.ok, false);
  assert.equal(classic.files_modified, 1);
  // The PQ metadata file is ignored as root nrea-* metadata by verify-manifest.mjs.
  assert.equal(classic.files_unexpected, 0);
});

test("wrong public key fails verification", () => {
  const res = runCli(["verify", artifactDir, "--public-key", otherPubFile, "--json"]);
  assert.equal(res.status, 1);
  const report = JSON.parse(res.stdout);
  assert.equal(report.ok, false);
  assert.equal(report.signature_trusted, false);
  assert.equal(report.trusted_key_id, otherKeyId);
  assert.ok(report.issues.some((i) => i.detail.includes("key_id")));
});

test("tampered signature fails verification", () => {
  const dir = copyArtifact(artifactDir, "tampered-sig");
  const env = readSig(dir);
  const sigBytes = Buffer.from(env.signature_base64, "base64");
  sigBytes[0] ^= 0x01;
  env.signature_base64 = sigBytes.toString("base64");
  writeSig(dir, env);
  const res = runCli(["verify", dir, "--public-key", pubFile, "--json"]);
  assert.equal(res.status, 1);
  const report = JSON.parse(res.stdout);
  assert.equal(report.ok, false);
  assert.equal(report.signature_ok, false);
  assert.ok(report.issues.some((i) => i.detail.includes("verification failed")));
});

test("missing signature is tolerated without --require-pq and fails with it", () => {
  const fixture = makeArtifact("unsigned-artifact", { "a.txt": "a\n" });
  const optional = runCli(["verify", fixture.dir, "--public-key", pubFile, "--json"]);
  assert.equal(optional.status, 0, optional.stderr || optional.stdout);
  const report = JSON.parse(optional.stdout);
  assert.equal(report.ok, true);
  assert.equal(report.manifest_ok, true);
  assert.equal(report.signature_present, false);
  assert.equal(report.signature_ok, null);
  assert.equal(report.signature_trusted, null);
  assert.ok(report.notes.some((n) => n.includes("No post-quantum signature")));

  const required = runCli(["verify", fixture.dir, "--public-key", pubFile, "--require-pq", "--json"]);
  assert.equal(required.status, 1);
  const reqReport = JSON.parse(required.stdout);
  assert.equal(reqReport.ok, false);
  assert.ok(reqReport.issues.some((i) => i.kind === "unsigned"));
});

test("malformed JSON and duplicate keys fail closed", () => {
  const dir = copyArtifact(artifactDir, "malformed-json");
  writeSig(dir, "{not valid json");
  let res = runCli(["verify", dir, "--public-key", pubFile, "--json"]);
  assert.equal(res.status, 1);
  assert.ok(JSON.parse(res.stdout).issues.some((i) => i.detail.includes("parse signature")));

  writeSig(dir, "[]\n");
  res = runCli(["verify", dir, "--public-key", pubFile, "--json"]);
  assert.equal(res.status, 1);
  assert.ok(JSON.parse(res.stdout).issues.some((i) => i.detail.includes("JSON object")));

  const env = readSig(artifactDir);
  const dup = JSON.stringify(env, null, 2).replace(
    '"algorithm": "ml-dsa-65",',
    '"algorithm": "ml-dsa-65",\n  "algorithm": "ml-dsa-65",'
  );
  writeSig(dir, `${dup}\n`);
  res = runCli(["verify", dir, "--public-key", pubFile, "--json"]);
  assert.equal(res.status, 1);
  assert.ok(JSON.parse(res.stdout).issues.some((i) => i.detail.includes("duplicate object key")));

  // UTF-8 BOM is rejected by the strict parser.
  writeSig(dir, `\uFEFF${JSON.stringify(env, null, 2)}\n`);
  res = runCli(["verify", dir, "--public-key", pubFile, "--json"]);
  assert.equal(res.status, 1);
  assert.ok(JSON.parse(res.stdout).issues.some((i) => i.detail.includes("BOM")));
});

test("unsupported algorithm and schema_version fail closed", () => {
  const dir = copyArtifact(artifactDir, "unsupported-alg");
  const env = readSig(dir);
  env.algorithm = "ed25519";
  writeSig(dir, env);
  let res = runCli(["verify", dir, "--public-key", pubFile, "--json"]);
  assert.equal(res.status, 1);
  assert.ok(JSON.parse(res.stdout).issues.some((i) => i.detail.includes("unsupported signature algorithm")));

  env.algorithm = "ml-dsa-65";
  env.schema_version = "2.0";
  writeSig(dir, env);
  res = runCli(["verify", dir, "--public-key", pubFile, "--json"]);
  assert.equal(res.status, 1);
  assert.ok(JSON.parse(res.stdout).issues.some((i) => i.detail.includes("schema_version")));
});

test("oversized signature file, oversized base64 and wrong signature length fail closed", () => {
  const dir = copyArtifact(artifactDir, "oversized-sig");
  writeFileSync(path.join(dir, PQ_SIG), Buffer.alloc(70 * 1024, 0x41));
  let res = runCli(["verify", dir, "--public-key", pubFile, "--json"]);
  assert.equal(res.status, 1);
  assert.ok(JSON.parse(res.stdout).issues.some((i) => i.detail.includes("65536-byte bound")));

  const env = readSig(artifactDir);
  const longEnv = { ...env, signature_base64: "A".repeat(9000) };
  writeSig(dir, longEnv);
  res = runCli(["verify", dir, "--public-key", pubFile, "--json"]);
  assert.equal(res.status, 1);
  assert.ok(JSON.parse(res.stdout).issues.some((i) => i.detail.includes("bad signature_base64")));

  const shortSig = Buffer.alloc(3308, 0x01);
  writeSig(dir, { ...env, signature_base64: shortSig.toString("base64") });
  res = runCli(["verify", dir, "--public-key", pubFile, "--json"]);
  assert.equal(res.status, 1);
  assert.ok(JSON.parse(res.stdout).issues.some((i) => i.detail.includes("must be 3309 bytes")));
});

test("key_id and embedded public key mismatches fail closed", () => {
  const dir = copyArtifact(artifactDir, "key-mismatch");
  const env = readSig(dir);
  const otherId = env.key_id === "0".repeat(16) ? "1".repeat(16) : "0".repeat(16);
  writeSig(dir, { ...env, key_id: otherId });
  let res = runCli(["verify", dir, "--public-key", pubFile, "--json"]);
  assert.equal(res.status, 1);
  assert.ok(JSON.parse(res.stdout).issues.some((i) => i.detail.includes("key_id")));

  // Embedded SPKI hex mismatch (valid hex, same key_id field).
  writeSig(dir, { ...env, public_key_spki_hex: `${env.public_key_spki_hex.slice(0, -2)}00` });
  res = runCli(["verify", dir, "--public-key", pubFile, "--json"]);
  assert.equal(res.status, 1);
  assert.ok(JSON.parse(res.stdout).issues.some((i) => i.detail.includes("public key")));

  // Trusted public key file with a tampered key_id fails closed (exit 2).
  const badKeyFile = path.join(tmpRoot, "bad-pub.json");
  const pub = JSON.parse(readFileSync(pubFile, "utf8"));
  writeFileSync(badKeyFile, `${JSON.stringify({ ...pub, key_id: otherId }, null, 2)}\n`);
  res = runCli(["verify", artifactDir, "--public-key", badKeyFile, "--json"]);
  assert.equal(res.status, 2);
  assert.match(res.stderr, /key_id/);
});

test("sign refuses to overwrite without --force, replaces with --force, and cleans temp files", () => {
  const dir = copyArtifact(artifactDir, "overwrite");
  const sigPath = path.join(dir, PQ_SIG);
  const original = readFileSync(sigPath, "utf8");

  const refused = runCli(["sign", dir, "--key", privFile]);
  assert.equal(refused.status, 2);
  assert.match(refused.stderr, /already exists/);
  assert.equal(readFileSync(sigPath, "utf8"), original);
  assert.deepEqual(noTempFiles(dir), []);

  const forced = runCli(["sign", dir, "--key", privFile, "--force", "--json"]);
  assert.equal(forced.status, 0, forced.stderr || forced.stdout);
  assert.deepEqual(noTempFiles(dir), []);
  const report = JSON.parse(forced.stdout);
  assert.equal(report.ok, true);
  assert.equal(report.signature_bytes, 3309);

  const verified = runCli(["verify", dir, "--public-key", pubFile, "--require-pq"]);
  assert.equal(verified.status, 0, verified.stdout);

  // Custom --out path also works and honors overwrite protection.
  const customOut = path.join(tmpRoot, "custom-pq.sig.json");
  const first = runCli(["sign", dir, "--key", privFile, "--out", customOut, "--json"]);
  assert.equal(first.status, 0, first.stderr || first.stdout);
  assert.equal(existsSync(customOut), true);
  const customOriginal = readFileSync(customOut, "utf8");
  const second = runCli(["sign", dir, "--key", privFile, "--out", customOut]);
  assert.equal(second.status, 2);
  assert.equal(readFileSync(customOut, "utf8"), customOriginal);
});

test("key_id and manifest canonicalization are deterministic across runs", () => {
  const dir1 = copyArtifact(artifactDir, "det-1");
  const dir2 = copyArtifact(artifactDir, "det-2");
  const s1 = runCli(["sign", dir1, "--key", privFile, "--force"]);
  const s2 = runCli(["sign", dir2, "--key", privFile, "--force"]);
  assert.equal(s1.status, 0, s1.stderr);
  assert.equal(s2.status, 0, s2.stderr);
  const e1 = readSig(dir1);
  const e2 = readSig(dir2);
  assert.equal(e1.key_id, keyId);
  assert.equal(e2.key_id, keyId);
  assert.equal(e1.manifest_sha256, manifestSha);
  assert.equal(e2.manifest_sha256, manifestSha);
  assert.equal(e1.public_key_spki_hex, e2.public_key_spki_hex);

  // ML-DSA-65 signing may be hedged (randomized), so signatures can differ while
  // both remain valid over the same canonical bytes.
  const pubKeyObj = createPublicKey({
    key: Buffer.from(e1.public_key_spki_hex, "hex"),
    format: "der",
    type: "spki"
  });
  for (const env of [e1, e2]) {
    const sigBytes = Buffer.from(env.signature_base64, "base64");
    assert.equal(sigBytes.length, 3309);
    assert.equal(cryptoVerify(null, canonicalBytes, pubKeyObj, sigBytes), true);
  }
  assert.equal(runCli(["verify", dir1, "--public-key", pubFile, "--require-pq"]).status, 0);
  assert.equal(runCli(["verify", dir2, "--public-key", pubFile, "--require-pq"]).status, 0);
});

test("symlink outputs are refused (sign and verify)", (t) => {
  const dir = copyArtifact(artifactDir, "symlink");
  const sigPath = path.join(dir, PQ_SIG);
  const target = path.join(tmpRoot, "symlink-target.json");
  writeFileSync(target, readFileSync(sigPath));
  rmSync(sigPath);
  try {
    symlinkSync(target, sigPath, "file");
  } catch (e) {
    // Windows often denies file symlinks without elevation; a directory junction is
    // also a reparse point that lstat reports as a symbolic link and needs no privilege.
    const dirTarget = path.join(tmpRoot, "symlink-target-dir");
    mkdirSync(dirTarget, { recursive: true });
    try {
      symlinkSync(dirTarget, sigPath, "junction");
    } catch (e2) {
      t.skip(`symlink creation not permitted here (${e.code || e2.code || "error"})`);
      return;
    }
  }
  const signed = runCli(["sign", dir, "--key", privFile, "--force"]);
  assert.equal(signed.status, 2);
  assert.match(signed.stderr, /symlink/);
  assert.deepEqual(noTempFiles(dir), []);

  const verified = runCli(["verify", dir, "--public-key", pubFile, "--json"]);
  assert.equal(verified.status, 1);
  assert.ok(JSON.parse(verified.stdout).issues.some((i) => i.detail.includes("symlink")));
});

test("invalid manifests are rejected by sign without writing a signature", () => {
  const cases = [
    ["bad-schema", (m) => ({ ...m, schema_version: "2.0" })],
    ["bad-alg", (m) => ({ ...m, algorithm: "sha512" })],
    ["bad-count", (m) => ({ ...m, file_count: m.file_count + 1 })],
    ["bad-total", (m) => ({ ...m, total_bytes: m.total_bytes + 1 })],
    [
      "bad-sha",
      (m) => ({ ...m, files: [{ ...m.files[0], sha256: "XYZ" }] })
    ],
    [
      "unsafe-path",
      (m) => ({ ...m, files: [{ ...m.files[0], path: "../escape" }] })
    ],
    [
      "duplicate-path",
      (m) => ({ ...m, files: [m.files[0], { ...m.files[0] }], file_count: 2, total_bytes: m.files[0].size * 2 })
    ]
  ];
  for (const [name, mutate] of cases) {
    const fixture = makeArtifact(`invalid-${name}`, { "a.txt": "a\n" });
    const bad = mutate(fixture.manifest);
    writeFileSync(path.join(fixture.dir, MANIFEST), `${JSON.stringify(bad, null, 2)}\n`);
    const res = runCli(["sign", fixture.dir, "--key", privFile, "--json"]);
    assert.equal(res.status, 1, `${name}: ${res.stdout}${res.stderr}`);
    assert.equal(existsSync(path.join(fixture.dir, PQ_SIG)), false, `${name} wrote a signature`);
    assert.deepEqual(noTempFiles(fixture.dir), []);
  }

  // Missing manifest fails signing (exit 1) and verification (exit 1).
  const emptyDir = path.join(tmpRoot, "empty-artifact");
  mkdirSync(emptyDir);
  const signMissing = runCli(["sign", emptyDir, "--key", privFile]);
  assert.equal(signMissing.status, 1);
  assert.match(signMissing.stderr, /manifest/);
  const verifyMissing = runCli(["verify", emptyDir, "--public-key", pubFile]);
  assert.equal(verifyMissing.status, 1);

  // Oversized manifest fails closed.
  const bigDir = path.join(tmpRoot, "big-manifest");
  mkdirSync(bigDir);
  writeFileSync(path.join(bigDir, MANIFEST), Buffer.alloc(16 * 1024 * 1024 + 1, 0x20));
  const bigSign = runCli(["sign", bigDir, "--key", privFile]);
  assert.equal(bigSign.status, 1);
  const bigVerify = runCli(["verify", bigDir, "--public-key", pubFile]);
  assert.equal(bigVerify.status, 1);
});

test("CLI usage and IO errors exit 2", () => {
  assert.equal(runCli([]).status, 2);
  assert.equal(runCli(["--help"]).status, 0);
  assert.equal(runCli(["bogus"]).status, 2);
  assert.equal(runCli(["keygen"]).status, 2);
  assert.equal(runCli(["sign", artifactDir]).status, 2);
  assert.equal(runCli(["sign", "--key", privFile]).status, 2);
  assert.equal(runCli(["verify", artifactDir]).status, 2);
  assert.equal(runCli(["verify", "--public-key", pubFile]).status, 2);
  assert.equal(runCli(["verify", path.join(tmpRoot, "does-not-exist"), "--public-key", pubFile]).status, 2);
  assert.equal(runCli(["sign", path.join(tmpRoot, "does-not-exist"), "--key", privFile]).status, 2);
  assert.equal(runCli(["sign", artifactDir, "--key", path.join(tmpRoot, "no-key.json"), "--force"]).status, 2);
  assert.equal(runCli(["verify", artifactDir, "--public-key", path.join(tmpRoot, "no-key.json")]).status, 2);
  assert.equal(runCli(["sign", artifactDir, "--key", privFile, "--bogus"]).status, 2);
  assert.equal(runCli(["keygen", "--out-dir", keyDir, "--json", "extra"]).status, 2);
});

test("reports never echo absolute paths or private key material", () => {
  const priv = JSON.parse(readFileSync(privFile, "utf8"));
  const dir = copyArtifact(artifactDir, "privacy");
  const sign = runCli(["sign", dir, "--key", privFile, "--force", "--json"]);
  assert.equal(sign.status, 0, sign.stderr);
  const verify = runCli(["verify", dir, "--public-key", pubFile, "--require-pq", "--json"]);
  assert.equal(verify.status, 0, verify.stderr);
  const textVerify = runCli(["verify", dir, "--public-key", pubFile, "--require-pq"]);
  assert.equal(textVerify.status, 0);
  for (const output of [sign.stdout, sign.stderr, verify.stdout, verify.stderr, textVerify.stdout, textVerify.stderr]) {
    assert.ok(!output.includes(priv.private_key_pkcs8_base64));
    assert.ok(!output.includes(priv.private_key_pkcs8_base64.slice(0, 48)));
    assert.ok(!output.includes(tmpRoot));
    assert.ok(!output.includes(os.tmpdir()));
  }
  const report = JSON.parse(verify.stdout);
  assert.equal(Object.keys(report).some((k) => /private/i.test(k)), false);
});

test("sign failure due to bad output path leaves no temp files", () => {
  const dir = copyArtifact(artifactDir, "out-is-dir");
  const asDir = path.join(dir, "outdir");
  mkdirSync(asDir);
  const res = runCli(["sign", dir, "--key", privFile, "--out", asDir, "--force"]);
  assert.equal(res.status, 2);
  assert.match(res.stderr, /not a regular file/);
  assert.deepEqual(noTempFiles(dir), []);
});

test("strict created_utc validation rejects non-ISO and loose dates", () => {
  const dir = copyArtifact(artifactDir, "created-utc");
  const base = readSig(artifactDir);
  const invalid = [
    "2026-01-01",
    "2026-01-01 00:00:00Z",
    "2026-01-01T00:00:00",
    "2026-01-01T00:00:00+00:00",
    "2026-1-1T00:00:00Z",
    "2026-02-30T00:00:00Z",
    "2026-02-29T00:00:00Z",
    "2026-01-01T24:00:00Z",
    "2026-01-01T00:00:00z",
    "not-a-date",
    "2026-01-01T00:00:00.1234567890Z",
    "",
    12345,
    null
  ];
  for (const value of invalid) {
    writeSig(dir, { ...base, created_utc: value });
    const res = runCli(["verify", dir, "--public-key", pubFile, "--json"]);
    assert.equal(res.status, 1, `${JSON.stringify(value)}: ${res.stdout}${res.stderr}`);
    const report = JSON.parse(res.stdout);
    assert.ok(
      report.issues.some((issue) => issue.detail.includes("bad created_utc")),
      `${JSON.stringify(value)} was not rejected as bad created_utc: ${JSON.stringify(report.issues)}`
    );
  }
  for (const value of [
    "2026-01-01T00:00:00Z",
    "2024-02-29T23:59:59.123Z",
    "2026-01-01T00:00:00.123456789Z"
  ]) {
    writeSig(dir, { ...base, created_utc: value });
    const res = runCli(["verify", dir, "--public-key", pubFile, "--json"]);
    assert.equal(res.status, 0, `${value}: ${res.stdout}${res.stderr}`);
  }
});

test("oversized untrusted schema_version and algorithm fields are not echoed unbounded", () => {
  const huge = "Q".repeat(20000);
  const dir = copyArtifact(artifactDir, "oversized-fields");
  const env = readSig(artifactDir);
  for (const [field, label] of [
    ["schema_version", "unsupported signature schema_version"],
    ["algorithm", "unsupported signature algorithm"]
  ]) {
    writeSig(dir, { ...env, [field]: huge });
    const res = runCli(["verify", dir, "--public-key", pubFile, "--json"]);
    assert.equal(res.status, 1, `${field}: ${res.stdout}${res.stderr}`);
    const report = JSON.parse(res.stdout);
    const issue = report.issues.find((item) => item.detail.includes(label));
    assert.ok(issue, `${field}: missing issue ${label}: ${JSON.stringify(report.issues)}`);
    assert.ok(issue.detail.length <= 520, `${field}: detail length ${issue.detail.length}`);
    assert.equal(issue.detail.includes("Q".repeat(120)), false, `${field}: long field echoed`);
    assert.ok(res.stdout.length < 20000, `${field}: report length ${res.stdout.length}`);
    assert.equal(res.stdout.includes("Q".repeat(120)), false, `${field}: long field echoed in report`);
  }

  const manifestFixture = makeArtifact("oversized-manifest-fields", { "a.txt": "a\n" });
  const goodManifest = JSON.parse(
    readFileSync(path.join(manifestFixture.dir, MANIFEST), "utf8")
  );
  for (const [field, label] of [
    ["schema_version", "unsupported manifest schema_version"],
    ["algorithm", "unsupported manifest algorithm"]
  ]) {
    const bad = { ...goodManifest, [field]: huge };
    writeFileSync(path.join(manifestFixture.dir, MANIFEST), JSON.stringify(bad));
    const sign = runCli(["sign", manifestFixture.dir, "--key", privFile, "--json"]);
    assert.equal(sign.status, 1, `${field}: ${sign.stdout}${sign.stderr}`);
    assert.ok(sign.stderr.length < 2000, `${field}: stderr length ${sign.stderr.length}`);
    assert.equal(sign.stderr.includes("Q".repeat(120)), false, `${field}: long field echoed on sign`);
    assert.equal(existsSync(path.join(manifestFixture.dir, PQ_SIG)), false);

    const verify = runCli(["verify", manifestFixture.dir, "--public-key", pubFile, "--json"]);
    assert.equal(verify.status, 1, `${field}: ${verify.stdout}${verify.stderr}`);
    const report = JSON.parse(verify.stdout);
    const issue = report.issues.find((item) => item.detail.includes(label));
    assert.ok(issue, `${field}: missing manifest issue ${label}: ${JSON.stringify(report.issues)}`);
    assert.ok(issue.detail.length <= 520, `${field}: manifest detail length ${issue.detail.length}`);
    assert.equal(verify.stdout.includes("Q".repeat(120)), false, `${field}: long field echoed in verify`);
  }
});

test("Unicode and JSON-escaped manifest paths canonicalize to deterministic bytes", () => {
  const dir = path.join(tmpRoot, "unicode-manifest");
  mkdirSync(dir, { recursive: true });
  const files = [
    { path: "b.txt", size: 1, sha256: "1".repeat(64) },
    { path: "שלום.txt", size: 2, sha256: "2".repeat(64) },
    { path: "é.txt", size: 3, sha256: "3".repeat(64) },
    { path: "🚀.txt", size: 4, sha256: "4".repeat(64) },
    { path: 'quote"name.txt', size: 5, sha256: "5".repeat(64) },
    { path: "dir/世界-数据.txt", size: 6, sha256: "6".repeat(64) }
  ];
  const manifest = {
    schema_version: "1.0",
    algorithm: "sha256",
    file_count: files.length,
    total_bytes: files.reduce((sum, rec) => sum + rec.size, 0),
    files
  };
  const escapedText = `${escapeNonAsciiJson(JSON.stringify(manifest, null, 2))}\n`;
  assert.ok(escapedText.includes("\\u05e9"));
  assert.ok(escapedText.includes('quote\\"name.txt'));
  writeFileSync(path.join(dir, MANIFEST), escapedText);

  const expected = expectedCanonicalBytes(manifest);
  const expectedText = expected.toString("utf8");
  assert.ok(expectedText.includes("שלום.txt"));
  assert.ok(expectedText.includes("🚀.txt"));
  assert.ok(expectedText.includes('"path": "quote\\"name.txt"'));

  const helper = pq.loadArtifactManifest(dir);
  assert.deepEqual(helper.canonicalBytes, expected);
  assert.equal(helper.manifestSha256, sha256Hex(expected));
  assert.deepEqual(canonicalManifestBytes(helper.manifest), expected);

  const sortedPaths = expectedText
    .split(/\r?\n/)
    .filter((line) => line.includes('"path":'))
    .map((line) => JSON.parse(line.trim().replace(/,$/, "").replace(/^"path": /, "")));
  assert.deepEqual(
    sortedPaths,
    [...files]
      .sort((a, b) =>
        Buffer.compare(Buffer.from(a.path, "utf8"), Buffer.from(b.path, "utf8"))
      )
      .map((rec) => rec.path)
  );

  const signed = runCli(["sign", dir, "--key", privFile, "--json"]);
  assert.equal(signed.status, 0, signed.stderr || signed.stdout);
  assert.equal(JSON.parse(signed.stdout).manifest_sha256, sha256Hex(expected));
  const verified = runCli(["verify", dir, "--public-key", pubFile, "--require-pq", "--json"]);
  assert.equal(verified.status, 0, verified.stderr || verified.stdout);
  assert.equal(JSON.parse(verified.stdout).manifest_sha256, sha256Hex(expected));
});

test("concurrent sign without --force is no-clobber and atomic", async () => {
  for (let iteration = 0; iteration < 3; iteration += 1) {
    const dir = copyArtifact(artifactDir, `no-clobber-race-${iteration}`);
    rmSync(path.join(dir, PQ_SIG));
    const results = await Promise.all([
      runCliAsync(["sign", dir, "--key", privFile, "--json"]),
      runCliAsync(["sign", dir, "--key", privFile, "--json"])
    ]);
    const statuses = results.map((res) => res.status).sort((a, b) => a - b);
    assert.deepEqual(
      statuses,
      [0, 2],
      `iteration ${iteration}: ${JSON.stringify(results)}`
    );
    const loser = results.find((res) => res.status === 2);
    assert.match(loser.stderr, /already exists/);
    assert.deepEqual(noTempFiles(dir), []);
    const env = readSig(dir);
    assert.equal(env.key_id, keyId);
    assert.equal(Buffer.from(env.signature_base64, "base64").length, 3309);
    const verified = runCli(["verify", dir, "--public-key", pubFile, "--require-pq"]);
    assert.equal(verified.status, 0, verified.stdout + verified.stderr);
  }
});

test("real nrea protect artifact with Unicode filenames matches deterministic canonical bytes", { skip: !hasNrea }, () => {
  const srcDir = path.join(tmpRoot, "nrea-unicode-src");
  mkdirSync(path.join(srcDir, "世界"), { recursive: true });
  writeFileSync(path.join(srcDir, "שלום.txt"), "hello unicode\n");
  writeFileSync(path.join(srcDir, "世界", "数据-🚀.bin"), Buffer.from([1, 2, 3, 255]));
  const outDir = path.join(tmpRoot, "nrea-unicode-protected");
  runNrea(["protect", srcDir, "--output", outDir, "--no-config"]);

  const manifest = JSON.parse(readFileSync(path.join(outDir, MANIFEST), "utf8"));
  const paths = manifest.files.map((rec) => rec.path);
  assert.ok(paths.includes("שלום.txt"));
  assert.ok(paths.includes("世界/数据-🚀.bin"));

  const expected = expectedCanonicalBytes(manifest);
  const helper = pq.loadArtifactManifest(outDir);
  assert.deepEqual(helper.canonicalBytes, expected);
  assert.equal(helper.manifestSha256, sha256Hex(expected));

  const signed = runCli(["sign", outDir, "--key", privFile, "--json"]);
  assert.equal(signed.status, 0, signed.stderr || signed.stdout);
  assert.equal(JSON.parse(signed.stdout).manifest_sha256, sha256Hex(expected));
  const verified = runCli(["verify", outDir, "--public-key", pubFile, "--require-pq"]);
  assert.equal(verified.status, 0, verified.stdout + verified.stderr);
});

test("real nrea protect artifact can be signed and verified", { skip: !hasNrea }, () => {
  const srcDir = path.join(tmpRoot, "nrea-src");
  mkdirSync(path.join(srcDir, "nested"), { recursive: true });
  writeFileSync(path.join(srcDir, "app.txt"), "hello nrea pq\n");
  writeFileSync(path.join(srcDir, "nested", "data.bin"), Buffer.from([9, 8, 7, 0, 255]));
  const outDir = path.join(tmpRoot, "nrea-protected");
  runNrea(["protect", srcDir, "--output", outDir, "--no-config"]);

  const signed = runCli(["sign", outDir, "--key", privFile, "--json"]);
  assert.equal(signed.status, 0, signed.stderr || signed.stdout);
  const verified = runCli(["verify", outDir, "--public-key", pubFile, "--require-pq", "--json"]);
  assert.equal(verified.status, 0, verified.stderr || verified.stdout);
  const report = JSON.parse(verified.stdout);
  assert.equal(report.ok, true);
  assert.equal(report.signature_ok, true);
  assert.equal(report.manifest_ok, true);
  assert.equal(report.signature_trusted, true);

  // Classic verifier still accepts the artifact and ignores the PQ metadata file.
  const classic = verifyArtifact(outDir);
  assert.equal(classic.ok, true);
  assert.equal(classic.manifest_ok, true);
  assert.equal(classic.files_expected, 2);
  assert.equal(classic.files_verified, 2);
  assert.equal(classic.files_unexpected, 0);
  assert.deepEqual(classic.issues, []);
});
