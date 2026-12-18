import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { spawnSync } from "node:child_process";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync
} from "node:fs";
import os from "node:os";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { canonicalManifestBytes, hashFileBounded, verifyArtifact } from "./verify-manifest.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "..", "..");
const scriptPath = path.join(here, "verify-manifest.mjs");
const envBin = process.env.NREA_BIN ? process.env.NREA_BIN.trim() : "";
const candidateBin = envBin || path.join(repoRoot, "target", "release", process.platform === "win32" ? "nrea.exe" : "nrea");
const hasNrea = existsSync(candidateBin);

let tmpRoot = null;
let fixtureDir = null;
let publicKeyFile = null;
let publicKeyHex = null;
let otherPublicKeyFile = null;

function runNrea(args) {
  const res = spawnSync(candidateBin, args, { encoding: "utf8" });
  assert.equal(res.status, 0, `nrea ${args.join(" ")} failed: ${res.stderr || res.stdout}`);
  return res;
}

function copyFixture(name) {
  const dest = path.join(tmpRoot, name);
  cpSync(fixtureDir, dest, { recursive: true });
  return dest;
}

function writePublicKey(file, key) {
  const hex = Buffer.from(key.export({ format: "jwk" }).x, "base64url").toString("hex");
  writeFileSync(file, JSON.stringify({ public_key: hex }));
  return hex;
}

function signNodeFixture(dir) {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const pin = writePublicKey(publicKeyFile, publicKey);
  writePublicKey(otherPublicKeyFile, generateKeyPairSync("ed25519").publicKey);
  const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");
  const files = ["app.txt", "nested/data.bin"].map(name => {
    const bytes = readFileSync(path.join(dir, name));
    return { path: name, size: bytes.length, sha256: sha256(bytes) };
  });
  const manifest = {
    schema_version: "1.0",
    algorithm: "sha256",
    file_count: files.length,
    total_bytes: files.reduce((sum, file) => sum + file.size, 0),
    files
  };
  const canonical = Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`);
  writeFileSync(path.join(dir, "nrea-manifest.json"), canonical);
  writeFileSync(path.join(dir, "nrea-manifest.sig.json"), JSON.stringify({
    schema_version: "1.0",
    algorithm: "ed25519",
    public_key: pin,
    manifest_sha256: sha256(canonical),
    signature: sign(null, canonical, privateKey).toString("hex")
  }));
  return pin;
}

before(() => {
  if (envBin && !hasNrea) throw new Error("NREA_BIN must point to a built nrea executable");
  tmpRoot = mkdtempSync(path.join(realpathSync(os.tmpdir()), "nrea-js-verify-"));
  const srcDir = path.join(tmpRoot, "src");
  mkdirSync(path.join(srcDir, "nested"), { recursive: true });
  writeFileSync(path.join(srcDir, "app.txt"), "hello nrea\n");
  writeFileSync(path.join(srcDir, "nested", "data.bin"), Buffer.from([0, 1, 2, 3, 250, 251]));
  const keyFile = path.join(tmpRoot, "signing-key.json");
  publicKeyFile = path.join(tmpRoot, "public-key.json");
  otherPublicKeyFile = path.join(tmpRoot, "other-public-key.json");
  if (!hasNrea) {
    fixtureDir = srcDir;
    publicKeyHex = signNodeFixture(srcDir);
    return;
  }
  runNrea(["keygen", "--out", keyFile, "--public-out", publicKeyFile]);
  publicKeyHex = JSON.parse(readFileSync(publicKeyFile, "utf8")).public_key;

  const otherKeyFile = path.join(tmpRoot, "other-key.json");
  runNrea(["keygen", "--out", otherKeyFile, "--public-out", otherPublicKeyFile]);

  fixtureDir = path.join(tmpRoot, "artifact");
  runNrea(["protect", srcDir, "--output", fixtureDir, "--sign-key", keyFile]);
});

after(() => {
  if (tmpRoot) rmSync(tmpRoot, { recursive: true, force: true });
});

test("valid signed artifact verifies and is trusted with the right key", () => {
  const report = verifyArtifact(fixtureDir, { publicKey: publicKeyHex, requireSignature: true });
  assert.equal(report.ok, true);
  assert.equal(report.manifest_present, true);
  assert.equal(report.signature_present, true);
  assert.equal(report.signature_ok, true);
  assert.equal(report.signature_trusted, true);
  assert.equal(report.files_expected, 2);
  assert.equal(report.files_verified, 2);
  assert.equal(report.files_missing, 0);
  assert.equal(report.files_modified, 0);
  assert.equal(report.files_unexpected, 0);
  assert.deepEqual(report.issues, []);

  const viaFile = verifyArtifact(fixtureDir, { publicKey: publicKeyFile, requireSignature: true });
  assert.equal(viaFile.ok, true);
  assert.equal(viaFile.signature_trusted, true);
});

test("README publisher check requires the independently pinned key", () => {
  const readme = readFileSync(path.join(here, "README.md"), "utf8");
  const example = readme.split("## Programmatic use")[1].split("```js\n")[1].split("```")[0];
  for (const [args, expected] of [
    [[publicKeyFile], 0],
    [[otherPublicKeyFile], 1],
    [[], 2],
    [["  "], 2]
  ]) {
    const result = spawnSync(process.execPath, [
      "--input-type=module", "-e", example, "--", "check-release.mjs", fixtureDir, ...args
    ], { cwd: repoRoot, encoding: "utf8", timeout: 20000 });
    assert.equal(result.status, expected, result.stderr);
    if (expected === 1) assert.match(result.stderr, /signature_invalid/);
    if (expected === 2) assert.match(result.stderr, /PUBLIC_KEY/);
  }
});

test("valid signature without trusted key is cryptographically ok but untrusted", () => {
  const report = verifyArtifact(fixtureDir);
  assert.equal(report.ok, true);
  assert.equal(report.signature_present, true);
  assert.equal(report.signature_ok, true);
  assert.equal(report.signature_trusted, null);
  assert.ok(report.notes.some((n) => n.includes("no trusted")));
});

test("modified file is detected", () => {
  const dir = copyFixture("modified");
  writeFileSync(path.join(dir, "app.txt"), "tampered nrea\n");
  const report = verifyArtifact(dir, { publicKey: publicKeyHex });
  assert.equal(report.ok, false);
  assert.equal(report.files_modified, 1);
  assert.equal(report.files_verified, 1);
  assert.ok(report.issues.some((i) => i.kind === "modified" && i.path === "app.txt"));
});

test("missing file is detected", () => {
  const dir = copyFixture("missing");
  unlinkSync(path.join(dir, "nested", "data.bin"));
  const report = verifyArtifact(dir, { publicKey: publicKeyHex });
  assert.equal(report.ok, false);
  assert.equal(report.files_missing, 1);
  assert.equal(report.files_verified, 1);
  assert.ok(report.issues.some((i) => i.kind === "missing" && i.path === "nested/data.bin"));
});

test("unexpected file is detected, root nrea-* metadata is ignored", () => {
  const dir = copyFixture("unexpected");
  writeFileSync(path.join(dir, "extra.dll"), "not listed");
  writeFileSync(path.join(dir, "nrea-extra-metadata.json"), "{}");
  const report = verifyArtifact(dir, { publicKey: publicKeyHex });
  assert.equal(report.ok, false);
  assert.equal(report.files_unexpected, 1);
  assert.ok(report.issues.some((i) => i.kind === "unexpected" && i.path === "extra.dll"));
  assert.ok(!report.issues.some((i) => i.path.startsWith("nrea-")));
});

test("wrong trusted key fails with signature_trusted false", () => {
  const report = verifyArtifact(fixtureDir, { publicKey: otherPublicKeyFile, requireSignature: true });
  assert.equal(report.ok, false);
  assert.equal(report.signature_trusted, false);
  assert.ok(report.issues.some((i) => i.kind === "signature_invalid"));
});

test("tampered signature fails", () => {
  const dir = copyFixture("tampered-sig");
  const sigPath = path.join(dir, "nrea-manifest.sig.json");
  const env = JSON.parse(readFileSync(sigPath, "utf8"));
  const first = env.signature[0] === "0" ? "1" : "0";
  env.signature = first + env.signature.slice(1);
  writeFileSync(sigPath, `${JSON.stringify(env, null, 2)}\n`);
  const report = verifyArtifact(dir, { publicKey: publicKeyHex, requireSignature: true });
  assert.equal(report.ok, false);
  assert.equal(report.signature_present, true);
  assert.equal(report.signature_ok, false);
  assert.ok(report.issues.some((i) => i.kind === "signature_invalid"));
});

test("tampered canonical manifest fields fail signature verification", () => {
  const dir = copyFixture("tampered-manifest");
  const manifestPath = path.join(dir, "nrea-manifest.json");
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  const first = manifest.files[0].sha256;
  manifest.files[0].sha256 = `${first[0] === "0" ? "1" : "0"}${first.slice(1)}`;
  writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);
  const report = verifyArtifact(dir, { publicKey: publicKeyHex, requireSignature: true });
  assert.equal(report.ok, false);
  assert.equal(report.signature_ok, false);
  assert.ok(report.issues.some((i) => i.kind === "signature_invalid"));
  assert.ok(report.issues.some((i) => i.kind === "modified"));
});

function reorderedFixture(name) {
  const dir = copyFixture(name);
  const manifestPath = path.join(dir, "nrea-manifest.json");
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  const reordered = {
    files: [...manifest.files].reverse(),
    extra_unknown_field: { ignored: true },
    total_bytes: manifest.files.reduce((sum, f) => sum + f.size, 0),
    file_count: manifest.files.length,
    algorithm: "sha256",
    schema_version: "1.0"
  };
  writeFileSync(manifestPath, JSON.stringify(reordered));
  return dir;
}

test("reformatted and reordered manifest verifies over canonical bytes", () => {
  const dir = reorderedFixture("reformatted-manifest");
  const report = verifyArtifact(dir, { publicKey: publicKeyHex, requireSignature: true });
  assert.equal(report.ok, true);
  assert.equal(report.signature_ok, true);
  assert.equal(report.signature_trusted, true);
  assert.equal(report.files_verified, 2);
  assert.deepEqual(report.issues, []);
});

test("Rust verifies the reordered manifest", { skip: !hasNrea }, () => {
  const dir = reorderedFixture("rust-reformatted");
  runNrea(["verify", dir, "--public-key", publicKeyFile, "--require-signature"]);
});

test("invalid manifest canonical fields are rejected", () => {
  const cases = [
    { name: "missing-file-count", mutate: (m) => delete m.file_count },
    { name: "missing-total-bytes", mutate: (m) => delete m.total_bytes },
    { name: "string-file-count", mutate: (m) => { m.file_count = "2"; } },
    { name: "negative-total-bytes", mutate: (m) => { m.total_bytes = -1; } },
    { name: "mismatched-file-count", mutate: (m) => { m.file_count += 1; } },
    { name: "mismatched-total-bytes", mutate: (m) => { m.total_bytes += 1; } },
    { name: "c1-control-path", mutate: (m) => { m.files[0].path = "app\u0085.txt"; } },
    { name: "uppercase-sha256", mutate: (m) => { m.files[0].sha256 = m.files[0].sha256.toUpperCase(); } }
  ];
  for (const c of cases) {
    const dir = copyFixture(`invalid-${c.name}`);
    const manifestPath = path.join(dir, "nrea-manifest.json");
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    c.mutate(manifest);
    writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);
    const report = verifyArtifact(dir);
    assert.equal(report.ok, false, c.name);
    assert.equal(report.manifest_ok, false, c.name);
    assert.ok(report.issues.some((i) => i.kind === "manifest_invalid"), c.name);
  }

  const dupDir = copyFixture("invalid-duplicate-key");
  const dupPath = path.join(dupDir, "nrea-manifest.json");
  const dupText = readFileSync(dupPath, "utf8").replace(
    '"algorithm": "sha256",',
    '"algorithm": "sha256",\n  "algorithm": "sha256",'
  );
  writeFileSync(dupPath, dupText);
  const dupReport = verifyArtifact(dupDir);
  assert.equal(dupReport.ok, false);
  assert.equal(dupReport.manifest_ok, false);
  assert.ok(dupReport.issues.some((i) => i.kind === "manifest_invalid" && i.detail.includes("duplicate")));

  const floatDir = copyFixture("invalid-float");
  const floatPath = path.join(floatDir, "nrea-manifest.json");
  const floatText = readFileSync(floatPath, "utf8").replace('"file_count": 2', '"file_count": 2.0');
  writeFileSync(floatPath, floatText);
  const floatReport = verifyArtifact(floatDir);
  assert.equal(floatReport.ok, false);
  assert.equal(floatReport.manifest_ok, false);
  assert.ok(floatReport.issues.some((i) => i.kind === "manifest_invalid"));
});

test("malformed signature envelope fails closed", () => {
  const dir = copyFixture("malformed-sig");
  writeFileSync(path.join(dir, "nrea-manifest.sig.json"), "{not json");
  const report = verifyArtifact(dir, { publicKey: publicKeyHex, requireSignature: true });
  assert.equal(report.ok, false);
  assert.equal(report.signature_ok, false);
  assert.ok(report.issues.some((i) => i.kind === "signature_invalid"));

  const dir2 = copyFixture("sig-missing-schema");
  const sigPath = path.join(dir2, "nrea-manifest.sig.json");
  const env = JSON.parse(readFileSync(sigPath, "utf8"));
  delete env.schema_version;
  writeFileSync(sigPath, `${JSON.stringify(env, null, 2)}\n`);
  const report2 = verifyArtifact(dir2, { publicKey: publicKeyHex, requireSignature: true });
  assert.equal(report2.ok, false);
  assert.equal(report2.signature_ok, false);
  assert.ok(report2.issues.some((i) => i.kind === "signature_invalid"));
});

test("canonicalManifestBytes matches nrea output including unicode paths", { skip: !hasNrea }, () => {
  const sub = path.join(tmpRoot, "unicode-case");
  const srcDir = path.join(sub, "src");
  mkdirSync(path.join(srcDir, "nested"), { recursive: true });
  writeFileSync(path.join(srcDir, "app.txt"), "hello nrea\n");
  writeFileSync(path.join(srcDir, "a-z.txt"), "z\n");
  writeFileSync(path.join(srcDir, "a-\u00e9.txt"), "e\n");
  writeFileSync(path.join(srcDir, "unicode-\u00e9.txt"), "unicode\n");
  writeFileSync(path.join(srcDir, "nested", "data.bin"), Buffer.from([0, 1, 2, 3, 250, 251]));
  const keyFile = path.join(sub, "signing-key.json");
  const pubFile = path.join(sub, "public-key.json");
  runNrea(["keygen", "--out", keyFile, "--public-out", pubFile]);
  const pubHex = JSON.parse(readFileSync(pubFile, "utf8")).public_key;
  const artifact = path.join(sub, "artifact");
  runNrea(["protect", srcDir, "--output", artifact, "--sign-key", keyFile]);
  const raw = readFileSync(path.join(artifact, "nrea-manifest.json"));
  const parsed = JSON.parse(raw.toString("utf8"));
  assert.ok(canonicalManifestBytes(parsed).equals(raw));
  const report = verifyArtifact(artifact, { publicKey: pubHex, requireSignature: true });
  assert.equal(report.ok, true);
  assert.equal(report.files_expected, 5);
  assert.equal(report.files_verified, 5);
  assert.equal(report.signature_trusted, true);
});

test("canonical bytes preserve JSON escaping and UTF-8 byte order", () => {
  const synthetic = canonicalManifestBytes({
    files: [
      { path: "a-\u00e9.txt", size: 1, sha256: "0".repeat(64) },
      { path: "a-z.txt", size: 2, sha256: "1".repeat(64) },
      { path: "a-\u0001.txt", size: 3, sha256: "2".repeat(64) }
    ]
  }).toString("utf8");
  assert.ok(synthetic.includes('"path": "a-\\u0001.txt"'));
  assert.ok(synthetic.indexOf('"path": "a-z.txt"') < synthetic.indexOf('"path": "a-\u00e9.txt"'));
  assert.ok(synthetic.includes('"file_count": 3,'));
  assert.ok(synthetic.includes('"total_bytes": 6,'));
});

test("unsigned artifact fails with --require-signature and passes without it", () => {
  const dir = copyFixture("unsigned");
  unlinkSync(path.join(dir, "nrea-manifest.sig.json"));
  const required = verifyArtifact(dir, { requireSignature: true });
  assert.equal(required.ok, false);
  assert.equal(required.signature_present, false);
  assert.ok(required.issues.some((i) => i.kind === "unsigned"));

  const optional = verifyArtifact(dir);
  assert.equal(optional.ok, true);
  assert.equal(optional.signature_present, false);
  assert.equal(optional.signature_ok, null);
});

test("manifest path traversal entries are rejected", () => {
  const dir = copyFixture("traversal");
  const manifestPath = path.join(dir, "nrea-manifest.json");
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  manifest.files.push({ path: "../outside.txt", size: 1, sha256: "0".repeat(64) });
  writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);
  const report = verifyArtifact(dir);
  assert.equal(report.ok, false);
  assert.equal(report.manifest_ok, false);
  assert.ok(report.issues.some((i) => i.kind === "manifest_invalid" && i.detail.includes("unsafe")));
});

test("oversized manifest and signature files are rejected before parsing", () => {
  const manifestDir = copyFixture("oversize-manifest");
  writeFileSync(path.join(manifestDir, "nrea-manifest.json"), Buffer.alloc(16 * 1024 * 1024 + 1, 0x20));
  const manifestReport = verifyArtifact(manifestDir, { publicKey: publicKeyHex, requireSignature: true });
  assert.equal(manifestReport.ok, false);
  assert.ok(
    manifestReport.issues.some((i) => i.kind === "manifest_invalid" && i.detail.includes("exceeds")),
    JSON.stringify(manifestReport.issues)
  );

  const sigDir = copyFixture("oversize-signature");
  writeFileSync(path.join(sigDir, "nrea-manifest.sig.json"), Buffer.alloc(64 * 1024 + 1, 0x20));
  const sigReport = verifyArtifact(sigDir, { publicKey: publicKeyHex, requireSignature: true });
  assert.equal(sigReport.ok, false);
  assert.ok(
    sigReport.issues.some((i) => i.kind === "signature_invalid" && i.detail.includes("exceeds")),
    JSON.stringify(sigReport.issues)
  );
});

test("bounded file hashing rejects files over the byte limit", () => {
  const file = path.join(tmpRoot, "bounded-file.bin");
  writeFileSync(file, "0123456789");
  assert.throws(() => hashFileBounded(file, 4), /exceeds 4-byte bound/);
  assert.deepEqual(hashFileBounded(file, 10).size, 10);
});

test("linked directories are skipped by the artifact walk", (t) => {
  const dir = copyFixture("linked-dir");
  const outsideDir = path.join(tmpRoot, "outside-dir");
  mkdirSync(outsideDir, { recursive: true });
  writeFileSync(path.join(outsideDir, "extra.txt"), "not listed\n");
  try {
    symlinkSync(outsideDir, path.join(dir, "linked-dir"), process.platform === "win32" ? "junction" : "dir");
  } catch (e) {
    t.skip(`directory link creation unavailable: ${e.code || e.message}`);
    return;
  }
  const report = verifyArtifact(dir, { publicKey: publicKeyHex, requireSignature: false });
  assert.equal(report.ok, true, JSON.stringify(report.issues));
  assert.ok(!report.issues.some((i) => i.path.startsWith("linked-dir")));
});

test("symlinked manifest, signature and artifact files are not followed", (t) => {
  const manifestDir = copyFixture("symlink-manifest");
  const realManifest = path.join(tmpRoot, "real-manifest.json");
  writeFileSync(realManifest, readFileSync(path.join(manifestDir, "nrea-manifest.json")));
  unlinkSync(path.join(manifestDir, "nrea-manifest.json"));
  const sigDir = copyFixture("symlink-signature");
  const realSig = path.join(tmpRoot, "real-signature.json");
  writeFileSync(realSig, readFileSync(path.join(sigDir, "nrea-manifest.sig.json")));
  unlinkSync(path.join(sigDir, "nrea-manifest.sig.json"));
  const fileDir = copyFixture("symlink-file");
  const outsideFile = path.join(tmpRoot, "outside-app.txt");
  writeFileSync(outsideFile, "hello nrea\n");
  unlinkSync(path.join(fileDir, "app.txt"));
  try {
    symlinkSync(realManifest, path.join(manifestDir, "nrea-manifest.json"), "file");
    symlinkSync(realSig, path.join(sigDir, "nrea-manifest.sig.json"), "file");
    symlinkSync(outsideFile, path.join(fileDir, "app.txt"), "file");
  } catch (e) {
    t.skip(`file symlink creation unavailable: ${e.code || e.message}`);
    return;
  }

  const manifestReport = verifyArtifact(manifestDir, { publicKey: publicKeyHex, requireSignature: false });
  assert.equal(manifestReport.ok, false);
  assert.ok(manifestReport.issues.some((i) => i.kind === "manifest_invalid"));

  const sigReport = verifyArtifact(sigDir, { publicKey: publicKeyHex, requireSignature: true });
  assert.equal(sigReport.ok, false);
  assert.equal(sigReport.signature_present, false);
  assert.ok(sigReport.issues.some((i) => i.kind === "unsigned"));

  const fileReport = verifyArtifact(fileDir, { publicKey: publicKeyHex, requireSignature: false });
  assert.equal(fileReport.ok, false);
  assert.ok(fileReport.issues.some((i) => i.kind === "missing" && i.path === "app.txt"));
});

test("CLI exit codes and JSON output", () => {
  const okRun = spawnSync(
    process.execPath,
    [scriptPath, fixtureDir, "--public-key", publicKeyHex, "--require-signature", "--json"],
    { encoding: "utf8" }
  );
  assert.equal(okRun.status, 0, okRun.stderr);
  const parsed = JSON.parse(okRun.stdout);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.signature_trusted, true);

  const badDir = copyFixture("cli-bad");
  writeFileSync(path.join(badDir, "app.txt"), "changed");
  const badRun = spawnSync(process.execPath, [scriptPath, badDir, "--json"], { encoding: "utf8" });
  assert.equal(badRun.status, 1);
  assert.equal(JSON.parse(badRun.stdout).ok, false);

  const usageRun = spawnSync(process.execPath, [scriptPath, "--bogus"], { encoding: "utf8" });
  assert.equal(usageRun.status, 2);
});
