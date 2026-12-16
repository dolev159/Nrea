// Tests for verify-manifest.mjs. Uses the real nrea CLI (target/release/nrea[.exe]
// or $NREA_BIN) to build signed fixtures; skips gracefully when it is not built.

import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  unlinkSync,
  writeFileSync
} from "node:fs";
import os from "node:os";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { verifyArtifact } from "./verify-manifest.mjs";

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

before(() => {
  if (!hasNrea) return;
  tmpRoot = mkdtempSync(path.join(os.tmpdir(), "nrea-js-verify-"));
  const srcDir = path.join(tmpRoot, "src");
  mkdirSync(path.join(srcDir, "nested"), { recursive: true });
  writeFileSync(path.join(srcDir, "app.txt"), "hello nrea\n");
  writeFileSync(path.join(srcDir, "nested", "data.bin"), Buffer.from([0, 1, 2, 3, 250, 251]));
  const keyFile = path.join(tmpRoot, "signing-key.json");
  publicKeyFile = path.join(tmpRoot, "public-key.json");
  runNrea(["keygen", "--out", keyFile, "--public-out", publicKeyFile]);
  publicKeyHex = JSON.parse(readFileSync(publicKeyFile, "utf8")).public_key;

  const otherKeyFile = path.join(tmpRoot, "other-key.json");
  otherPublicKeyFile = path.join(tmpRoot, "other-public-key.json");
  runNrea(["keygen", "--out", otherKeyFile, "--public-out", otherPublicKeyFile]);

  fixtureDir = path.join(tmpRoot, "artifact");
  runNrea(["protect", srcDir, "--output", fixtureDir, "--sign-key", keyFile]);
});

after(() => {
  if (tmpRoot) rmSync(tmpRoot, { recursive: true, force: true });
});

test("valid signed artifact verifies and is trusted with the right key", { skip: !hasNrea }, () => {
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

test("valid signature without trusted key is cryptographically ok but untrusted", { skip: !hasNrea }, () => {
  const report = verifyArtifact(fixtureDir);
  assert.equal(report.ok, true);
  assert.equal(report.signature_present, true);
  assert.equal(report.signature_ok, true);
  assert.equal(report.signature_trusted, null);
  assert.ok(report.notes.some((n) => n.includes("no trusted")));
});

test("modified file is detected", { skip: !hasNrea }, () => {
  const dir = copyFixture("modified");
  writeFileSync(path.join(dir, "app.txt"), "tampered nrea\n");
  const report = verifyArtifact(dir, { publicKey: publicKeyHex });
  assert.equal(report.ok, false);
  assert.equal(report.files_modified, 1);
  assert.equal(report.files_verified, 1);
  assert.ok(report.issues.some((i) => i.kind === "modified" && i.path === "app.txt"));
});

test("missing file is detected", { skip: !hasNrea }, () => {
  const dir = copyFixture("missing");
  unlinkSync(path.join(dir, "nested", "data.bin"));
  const report = verifyArtifact(dir, { publicKey: publicKeyHex });
  assert.equal(report.ok, false);
  assert.equal(report.files_missing, 1);
  assert.equal(report.files_verified, 1);
  assert.ok(report.issues.some((i) => i.kind === "missing" && i.path === "nested/data.bin"));
});

test("unexpected file is detected, root nrea-* metadata is ignored", { skip: !hasNrea }, () => {
  const dir = copyFixture("unexpected");
  writeFileSync(path.join(dir, "extra.dll"), "not listed");
  writeFileSync(path.join(dir, "nrea-extra-metadata.json"), "{}");
  const report = verifyArtifact(dir, { publicKey: publicKeyHex });
  assert.equal(report.ok, false);
  assert.equal(report.files_unexpected, 1);
  assert.ok(report.issues.some((i) => i.kind === "unexpected" && i.path === "extra.dll"));
  assert.ok(!report.issues.some((i) => i.path.startsWith("nrea-")));
});

test("wrong trusted key fails with signature_trusted false", { skip: !hasNrea }, () => {
  const report = verifyArtifact(fixtureDir, { publicKey: otherPublicKeyFile, requireSignature: true });
  assert.equal(report.ok, false);
  assert.equal(report.signature_trusted, false);
  assert.ok(report.issues.some((i) => i.kind === "signature_invalid"));
});

test("tampered signature fails", { skip: !hasNrea }, () => {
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

test("tampered manifest bytes fail signature verification", { skip: !hasNrea }, () => {
  const dir = copyFixture("tampered-manifest");
  const manifestPath = path.join(dir, "nrea-manifest.json");
  // Add harmless trailing whitespace: file hashes still match, but raw bytes differ from signed bytes.
  writeFileSync(manifestPath, `${readFileSync(manifestPath, "utf8")}\n`);
  const report = verifyArtifact(dir, { publicKey: publicKeyHex, requireSignature: true });
  assert.equal(report.ok, false);
  assert.equal(report.signature_ok, false);
  assert.ok(report.issues.some((i) => i.kind === "signature_invalid"));
});

test("unsigned artifact fails with --require-signature and passes without it", { skip: !hasNrea }, () => {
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

test("manifest path traversal entries are rejected", { skip: !hasNrea }, () => {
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

test("CLI exit codes and JSON output", { skip: !hasNrea }, () => {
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
