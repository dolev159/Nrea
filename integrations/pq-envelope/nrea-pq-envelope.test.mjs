// Tests for the experimental NREA post-quantum hybrid file envelope.
// Node >= 24 stdlib only; synthetic temp data only; no network.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import process from "node:process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  ENVELOPE_ALGORITHM,
  ENVELOPE_MAGIC,
  EnvelopeError,
  KEY_ALGORITHM,
  MAX_INPUT_BYTES,
  generateKeyPair,
  inspectEnvelopeBuffer,
  loadPrivateKeyFile,
  loadPublicKeyFile,
  openBuffer,
  sealBuffer
} from "./nrea-pq-envelope.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SCRIPT = path.join(HERE, "nrea-pq-envelope.mjs");

function makeTemp(t) {
  const dir = mkdtempSync(path.join(tmpdir(), "nrea-pq-envelope-test-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function writeKeyFiles(dir, pair) {
  mkdirSync(dir, { recursive: true });
  const pubPath = path.join(dir, "public.json");
  const privPath = path.join(dir, "private.json");
  writeFileSync(pubPath, `${JSON.stringify(pair.publicKeyJson, null, 2)}\n`);
  writeFileSync(privPath, `${JSON.stringify(pair.privateKeyJson, null, 2)}\n`);
  return { pubPath, privPath };
}

function runCli(args, mask) {
  const command = [process.execPath, SCRIPT, ...args];
  if (mask !== undefined && process.platform !== "win32") {
    command.unshift("/bin/sh", "-c", 'umask "$1" || exit 1; shift; exec "$@"', "nrea-test", mask);
  }
  const [program, ...argv] = command;
  return spawnSync(program, argv, {
    encoding: "utf8",
    windowsHide: true,
    timeout: 30000
  });
}

test("capabilities reports ML-KEM-768 support and experimental status", () => {
  const run = runCli(["capabilities", "--json"]);
  assert.equal(run.status, 0, run.stderr);
  const info = JSON.parse(run.stdout);
  assert.equal(info.key_algorithm, KEY_ALGORITHM);
  assert.equal(info.envelope_algorithm, ENVELOPE_ALGORITHM);
  assert.equal(info.experimental, true);
  assert.equal(info.max_input_bytes, MAX_INPUT_BYTES);
});

test("keygen writes deterministic key ids and refuses to overwrite without --force", (t) => {
  const dir = makeTemp(t);
  const out = path.join(dir, "keys");
  const first = runCli(["keygen", "--out-dir", out, "--json"]);
  assert.equal(first.status, 0, first.stderr);
  const summary = JSON.parse(first.stdout);
  assert.match(summary.key_id, /^[0-9a-f]{32}$/);
  const pub = JSON.parse(readFileSync(path.join(out, "nrea-pq-kem-public.json"), "utf8"));
  const priv = JSON.parse(readFileSync(path.join(out, "nrea-pq-kem-private.json"), "utf8"));
  assert.equal(pub.key_id, summary.key_id);
  assert.equal(priv.key_id, summary.key_id);
  assert.equal(pub.algorithm, KEY_ALGORITHM);
  assert.equal(priv.algorithm, KEY_ALGORITHM);
  const spki = Buffer.from(pub.public_key_spki_base64, "base64");
  const expected = createHash("sha256").update(spki).digest("hex").slice(0, 32);
  assert.equal(summary.key_id, expected);
  assert.ok(!first.stdout.includes(priv.private_key_pkcs8_base64));
  assert.ok(!first.stderr.includes(priv.private_key_pkcs8_base64));

  const second = runCli(["keygen", "--out-dir", out, "--json"]);
  assert.equal(second.status, 2);
  assert.match(second.stderr, /already exists/);

  const forced = runCli(["keygen", "--out-dir", out, "--force", "--json"]);
  assert.equal(forced.status, 0, forced.stderr);
});

test("seal and open roundtrip empty, small and multi-chunk buffers", (t) => {
  const dir = makeTemp(t);
  const pair = generateKeyPair();
  const { pubPath, privPath } = writeKeyFiles(dir, pair);
  const pub = loadPublicKeyFile(pubPath);
  const priv = loadPrivateKeyFile(privPath);
  assert.equal(pub.keyId, pair.keyId);
  assert.equal(priv.keyId, pair.keyId);
  for (const size of [0, 1, 17, 4096, 200_000]) {
    const plaintext = Buffer.alloc(size);
    for (let i = 0; i < size; i += 1) plaintext[i] = (i * 31 + 7) & 0xff;
    const envelope = sealBuffer(plaintext, pub);
    const info = inspectEnvelopeBuffer(envelope);
    assert.equal(info.version, 1);
    assert.equal(info.algorithm, ENVELOPE_ALGORITHM);
    assert.equal(info.key_id, pair.keyId);
    assert.equal(info.plaintext_bytes, size);
    assert.equal(info.ciphertext_bytes, size + 16);
    assert.ok(envelope.subarray(0, ENVELOPE_MAGIC.length).equals(ENVELOPE_MAGIC));
    assert.ok(!envelope.includes(plaintext.length > 16 ? plaintext.subarray(0, 16) : Buffer.from("never")));
    const opened = openBuffer(envelope, priv);
    assert.deepEqual(opened, plaintext);
  }
});

test("two seals of the same plaintext differ (fresh KEM ciphertext and nonce)", (t) => {
  const dir = makeTemp(t);
  const pair = generateKeyPair();
  const { pubPath } = writeKeyFiles(dir, pair);
  const pub = loadPublicKeyFile(pubPath);
  const plaintext = Buffer.from("synthetic payload for fresh randomness check", "utf8");
  const a = sealBuffer(plaintext, pub);
  const b = sealBuffer(plaintext, pub);
  assert.notDeepEqual(a, b);
  assert.equal(inspectEnvelopeBuffer(a).plaintext_bytes, plaintext.length);
  assert.equal(inspectEnvelopeBuffer(b).plaintext_bytes, plaintext.length);
});

test("wrong key and tampered envelope fail closed", (t) => {
  const dir = makeTemp(t);
  const pairA = generateKeyPair();
  const pairB = generateKeyPair();
  const a = writeKeyFiles(path.join(dir, "a"), pairA);
  const b = writeKeyFiles(path.join(dir, "b"), pairB);
  // create dirs for key files if needed
  assert.ok(existsSync(a.pubPath));
  const pub = loadPublicKeyFile(a.pubPath);
  const privA = loadPrivateKeyFile(a.privPath);
  const privB = loadPrivateKeyFile(b.privPath);
  const plaintext = Buffer.from("tamper test payload", "utf8");
  const envelope = sealBuffer(plaintext, pub);

  assert.throws(() => openBuffer(envelope, privB), (error) => error instanceof EnvelopeError && error.code === "wrong-key");

  for (const mutate of [
    (buf) => {
      buf[0] ^= 0xff;
    },
    (buf) => {
      buf[8] = 2;
    },
    (buf) => {
      buf[9] = 9;
    },
    (buf) => {
      buf[10] = 15;
    },
    (buf) => {
      buf[buf.length - 1] ^= 0x01;
    },
    (buf) => {
      buf[buf.length - 16] ^= 0x01;
    },
    (buf) => {
      buf[buf.length - 20] ^= 0x01;
    },
    (buf) => {
      buf.writeBigUInt64LE(BigInt(buf.length), buf.length - 40);
    }
  ]) {
    const tampered = Buffer.from(envelope);
    mutate(tampered);
    assert.throws(() => openBuffer(tampered, privA), EnvelopeError);
  }
  assert.throws(() => openBuffer(envelope.subarray(0, envelope.length - 1), privA), EnvelopeError);
  assert.throws(() => openBuffer(Buffer.concat([envelope, Buffer.from([0])]), privA), EnvelopeError);
});

test("CLI seal, inspect, open, and error exit codes", (t) => {
  const dir = makeTemp(t);
  const keys = path.join(dir, "keys");
  assert.equal(runCli(["keygen", "--out-dir", keys]).status, 0);
  const pubPath = path.join(keys, "nrea-pq-kem-public.json");
  const privPath = path.join(keys, "nrea-pq-kem-private.json");
  const inputPath = path.join(dir, "input.bin");
  const envelopePath = path.join(dir, "input.nreapq");
  const outputPath = path.join(dir, "output.bin");
  const plaintext = Buffer.from("synthetic CLI envelope payload\n", "utf8");
  writeFileSync(inputPath, plaintext);

  const sealed = runCli(["seal", inputPath, "--public-key", pubPath, "--out", envelopePath, "--json"]);
  assert.equal(sealed.status, 0, sealed.stderr);
  const sealSummary = JSON.parse(sealed.stdout);
  assert.equal(sealSummary.ok, true);
  assert.equal(sealSummary.plaintext_bytes, plaintext.length);
  assert.ok(!sealed.stdout.includes(inputPath));
  assert.ok(!sealed.stderr.includes(inputPath));

  const overwrite = runCli(["seal", inputPath, "--public-key", pubPath, "--out", envelopePath]);
  assert.equal(overwrite.status, 2);
  assert.match(overwrite.stderr, /already exists/);

  const inspected = runCli(["inspect", envelopePath, "--json"]);
  assert.equal(inspected.status, 0, inspected.stderr);
  const info = JSON.parse(inspected.stdout);
  assert.equal(info.plaintext_bytes, plaintext.length);
  assert.equal(info.algorithm, ENVELOPE_ALGORITHM);
  assert.ok(!inspected.stdout.includes(plaintext.toString("utf8")));

  const opened = runCli(["open", envelopePath, "--private-key", privPath, "--out", outputPath, "--json"]);
  assert.equal(opened.status, 0, opened.stderr);
  assert.deepEqual(readFileSync(outputPath), plaintext);
  assert.ok(!opened.stdout.includes(plaintext.toString("utf8")));

  const tamperedPath = path.join(dir, "tampered.nreapq");
  const tampered = Buffer.from(readFileSync(envelopePath));
  tampered[tampered.length - 1] ^= 0x01;
  writeFileSync(tamperedPath, tampered);
  const failedOpen = runCli(["open", tamperedPath, "--private-key", privPath, "--out", path.join(dir, "bad.bin")]);
  assert.equal(failedOpen.status, 1);
  assert.match(failedOpen.stderr, /authentication failed/);
  assert.equal(existsSync(path.join(dir, "bad.bin")), false);

  const usage = runCli(["seal", inputPath]);
  assert.equal(usage.status, 2);
});

test("key files and inputs are validated and bounded", (t) => {
  const dir = makeTemp(t);
  const pair = generateKeyPair();
  const { pubPath, privPath } = writeKeyFiles(dir, pair);
  const pubJson = JSON.parse(readFileSync(pubPath, "utf8"));
  const privJson = JSON.parse(readFileSync(privPath, "utf8"));

  const badAlg = path.join(dir, "bad-alg.json");
  writeFileSync(badAlg, JSON.stringify({ ...pubJson, algorithm: "rsa" }));
  assert.throws(() => loadPublicKeyFile(badAlg), EnvelopeError);

  const badKeyId = path.join(dir, "bad-id.json");
  writeFileSync(badKeyId, JSON.stringify({ ...pubJson, key_id: "0".repeat(32) }));
  assert.throws(() => loadPublicKeyFile(badKeyId), EnvelopeError);

  const badPrivId = path.join(dir, "bad-priv-id.json");
  writeFileSync(badPrivId, JSON.stringify({ ...privJson, key_id: "0".repeat(32) }));
  assert.throws(() => loadPrivateKeyFile(badPrivId), EnvelopeError);

  const badB64 = path.join(dir, "bad-b64.json");
  writeFileSync(badB64, JSON.stringify({ ...pubJson, public_key_spki_base64: "not base64!!" }));
  assert.throws(() => loadPublicKeyFile(badB64), EnvelopeError);

  const bom = path.join(dir, "bom.json");
  writeFileSync(bom, Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(JSON.stringify(pubJson))]));
  assert.throws(() => loadPublicKeyFile(bom), EnvelopeError);

  assert.ok(MAX_INPUT_BYTES > 0);
  const pub = loadPublicKeyFile(pubPath);
  assert.throws(() => sealBuffer(Buffer.alloc(MAX_INPUT_BYTES + 1), pub), (error) => error instanceof EnvelopeError && error.code === "bounds-exceeded");

  const cli = runCli(["seal", path.join(dir, "missing.bin"), "--public-key", pubPath, "--out", path.join(dir, "x")]);
  assert.equal(cli.status, 2);
  assert.match(cli.stderr, /not found/);

  const duplicate = path.join(dir, "duplicate.json");
  writeFileSync(
    duplicate,
    `{"schema_version":"1.0","algorithm":"ml-kem-768","algorithm":"ml-kem-768","key_id":"${pubJson.key_id}","public_key_spki_base64":"${pubJson.public_key_spki_base64}"}`
  );
  assert.throws(() => loadPublicKeyFile(duplicate), EnvelopeError);

  const nonCanonical = path.join(dir, "noncanonical.json");
  const spki = Buffer.from(pubJson.public_key_spki_base64, "base64");
  // Flip unused padding bits by re-encoding a one-byte-altered tail if possible; otherwise use an invalid canonical form.
  const alteredB64 = `${pubJson.public_key_spki_base64.slice(0, -4)}AB==`;
  writeFileSync(nonCanonical, JSON.stringify({ ...pubJson, public_key_spki_base64: alteredB64 }));
  assert.throws ? assert.throws(() => loadPublicKeyFile(nonCanonical), EnvelopeError) : null;
  assert.ok(spki.length > 0);

  const unknown = runCli(["inspect", pubPath, "--bogus", "value"]);
  assert.equal(unknown.status, 2);
  assert.match(unknown.stderr, /unknown option/);
  const extra = runCli(["inspect", pubPath, "extra"]);
  assert.equal(extra.status, 2);
  assert.match(extra.stderr, /positional/);
});

test("keygen preflights both destinations and avoids partial pairs", (t) => {
  const dir = makeTemp(t);
  const out = path.join(dir, "keys");
  mkdirSync(out, { recursive: true });
  writeFileSync(path.join(out, "nrea-pq-kem-private.json"), "existing-private-placeholder");
  const run = runCli(["keygen", "--out-dir", out, "--json"]);
  assert.equal(run.status, 2);
  assert.match(run.stderr, /already exists/);
  assert.equal(existsSync(path.join(out, "nrea-pq-kem-public.json")), false);
  assert.equal(readFileSync(path.join(out, "nrea-pq-kem-private.json"), "utf8"), "existing-private-placeholder");
});

test("POSIX key and envelope modes respect permissive and restrictive masks", { skip: process.platform === "win32" }, (t) => {
  const dir = makeTemp(t);
  const input = path.join(dir, "fixture input.bin");
  writeFileSync(input, "synthetic");
  for (const [mask, publicMode] of [["000", 0o644], ["027", 0o640], ["077", 0o600]]) {
    const keys = path.join(dir, `key set ${mask}`);
    const pub = path.join(keys, "nrea-pq-kem-public.json");
    const priv = path.join(keys, "nrea-pq-kem-private.json");
    const sealed = path.join(dir, `${mask}.nreapq`);
    const opened = path.join(dir, `${mask}.bin`);
    for (const args of [
      ["keygen", "--out-dir", keys],
      ["seal", input, "--public-key", pub, "--out", sealed],
      ["open", sealed, "--private-key", priv, "--out", opened]
    ]) {
      const result = runCli(args, mask);
      assert.equal(result.status, 0, result.stderr);
    }
    assert.equal(statSync(pub).mode & 0o777, publicMode);
    assert.equal(statSync(sealed).mode & 0o777, publicMode);
    assert.equal(statSync(priv).mode & 0o777, 0o600);
    assert.equal(statSync(opened).mode & 0o777, 0o600);
    assert.equal(readFileSync(opened, "utf8"), "synthetic");
  }
});

test("keygen creates private key with restrictive POSIX permissions and refuses symlink destinations", (t) => {
  const dir = makeTemp(t);
  const out = path.join(dir, "keys");
  const run = runCli(["keygen", "--out-dir", out, "--json"], "022");
  assert.equal(run.status, 0, run.stderr);
  if (process.platform !== "win32") {
    const mode = statSync(path.join(out, "nrea-pq-kem-private.json")).mode & 0o777;
    assert.equal(mode, 0o600);
    const pubMode = statSync(path.join(out, "nrea-pq-kem-public.json")).mode & 0o777;
    assert.equal(pubMode, 0o644);
  }
  const inputPath = path.join(dir, "in.bin");
  const envPath = path.join(dir, "out.nreapq");
  writeFileSync(inputPath, "synthetic");
  const pubPath = path.join(out, "nrea-pq-kem-public.json");
  assert.equal(runCli(["seal", inputPath, "--public-key", pubPath, "--out", envPath], "022").status, 0);
  if (process.platform !== "win32") {
    assert.equal(statSync(envPath).mode & 0o777, 0o644);
  }
  const linkPath = path.join(dir, "link.bin");
  try {
    symlinkSync(inputPath, linkPath);
  } catch (error) {
    if (error && (error.code === "EPERM" || error.code === "EACCES")) return;
    throw error;
  }
  const symlinkSeal = runCli(["seal", linkPath, "--public-key", pubPath, "--out", path.join(dir, "sym.nreapq")]);
  assert.equal(symlinkSeal.status, 2);
  assert.match(symlinkSeal.stderr, /symlink/);
});
