import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { canonicalManifestBytes, verifyArtifact } from "./verify-manifest.mjs";

function digest(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function demonstrate(root) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pin = Buffer.from(publicKey.export({ format: "jwk" }).x, "base64url");
  const path = "game.dat";
  const original = Buffer.from("level 1\n");
  const manifest = canonicalManifestBytes({
    files: [{ path, size: original.length, sha256: digest(original) }]
  });
  const envelope = {
    schema_version: "1.0",
    algorithm: "ed25519",
    public_key: pin.toString("hex"),
    manifest_sha256: digest(manifest),
    signature: sign(null, manifest, privateKey).toString("hex")
  };
  writeFileSync(join(root, "nrea-manifest.json"), manifest);
  writeFileSync(join(root, "nrea-manifest.sig.json"), JSON.stringify(envelope));

  for (const [stage, bytes, expected] of [
    ["Original", original, true],
    ["Changed", Buffer.from("level 2\n"), false],
    ["Restored", original, true]
  ]) {
    writeFileSync(join(root, path), bytes);
    const report = verifyArtifact(root, { publicKey: pin, requireSignature: true });
    const modified = report.issues.some(issue => issue.kind === "modified" && issue.path === path);
    if (report.signature_trusted !== true || report.ok !== expected || modified !== !expected) {
      throw new Error(`${stage}: unexpected verification result`);
    }
    console.log(`${stage}: ${report.ok ? "PASS" : "REJECT"} — signature trusted, ${path} ${modified ? "changed" : "matches"}`);
  }
  console.log("Require both a trusted signature and matching files before using a release.");
}

function main(args) {
  const usage = "Usage: node integrations/javascript/signed-demo.mjs (no arguments; uses temporary files)";
  if (args.length === 1 && ["--help", "-h"].includes(args[0])) {
    console.log(usage);
    console.log("Sign, change and restore a sample file. Expected: PASS → REJECT → PASS.");
    console.log("For an existing release, use verify-manifest.mjs with --public-key and --require-signature.");
    return 0;
  }
  if (args.length) {
    console.error(usage);
    return 2;
  }
  const root = mkdtempSync(join(realpathSync(tmpdir()), "nrea-signed-demo-"));
  try {
    demonstrate(root);
    return 0;
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

try {
  process.exitCode = main(process.argv.slice(2));
} catch (error) {
  console.error(`Signed demo failed: ${error.message}`);
  process.exitCode = 1;
}
