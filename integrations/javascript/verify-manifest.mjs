#!/usr/bin/env node
// NREA runtime/build-time artifact verifier for Node >= 20. No external dependencies.
//
// Verifies nrea-manifest.json (file presence, size, SHA-256, unexpected files) and,
// when present, nrea-manifest.sig.json (Ed25519 over the raw manifest file bytes).
// The signature is only "trusted" when the caller supplies the expected public key.
//
// CLI:
//   node verify-manifest.mjs <artifact-dir> [--public-key <hex-or-json-file>]
//        [--require-signature] [--json]
//
// Exit codes: 0 ok, 1 verification failed, 2 usage/error.

import { createHash, createPublicKey, verify as cryptoVerify } from "node:crypto";
import {
  existsSync,
  lstatSync,
  readFileSync,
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

const USAGE = `Usage: node verify-manifest.mjs <artifact-dir> [options]

Options:
  --public-key <hex-or-json-file>   Trusted Ed25519 public key (64-char hex or JSON file with "public_key")
  --require-signature               Fail when nrea-manifest.sig.json is missing
  --json                            Print the verification report as JSON
  -h, --help                        Show this help

Exit codes: 0 ok, 1 verification failed, 2 usage or IO error.
`;

export function isMetadataFile(relPath) {
  return !relPath.includes("/") && relPath.startsWith(METADATA_PREFIX);
}

function sha256Hex(data) {
  return createHash("sha256").update(data).digest("hex");
}

function isSafeManifestPath(p) {
  if (typeof p !== "string" || p.length === 0) return false;
  if (p.includes("\\") || p.includes("\0")) return false;
  if (p.startsWith("/") || /^[a-zA-Z]:/.test(p)) return false;
  const parts = p.split("/");
  if (parts.some((seg) => seg === "" || seg === "." || seg === "..")) return false;
  return true;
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
      } else if (entry.isFile() || entry.isSymbolicLink()) {
        let st;
        try {
          st = lstatSync(abs);
          if (st.isSymbolicLink()) {
            // Only include symlinks that resolve to regular files.
            if (!statSync(abs).isFile()) continue;
          }
        } catch {
          continue;
        }
        if (isMetadataFile(rel)) continue;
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
 * @param {boolean} [opts.requireSignature] Fail if the signature file is missing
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

  if (!existsSync(manifestPath) || !statSync(manifestPath).isFile()) {
    issues.push(makeIssue("manifest_invalid", MANIFEST_FILE, "manifest file is missing"));
  } else {
    manifestPresent = true;
    try {
      manifestBytes = readFileSync(manifestPath);
    } catch (e) {
      issues.push(makeIssue("manifest_invalid", MANIFEST_FILE, `cannot read manifest: ${e.message}`));
    }
  }

  if (manifestBytes) {
    let parsed = null;
    try {
      parsed = JSON.parse(manifestBytes.toString("utf8"));
    } catch (e) {
      issues.push(makeIssue("manifest_invalid", MANIFEST_FILE, `cannot parse manifest: ${e.message}`));
    }
    if (parsed !== null) {
      const before = issues.length;
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        issues.push(makeIssue("manifest_invalid", MANIFEST_FILE, "manifest must be a JSON object"));
      } else {
        if (parsed.schema_version !== "1.0") {
          issues.push(
            makeIssue(
              "manifest_invalid",
              MANIFEST_FILE,
              `unsupported manifest schema_version ${JSON.stringify(parsed.schema_version)}`
            )
          );
        }
        if (parsed.algorithm !== "sha256") {
          issues.push(
            makeIssue(
              "manifest_invalid",
              MANIFEST_FILE,
              `unsupported manifest algorithm ${JSON.stringify(parsed.algorithm)}`
            )
          );
        }
        if (!Array.isArray(parsed.files)) {
          issues.push(makeIssue("manifest_invalid", MANIFEST_FILE, "manifest files must be an array"));
        } else {
          const seen = new Set();
          for (let i = 0; i < parsed.files.length; i += 1) {
            const rec = parsed.files[i];
            if (!rec || typeof rec !== "object" || Array.isArray(rec)) {
              issues.push(makeIssue("manifest_invalid", MANIFEST_FILE, `files[${i}] is not an object`));
              continue;
            }
            if (!isSafeManifestPath(rec.path)) {
              issues.push(
                makeIssue(
                  "manifest_invalid",
                  MANIFEST_FILE,
                  `files[${i}] has an unsafe or invalid path: ${JSON.stringify(rec.path)}`
                )
              );
              continue;
            }
            if (!Number.isInteger(rec.size) || rec.size < 0) {
              issues.push(
                makeIssue("manifest_invalid", MANIFEST_FILE, `files[${i}] (${rec.path}) has an invalid size`)
              );
              continue;
            }
            if (typeof rec.sha256 !== "string" || !HEX64.test(rec.sha256)) {
              issues.push(
                makeIssue("manifest_invalid", MANIFEST_FILE, `files[${i}] (${rec.path}) has an invalid sha256`)
              );
              continue;
            }
            if (seen.has(rec.path)) {
              issues.push(
                makeIssue("manifest_invalid", MANIFEST_FILE, `duplicate manifest entry for ${rec.path}`)
              );
              continue;
            }
            seen.add(rec.path);
          }
        }
      }
      if (issues.length === before) {
        manifest = parsed;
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
    for (const rel of walked) {
      const abs = path.join(root, ...rel.split("/"));
      let data;
      try {
        data = readFileSync(abs);
      } catch (e) {
        issues.push(makeIssue("missing", rel, `unreadable file: ${e.message}`));
        continue;
      }
      present.set(rel, { size: data.length, sha256: sha256Hex(data) });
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

  if (existsSync(sigPath) && statSync(sigPath).isFile()) {
    signaturePresent = true;
    if (!manifestBytes) {
      signatureOk = false;
      issues.push(
        makeIssue("signature_invalid", SIGNATURE_FILE, "cannot verify signature without manifest bytes")
      );
    } else {
      let env = null;
      try {
        env = JSON.parse(readFileSync(sigPath, "utf8"));
      } catch (e) {
        issues.push(makeIssue("signature_invalid", SIGNATURE_FILE, `parse signature: ${e.message}`));
      }
      if (env !== null) {
        const fail = (detail) => {
          signatureOk = false;
          issues.push(makeIssue("signature_invalid", SIGNATURE_FILE, detail));
        };
        if (!env || typeof env !== "object" || Array.isArray(env)) {
          fail("signature envelope must be a JSON object");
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
          const actualManifestHash = sha256Hex(manifestBytes);
          if (actualManifestHash !== env.manifest_sha256.toLowerCase()) {
            fail("manifest_sha256 in signature envelope does not match manifest bytes");
          }
          if (trustedKeyError) {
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
              const valid = cryptoVerify(null, manifestBytes, keyObj, sigBytes);
              if (valid) {
                signatureOk = true;
                if (trustedKeyHex) {
                  signatureTrusted = true;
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
    (requireSignature && !signaturePresent);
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
      if (i + 1 >= argv.length) throw new Error(`missing value for ${arg}`);
      i += 1;
      return argv[i];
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
