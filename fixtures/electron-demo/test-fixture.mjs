// Verifies the committed synthetic Electron/ASAR fixture:
// - resources/app.asar can be listed and extracted with @electron/asar
// - the archive contains no local absolute paths
// - the extracted synthetic app logic runs under plain Node (no Electron runtime)
// - rebuilding app-src reproduces the committed archive bytes
//
// Usage (from repo root): node --test fixtures/electron-demo/test-fixture.mjs

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync
} from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import path from "node:path";
import process from "node:process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { resolveAsarModule } from "../../integrations/electron/scan-asar.mjs";
import {
  FUSE_FIXTURE_SENTINEL,
  FUSE_FIXTURE_SPECS,
  buildSyntheticFuseBinary
} from "./build-fuses.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, "..", "..");
const ASAR_PATH = path.join(HERE, "resources", "app.asar");
const { mod: asar } = await resolveAsarModule();

const EXPECTED_ENTRIES = [
  "app.js.map",
  "config/dev.json",
  "config/local.env",
  "docs/dev-notes.md",
  "main.js",
  "package.json",
  "renderer.js",
  "src/legacy/LicenseValidator.java",
  "src/pricing.js"
];

function normalizeEntry(entry) {
  return String(entry).replace(/\\/g, "/").replace(/^\/+/, "");
}

function sha256File(filePath) {
  return createHash("sha256").update(readFileSync(filePath)).digest("hex");
}

test("committed app.asar exists and lists the expected synthetic entries", () => {
  assert.equal(existsSync(ASAR_PATH), true, "resources/app.asar is missing; run build-asar.ps1");
  const entries = asar
    .listPackage(ASAR_PATH, { isPack: false })
    .map(normalizeEntry)
    .sort();
  for (const expected of EXPECTED_ENTRIES) {
    assert.ok(entries.includes(expected), `missing ASAR entry: ${expected}`);
  }
});

test("committed archive entry names are safe relative paths", () => {
  const rawEntries = asar.listPackage(ASAR_PATH, { isPack: false }).map(String);
  assert.ok(rawEntries.length >= EXPECTED_ENTRIES.length);
  for (const raw of rawEntries) {
    const normalized = normalizeEntry(raw);
    assert.ok(normalized.length > 0, `empty normalized entry for ${JSON.stringify(raw)}`);
    assert.equal(raw.includes(".."), false, raw);
    assert.equal(/[A-Za-z]:/.test(raw), false, raw);
    assert.equal(/[\x00-\x1f\x7f]/.test(raw), false, JSON.stringify(raw));
    assert.equal(normalized.includes("\\"), false, normalized);
    assert.equal(/[\x00-\x1f\x7f]/.test(normalized), false, JSON.stringify(normalized));
    for (const segment of normalized.split("/")) {
      assert.notEqual(segment, "..", raw);
      assert.notEqual(segment, ".", raw);
      assert.equal(segment.includes(":"), false, raw);
    }
  }
});

test("archive bytes contain no local absolute paths", () => {
  const text = readFileSync(ASAR_PATH).toString("utf8");
  assert.equal(/C:[\\/]+Users/i.test(text), false);
  assert.equal(text.includes(HERE), false);
  assert.equal(text.includes(REPO_ROOT), false);
  const header = asar.getRawHeader(ASAR_PATH);
  assert.equal(/[A-Za-z]:[\\/]/.test(header.headerString), false);
});

test("extracts to a temp directory and synthetic app logic runs via Node", () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "nrea-electron-fixture-"));
  try {
    asar.extractAll(ASAR_PATH, tempDir);
    for (const entry of EXPECTED_ENTRIES) {
      const extracted = path.join(tempDir, ...entry.split("/"));
      assert.equal(existsSync(extracted), true, `missing extracted file: ${entry}`);
    }

    const run = spawnSync(process.execPath, [path.join(tempDir, "main.js")], {
      encoding: "utf8",
      windowsHide: true
    });
    assert.equal(run.status, 0, run.stderr);
    const output = JSON.parse(run.stdout.trim());
    assert.equal(output.app, "nrea-electron-demo");
    assert.deepEqual(output.total, { subtotal: 1200, discount: 180, total: 1020 });
    assert.deepEqual(output.licenseTier, { seats: 5, monthlyUsd: 29 });
    assert.equal(output.licenseKeyAccepted, true);
    assert.equal(output.plan.webPreferences.contextIsolation, true);
    assert.equal(output.plan.webPreferences.nodeIntegration, false);

    const require = createRequire(import.meta.url);
    const pricing = require(path.join(tempDir, "src", "pricing.js"));
    assert.deepEqual(pricing.calculateTotal(999, false), { subtotal: 999, discount: 0, total: 999 });
    assert.equal(pricing.isValidLicenseKey("DEMO-1234-ABCD"), true);
    assert.equal(pricing.isValidLicenseKey("not-a-license"), false);

    const renderer = require(path.join(tempDir, "renderer.js"));
    assert.equal(renderer.formatPrice(1020), "$10.20");

    const map = JSON.parse(readFileSync(path.join(tempDir, "app.js.map"), "utf8"));
    assert.equal(map.sources.length, 1);
    assert.equal(map.sourcesContent.length, 1);
    assert.equal(/C:[\\/]+Users/i.test(map.sourcesContent[0]), false);
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
  assert.equal(existsSync(tempDir), false, "temp extraction directory was not removed");
});

test("rebuilding app-src reproduces the committed archive bytes", async () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "nrea-electron-rebuild-"));
  try {
    // Normalize CRLF checkouts to LF so archive bytes are identical across git autocrlf settings.
    const src = path.join(HERE, "app-src");
    const normalized = path.join(tempDir, "app-src-lf");
    const copyTree = (from, to) => {
      mkdirSync(to, { recursive: true });
      for (const entry of readdirSync(from, { withFileTypes: true })) {
        const a = path.join(from, entry.name);
        const b = path.join(to, entry.name);
        if (entry.isDirectory()) {
          copyTree(a, b);
        } else {
          const text = readFileSync(a, "utf8").replace(/\r\n/g, "\n").replace(/\r/g, "\n");
          writeFileSync(b, text, "utf8");
        }
      }
    };
    copyTree(src, normalized);
    const first = path.join(tempDir, "first.asar");
    const second = path.join(tempDir, "second.asar");
    await asar.createPackageWithOptions(normalized, first, { dot: true });
    await asar.createPackageWithOptions(normalized, second, { dot: true });
    assert.equal(sha256File(first), sha256File(second), "ASAR packing is not deterministic");
    assert.equal(
      sha256File(first),
      sha256File(ASAR_PATH),
      "committed resources/app.asar is stale; run build-asar.ps1"
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
  assert.equal(existsSync(tempDir), false, "temp rebuild directory was not removed");
});

test("committed synthetic fuse binaries match deterministic rebuild and are not real executables", () => {
  assert.equal(FUSE_FIXTURE_SPECS.length, 2);
  for (const spec of FUSE_FIXTURE_SPECS) {
    const filePath = path.join(HERE, "resources", spec.file);
    assert.equal(existsSync(filePath), true, `missing ${spec.file}; run build-fuses.mjs`);
    const actual = readFileSync(filePath);
    const expected = buildSyntheticFuseBinary(spec);
    assert.equal(
      actual.equals(expected),
      true,
      `${spec.file} is stale; run build-fuses.mjs`
    );
    const text = actual.toString("ascii");
    assert.match(text, /^NREA SYNTHETIC ELECTRON FUSE FIXTURE - NOT A REAL EXECUTABLE\n/);
    assert.ok(text.includes(`mode: ${spec.mode}\n`), spec.file);
    assert.ok(
      text.includes("This file is plain ASCII test data. It is not an Electron binary and cannot run."),
      spec.file
    );
    assert.notEqual(actual.subarray(0, 2).toString("ascii"), "MZ");
    assert.equal(actual[0], "N".charCodeAt(0));
    assert.equal(text.includes(HERE), false);
    assert.equal(text.includes(REPO_ROOT), false);
    assert.equal(/[A-Za-z]:[\\/]/.test(text), false);
  }
});

test("synthetic fuse binaries embed the official sentinel and expected fuse wires", () => {
  const sentinel = Buffer.from(FUSE_FIXTURE_SENTINEL, "ascii");
  assert.equal(sentinel.length, 32);
  assert.equal(FUSE_FIXTURE_SENTINEL, "dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX");
  for (const spec of FUSE_FIXTURE_SPECS) {
    const actual = readFileSync(path.join(HERE, "resources", spec.file));
    const first = actual.indexOf(sentinel);
    assert.ok(first >= 0, spec.file);
    assert.equal(actual.indexOf(sentinel, first + 1), -1, spec.file);
    const version = actual[first + sentinel.length];
    const length = actual[first + sentinel.length + 1];
    const wire = actual
      .subarray(first + sentinel.length + 2, first + sentinel.length + 2 + length)
      .toString("ascii");
    assert.equal(version, 1, spec.file);
    assert.equal(length, 9, spec.file);
    assert.equal(wire, spec.wire, spec.file);
  }
  const insecure = FUSE_FIXTURE_SPECS.find((spec) => spec.mode === "default-insecure");
  const hardened = FUSE_FIXTURE_SPECS.find((spec) => spec.mode === "hardened");
  assert.equal(insecure.wire, "101100011");
  assert.equal(hardened.wire, "010011101");
  const check = spawnSync(
    process.execPath,
    [path.join(HERE, "build-fuses.mjs"), "--check"],
    { encoding: "utf8", windowsHide: true }
  );
  assert.equal(check.status, 0, check.stderr);
  assert.match(check.stdout, /ok resources\/electron\.exe/);
  assert.match(check.stdout, /ok resources\/electron-hardened\.exe/);
});

test("fixture CLI resolves the same trusted package directory and module file as the adapter", async (context) => {
  const root = mkdtempSync(path.join(tmpdir(), "nrea-asar-override-"));
  context.after(() => rmSync(root, { recursive: true, force: true }));
  const packageDir = path.join(root, "external package");
  const entry = path.join(packageDir, "lib", "asar.js");
  mkdirSync(path.dirname(entry), { recursive: true });
  writeFileSync(path.join(packageDir, "package.json"), JSON.stringify({
    name: "@electron/asar", version: "0.0.0-test", license: "test-only", type: "module"
  }));
  writeFileSync(entry, "export const fixture = true;\n");
  const cli = path.join(REPO_ROOT, "tools", "electron-asar", "asar-cli.mjs");
  const version = (override) => spawnSync(process.execPath, [cli, "version"], {
    env: { ...process.env, NREA_ASAR_MODULE: override }, encoding: "utf8", timeout: 10000
  });
  for (const override of [packageDir, entry]) {
    const resolved = await resolveAsarModule(override);
    assert.equal(resolved.mod.fixture, true);
    assert.equal(resolved.resolution, "override");
    const result = version(override);
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout.trim(), "@electron/asar 0.0.0-test (test-only)");
  }
  const missing = version(path.join(root, "missing"));
  assert.equal(missing.status, 2);
  assert.match(missing.stderr, /NREA_ASAR_MODULE/);
  const standalone = path.join(root, "standalone.mjs");
  writeFileSync(standalone, "export const fixture = true;\n");
  const unversioned = version(standalone);
  assert.equal(unversioned.status, 0, unversioned.stderr);
  assert.equal(unversioned.stdout.trim(), "@electron/asar unknown (unknown)");
});
