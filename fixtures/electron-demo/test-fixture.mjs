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
import { fileURLToPath, pathToFileURL } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, "..", "..");
const ASAR_PATH = path.join(HERE, "resources", "app.asar");
const ASAR_MODULE = path.join(
  REPO_ROOT,
  "tools",
  "electron-asar",
  "node_modules",
  "@electron",
  "asar",
  "lib",
  "asar.js"
);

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

if (!existsSync(ASAR_MODULE)) {
  throw new Error(
    "@electron/asar is not installed; run: npm ci --prefix tools/electron-asar"
  );
}
const asar = await import(pathToFileURL(ASAR_MODULE).href);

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
