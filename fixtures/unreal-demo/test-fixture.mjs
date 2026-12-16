// Verifies the committed synthetic Unreal Engine fixture:
// - Game/Content/Paks/Game-Windows.pak parses as a real Unreal pak v8 (8B) archive
// - it lists the expected synthetic entries and no local absolute paths
// - entry names are clean relative paths
// - rebuilding pak-src reproduces the committed archive bytes (deterministic)
//
// Usage (from repo root): node --test fixtures/unreal-demo/test-fixture.mjs

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  buildPakBuffer,
  loadPakSourceDir
} from "./build-pak.mjs";
import {
  normalizeEntry,
  readPakIndex,
  scanRelease
} from "../../integrations/unreal/scan-unreal.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, "..", "..");
const PAK_PATH = path.join(HERE, "release", "Game", "Content", "Paks", "Game-Windows.pak");
const PAK_SRC = path.join(HERE, "pak-src");
const RELEASE_GAME = path.join(HERE, "release", "Game");

const EXPECTED_ENTRIES = [
  "Binaries/Win64/Game.pdb",
  "Config/DefaultEditor.ini",
  "Config/DefaultGame.ini",
  "Config/local.env",
  "Content/Game/Data/Pricing.json",
  "Content/Game/Maps/MainMenu.umap",
  "Source/Game/Pricing.cpp",
  "docs/dev-notes.md"
];

function sha256(buffer) {
  return createHash("sha256").update(buffer).digest("hex");
}

test("committed Game-Windows.pak exists and lists the expected synthetic entries", () => {
  assert.equal(existsSync(PAK_PATH), true, "release/Game/Content/Paks/Game-Windows.pak is missing; run build-pak.mjs");
  const info = readPakIndex(PAK_PATH);
  assert.equal(info.version, 8);
  assert.equal(info.layout, "8B");
  assert.equal(info.encrypted_index, false);
  assert.equal(info.mount_point, "(root)");
  assert.equal(info.entries_total, EXPECTED_ENTRIES.length);
  assert.equal(info.entries_truncated, false);
  assert.deepEqual(
    info.entries.map((entry) => entry.name),
    EXPECTED_ENTRIES
  );
  for (const entry of info.entries) {
    assert.equal(entry.encrypted, false, entry.name);
    assert.equal(entry.deleted, false, entry.name);
    assert.equal(entry.compression_index, 0, entry.name);
    assert.equal(entry.compressed, entry.uncompressed, entry.name);
    assert.ok(entry.uncompressed > 0, entry.name);
  }
});

test("committed archive entry names are clean relative paths", () => {
  const info = readPakIndex(PAK_PATH);
  for (const entry of info.entries) {
    const raw = entry.raw_name;
    assert.equal(raw.includes("\\"), false, raw);
    assert.equal(raw.startsWith("/"), false, raw);
    assert.equal(raw.includes(".."), false, raw);
    assert.equal(/[A-Za-z]:/.test(raw), false, raw);
    assert.equal(/[\x00-\x1f\x7f]/.test(raw), false, JSON.stringify(raw));
    assert.equal(normalizeEntry(raw), raw, raw);
    for (const segment of raw.split("/")) {
      assert.notEqual(segment, "", raw);
      assert.notEqual(segment, ".", raw);
      assert.notEqual(segment, "..", raw);
      assert.equal(segment.includes(":"), false, raw);
    }
  }
});

test("archive bytes contain no local absolute paths", () => {
  const bytes = readFileSync(PAK_PATH);
  const text = bytes.toString("utf8");
  assert.equal(/C:[\\/]+Users/i.test(text), false);
  assert.equal(text.includes(HERE), false);
  assert.equal(text.includes(REPO_ROOT), false);
  assert.equal(text.includes(REPO_ROOT.replace(/\\/g, "/")), false);
  // The standard Unreal relative mount point "../../../" is expected, not an absolute path.
  assert.equal(text.includes("../../../"), true);
});

test("rebuilding pak-src reproduces the committed archive bytes", () => {
  const first = buildPakBuffer(loadPakSourceDir(PAK_SRC));
  const second = buildPakBuffer(loadPakSourceDir(PAK_SRC));
  const committed = readFileSync(PAK_PATH);
  assert.equal(sha256(first), sha256(second), "pak building is not deterministic");
  assert.equal(
    sha256(first),
    sha256(committed),
    "committed Game-Windows.pak is stale; run node fixtures/unreal-demo/build-pak.mjs"
  );
});

test("fixture release tree produces the expected adapter findings", async () => {
  const report = await scanRelease(RELEASE_GAME);
  assert.equal(report.experimental, true);
  assert.equal(report.target_kind, "release-directory");
  assert.equal(report.archives_found, 1);
  assert.equal(report.archives_scanned, 1);
  assert.equal(report.archives[0].pak_version, 8);
  assert.equal(report.archives[0].entries_scanned, EXPECTED_ENTRIES.length);
  assert.deepEqual(report.summary, { critical: 0, high: 9, medium: 5, low: 0, info: 5, total: 19 });

  const byRule = (rule) =>
    report.findings.filter((finding) => finding.rule_id === rule).map((finding) => finding.path);
  assert.deepEqual(byRule("NREA-PAK-001").sort(), [
    "Binaries/Win64/Game.pdb",
    "Content/Paks/Game-Windows.pak!Binaries/Win64/Game.pdb"
  ]);
  assert.deepEqual(byRule("NREA-PAK-003").sort(), [
    "Content/Paks/Game-Windows.pak!Source/Game/Pricing.cpp",
    "Source/Game/Inventory.cpp"
  ]);
  assert.deepEqual(byRule("NREA-PAK-004"), ["Intermediate/Build/Win64/Game.pch"]);
  assert.deepEqual(byRule("NREA-PAK-005").sort(), [
    "Intermediate/Build/Win64/Game.pch",
    "Saved/Logs/Game.log"
  ]);
  assert.deepEqual(byRule("NREA-PAK-006").sort(), [
    "Config/DefaultEditor.ini",
    "Config/local.env",
    "Content/Paks/Game-Windows.pak!Config/DefaultEditor.ini",
    "Content/Paks/Game-Windows.pak!Config/local.env",
    "Game.uproject"
  ]);
  assert.deepEqual(byRule("NREA-PAK-007").sort(), [
    "Content/Paks/Game-Windows.pak!docs/dev-notes.md",
    "docs/dev-notes.md"
  ]);
  assert.deepEqual(byRule("NREA-PAK-010").sort(), [
    "Config/local.env",
    "Content/Paks/Game-Windows.pak!Config/local.env",
    "Content/Paks/Game-Windows.pak!docs/dev-notes.md",
    "Saved/Logs/Game.log",
    "docs/dev-notes.md"
  ]);
});
