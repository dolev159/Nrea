#!/usr/bin/env node
// Deterministic builder for the synthetic Electron fuse fixture binaries.
//
// These files are NOT executables: they are plain ASCII test data that embeds
// a valid Electron fuse wire block (sentinel + version + length + state bytes)
// for the read-only fuse scanner. No real Electron binary is included.
//
// Usage (from repo root):
//   node fixtures/electron-demo/build-fuses.mjs            # rebuild committed files
//   node fixtures/electron-demo/build-fuses.mjs --check    # verify committed files are current
//   node fixtures/electron-demo/build-fuses.mjs --out-dir <dir>

import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const RESOURCES_DIR = path.join(HERE, "resources");

// Official Electron fuse sentinel (verified 2026-12-16 from Electron docs and @electron/fuses).
export const FUSE_FIXTURE_SENTINEL = "dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX";
export const FUSE_FIXTURE_VERSION = 1;

// Fuse wire order matches Electron schema v1:
// runAsNode, cookieEncryption, nodeOptions, nodeCliInspect,
// embeddedAsarIntegrityValidation, onlyLoadAppFromAsar,
// loadBrowserProcessSpecificV8Snapshot, grantFileProtocolExtraPrivileges,
// wasmTrapHandlers.
export const FUSE_FIXTURE_SPECS = Object.freeze([
  {
    file: "electron.exe",
    mode: "default-insecure",
    // Stock Electron v1 defaults: 1,0,1,1,0,0,0,1,1
    wire: "101100011"
  },
  {
    file: "electron-hardened.exe",
    mode: "hardened",
    // Recommended hardened state: 0,1,0,0,1,1,1,0,1
    wire: "010011101"
  }
]);

export function buildSyntheticFuseBinary(spec) {
  const banner = [
    "NREA SYNTHETIC ELECTRON FUSE FIXTURE - NOT A REAL EXECUTABLE",
    `mode: ${spec.mode}`,
    "This file is plain ASCII test data. It is not an Electron binary and cannot run.",
    "The fuse wire bytes below are synthetic test data only.",
    ""
  ].join("\n");
  const padding = `${".".repeat(32)}\n`;
  return Buffer.concat([
    Buffer.from(banner, "ascii"),
    Buffer.from(padding, "ascii"),
    Buffer.from(FUSE_FIXTURE_SENTINEL, "ascii"),
    Buffer.from([FUSE_FIXTURE_VERSION, spec.wire.length]),
    Buffer.from(spec.wire, "ascii"),
    Buffer.from("\nEND NREA SYNTHETIC FUSE FIXTURE\n", "ascii")
  ]);
}

function parseArgs(argv) {
  const opts = { check: false, outDir: RESOURCES_DIR };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--check") {
      opts.check = true;
    } else if (arg === "--out-dir") {
      if (i + 1 >= argv.length) throw new Error("missing value for --out-dir");
      i += 1;
      opts.outDir = path.resolve(argv[i]);
    } else if (arg === "-h" || arg === "--help") {
      process.stdout.write(
        "Usage: node build-fuses.mjs [--check] [--out-dir <dir>]\n"
      );
      process.exit(0);
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }
  return opts;
}

function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`build-fuses: ${err.message}\n`);
    return 2;
  }
  if (!opts.check) mkdirSync(opts.outDir, { recursive: true });
  let ok = true;
  for (const spec of FUSE_FIXTURE_SPECS) {
    const expected = buildSyntheticFuseBinary(spec);
    const target = path.join(opts.outDir, spec.file);
    if (opts.check) {
      if (!existsSync(target)) {
        process.stderr.write(`missing synthetic fuse fixture: resources/${spec.file}\n`);
        ok = false;
        continue;
      }
      const actual = readFileSync(target);
      if (!actual.equals(expected)) {
        process.stderr.write(
          `stale synthetic fuse fixture: resources/${spec.file} (run build-fuses.mjs)\n`
        );
        ok = false;
        continue;
      }
      process.stdout.write(
        `ok resources/${spec.file} (${expected.length} bytes, mode ${spec.mode})\n`
      );
    } else {
      writeFileSync(target, expected);
      process.stdout.write(
        `built resources/${spec.file} (${expected.length} bytes, mode ${spec.mode})\n`
      );
    }
  }
  return ok ? 0 : 1;
}

function isMainModule() {
  if (!process.argv[1]) return false;
  const invoked = path.resolve(process.argv[1]);
  const self = fileURLToPath(import.meta.url);
  return process.platform === "win32"
    ? invoked.toLowerCase() === self.toLowerCase()
    : invoked === self;
}

if (isMainModule()) {
  process.exitCode = main();
}
