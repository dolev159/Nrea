#!/usr/bin/env node
// Deterministic helper for the first-party synthetic web fixture.
//
// Most fixture files are committed as small static text files. The shipped
// `.env` placeholder is generated here because the repository root .gitignore
// intentionally ignores `.env` files. The content is fixed, LF-only and contains
// only the NREA synthetic placeholder marker (never a real credential).
//
// Usage (from repo root): node fixtures/web-demo/build-fixture.mjs

import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const RELEASE_DIR = path.join(HERE, "release");

export const SYNTHETIC_MARKER = "DEMO_ONLY_NOT_A_REAL_SECRET_2026";
export const ENV_CONTENT = [
  "# Synthetic placeholder only; not a real credential.",
  "VITE_API_BASE=https://api.example.invalid",
  `API_KEY=${SYNTHETIC_MARKER}`,
  ""
].join("\n");

export function ensureFixtureRelease() {
  mkdirSync(RELEASE_DIR, { recursive: true });
  const envPath = path.join(RELEASE_DIR, ".env");
  writeFileSync(envPath, ENV_CONTENT, "utf8");
  return envPath;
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
  ensureFixtureRelease();
  process.stdout.write("fixture web-demo: release/.env ready (synthetic placeholder only)\n");
}
