#!/usr/bin/env node
// Self-test for the first-party synthetic architecture-assessment fixture.
// Verifies expected files, intentional insecure markers, clean thin-client
// absence markers, server-side authority markers, deterministic LF text,
// no personal/absolute paths and no real credential patterns. It never executes
// the fixture source files and makes no network calls.
//
// Usage (from repo root): node fixtures/architecture-demo/fixture-self-test.mjs

import { readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import {
  FIXTURE_FILES,
  SYNTHETIC_ADMIN_PASSWORD,
  SYNTHETIC_API_KEY,
  SYNTHETIC_SIGNING_KEY,
  ensureFixtureArchitecture
} from "./build-fixture.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const INSECURE_DIR = path.join(HERE, "insecure");
const SECURE_DIR = path.join(HERE, "secure");

const EXPECTED_FILES = [
  "insecure/client/config.js",
  "insecure/client/feature-gate.js",
  "insecure/client/licensing.js",
  "insecure/client/pricing.js",
  "secure/client/api-client.js",
  "secure/server/quote-server.js"
];

function listFiles(dirAbs, prefix = "") {
  const result = [];
  for (const entry of readdirSync(dirAbs, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name, "en"))) {
    if (entry.isSymbolicLink()) continue;
    const abs = path.join(dirAbs, entry.name);
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
    if (entry.isDirectory()) result.push(...listFiles(abs, rel));
    else if (entry.isFile()) result.push(rel);
  }
  return result;
}

function readFixture(rel) {
  return readFileSync(path.join(HERE, ...rel.split("/")), "utf8");
}

const checks = [];
function check(name, fn) {
  try {
    fn();
    checks.push({ name, ok: true });
  } catch (err) {
    checks.push({ name, ok: false, message: err instanceof Error ? err.message : "check failed" });
  }
}

function expect(condition, message) {
  if (!condition) throw new Error(message);
}

function main() {
  ensureFixtureArchitecture();
  const files = [
    ...listFiles(INSECURE_DIR).map((rel) => `insecure/${rel}`),
    ...listFiles(SECURE_DIR).map((rel) => `secure/${rel}`)
  ];
  const fileSet = new Set(files);
  const expectedSet = new Set(EXPECTED_FILES);

  check("expected fixture files exist with no extras", () => {
    for (const rel of EXPECTED_FILES) expect(fileSet.has(rel), `missing ${rel}`);
    for (const rel of files) expect(expectedSet.has(rel), `unexpected ${rel}`);
    expect(files.length === EXPECTED_FILES.length, `expected ${EXPECTED_FILES.length} files, found ${files.length}`);
  });

  check("fixture files are deterministic LF without NUL bytes", () => {
    for (const rel of EXPECTED_FILES) {
      const buffer = readFileSync(path.join(HERE, ...rel.split("/")));
      expect(buffer.length > 0, `${rel} is empty`);
      expect(!buffer.includes(0), `${rel} contains NUL bytes`);
      expect(!buffer.includes(13), `${rel} contains CR bytes`);
      expect(readFixture(rel) === FIXTURE_FILES[rel], `${rel} differs from deterministic build output`);
    }
  });

  check("insecure client contains pricing constants and calculation function", () => {
    const text = readFixture("insecure/client/pricing.js");
    for (const marker of ["TAX_RATE", "MEMBER_DISCOUNT_BPS", "PRICE_PER_SEAT_CENTS", "computeQuote", "totalCents"]) {
      expect(text.includes(marker), `missing pricing marker ${marker}`);
    }
  });

  check("insecure client contains licensing and entitlement authority logic", () => {
    const text = readFixture("insecure/client/licensing.js");
    for (const marker of ["LICENSE_TIERS", "validateLicense", "licenseKey", "isEntitled", "plan ===", "seats <="]) {
      expect(text.includes(marker), `missing licensing marker ${marker}`);
    }
  });

  check("insecure client contains feature gating and admin role checks", () => {
    const text = readFixture("insecure/client/feature-gate.js");
    for (const marker of ["FEATURE_MATRIX", "hasFeature", "isAdmin", 'role === "admin"']) {
      expect(text.includes(marker), `missing feature-gate marker ${marker}`);
    }
  });

  check("insecure config contains only synthetic placeholder credentials", () => {
    const text = readFixture("insecure/client/config.js");
    for (const marker of ["billingApiKey", "adminPassword", "tokenSigningKey"]) {
      expect(text.includes(marker), `missing config marker ${marker}`);
    }
    for (const value of [SYNTHETIC_API_KEY, SYNTHETIC_ADMIN_PASSWORD, SYNTHETIC_SIGNING_KEY]) {
      expect(text.includes(`"${value}"`), "synthetic placeholder value missing");
      expect(value.startsWith("DEMO_ONLY_"), "placeholder does not use synthetic prefix");
    }
    const assignedValues = [...text.matchAll(/=\s*"([^"]+)"/g)].map((m) => m[1]);
    expect(assignedValues.length === 3, `expected 3 placeholder assignments, found ${assignedValues.length}`);
    for (const value of assignedValues) expect(value.startsWith("DEMO_ONLY_"), "unexpected non-synthetic assigned value");
  });

  check("secure client is thin, calls API endpoints and contains no sensitive authority markers", () => {
    const text = readFixture("secure/client/api-client.js");
    expect(text.includes('fetch(url)'), "fetch call missing");
    expect(text.includes("/api/quote"), "quote endpoint missing");
    expect(text.includes('fetch("/api/entitlement")'), "entitlement endpoint missing");
    for (const forbidden of [
      "TAX_RATE",
      "PRICE_PER_SEAT_CENTS",
      "MEMBER_DISCOUNT_BPS",
      "computeQuote",
      "LICENSE_TIERS",
      "validateLicense",
      "isEntitled",
      "FEATURE_MATRIX",
      "hasFeature",
      "isAdmin",
      'role === "admin"',
      "billingApiKey",
      "adminPassword",
      "tokenSigningKey",
      "DEMO_ONLY_",
      "apiKey",
      "password"
    ]) {
      expect(!text.includes(forbidden), `secure client unexpectedly contains ${forbidden}`);
    }
  });

  check("secure server contains authoritative pricing, licensing and entitlement logic", () => {
    const text = readFixture("secure/server/quote-server.js");
    for (const marker of ["TAX_RATE", "PRICE_PER_SEAT_CENTS", "computeQuote", "LICENSE_TIERS", "isEntitled", "handleQuoteRequest"]) {
      expect(text.includes(marker), `missing server-side marker ${marker}`);
    }
  });

  check("fixture contains no personal, absolute or real credential patterns", () => {
    const drivePath = /(?<![A-Za-z0-9_])[A-Za-z]:[\\/]/;
    const homePath = /\/(?:home|Users|root)\//;
    const workspacePath = /\/(?:workspace|workspaces)\//;
    const privateKeyHeader = ["-----BEGIN", "PRIVATE KEY-----"].join(" ");
    const forbiddenTokens = ["AKIA", "sk_live_", "AIza", "ghp_", "xoxb-", "Bearer "];
    for (const rel of EXPECTED_FILES) {
      const text = readFixture(rel);
      expect(!drivePath.test(text), `${rel} contains a drive path`);
      expect(!homePath.test(text), `${rel} contains a home path`);
      expect(!workspacePath.test(text), `${rel} contains a workspace path`);
      expect(!text.includes(HERE), `${rel} contains a local absolute path`);
      expect(!text.includes(privateKeyHeader), `${rel} contains a private-key header`);
      for (const token of forbiddenTokens) expect(!text.includes(token), `${rel} contains forbidden token marker`);
      expect(!/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/.test(text), `${rel} contains an email-like string`);
    }
  });

  const passed = checks.filter((item) => item.ok).length;
  const failed = checks.filter((item) => !item.ok);
  if (failed.length > 0) {
    for (const item of failed) {
      process.stderr.write(`FAIL ${item.name}: ${item.message || "check failed"}\n`);
    }
    process.stdout.write(`fixture architecture-demo self-test: ${passed}/${checks.length} checks passed\n`);
    process.exitCode = 1;
    return;
  }
  process.stdout.write(`fixture architecture-demo self-test: ${passed}/${checks.length} checks passed\n`);
}

main();
