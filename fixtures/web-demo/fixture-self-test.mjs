#!/usr/bin/env node
// Self-test for the first-party synthetic web release fixture.
// Verifies expected files, intentional exposure patterns, deterministic LF text,
// no personal/absolute paths and no real credential patterns. Does not execute
// any fixture JavaScript and makes no network calls.
//
// Usage (from repo root): node fixtures/web-demo/fixture-self-test.mjs

import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { ENV_CONTENT, SYNTHETIC_MARKER, ensureFixtureRelease } from "./build-fixture.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const RELEASE_DIR = path.join(HERE, "release");

const EXPECTED_FILES = [
  ".env",
  ".gitignore",
  "assets/app.3f9a2c7b.js",
  "assets/app.3f9a2c7b.js.LICENSE.txt",
  "assets/app.3f9a2c7b.js.map",
  "assets/app.7c1d9e42.js",
  "assets/vendor.development.js",
  "config/dev.json",
  "docs/internal-notes.md",
  "index.html",
  "src/pricing.test.ts",
  "src/pricing.ts",
  "sw.js"
];

const TEXT_FILES = EXPECTED_FILES.filter((rel) => rel !== ".gitignore");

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

function readText(rel) {
  return readFileSync(path.join(RELEASE_DIR, ...rel.split("/")), "utf8");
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
  ensureFixtureRelease();
  const files = listFiles(RELEASE_DIR);
  const fileSet = new Set(files);
  const expectedSet = new Set(EXPECTED_FILES);

  check("expected fixture files exist with no extras", () => {
    for (const rel of EXPECTED_FILES) expect(fileSet.has(rel), `missing ${rel}`);
    for (const rel of files) expect(expectedSet.has(rel), `unexpected ${rel}`);
    expect(files.length === EXPECTED_FILES.length, `expected ${EXPECTED_FILES.length} files, found ${files.length}`);
  });

  check("fixture text files are deterministic LF without NUL bytes", () => {
    for (const rel of TEXT_FILES) {
      const buffer = readFileSync(path.join(RELEASE_DIR, ...rel.split("/")));
      expect(buffer.length > 0, `${rel} is empty`);
      expect(!buffer.includes(0), `${rel} contains NUL bytes`);
      expect(!buffer.includes(13), `${rel} contains CR bytes`);
    }
  });

  check("index.html has external script without integrity, inline script and no CSP meta", () => {
    const html = readText("index.html");
    expect(/<script\b[^>]*\bsrc\s*=\s*["']https:\/\/cdn\.example\.invalid\/vendor-lib\.js["'][^>]*>/i.test(html), "external script missing");
    const externalTag = html.match(/<script\b[^>]*\bsrc\s*=\s*["']https:\/\/cdn\.example\.invalid\/vendor-lib\.js["'][^>]*>/i)[0];
    expect(!/\bintegrity\s*=/i.test(externalTag), "external script unexpectedly has integrity");
    expect(/<script>window\.__NREA_DEMO__/.test(html), "inline script missing");
    expect(!/http-equiv\s*=\s*["']?Content-Security-Policy/i.test(html), "CSP meta unexpectedly present");
  });

  check("minified bundle is long-line, has local sourceMappingURL and expected markers", () => {
    const js = readText("assets/app.3f9a2c7b.js");
    const lines = js.trimEnd().split("\n");
    expect(Math.max(...lines.map((line) => line.length)) >= 500, "no long minified line");
    expect(js.includes("computeQuote"), "computeQuote missing");
    expect(js.includes("isEntitled"), "isEntitled missing");
    expect(js.includes("eval("), "eval marker missing");
    expect(js.includes("new Function("), "new Function marker missing");
    expect(js.includes("debugger"), "debugger marker missing");
    expect(js.includes("//# sourceMappingURL=app.3f9a2c7b.js.map"), "local sourceMappingURL missing");
  });

  check("readable bundle is short-line, has remote sourceMappingURL, TODO and pricing logic", () => {
    const js = readText("assets/app.7c1d9e42.js");
    const lines = js.trimEnd().split("\n");
    expect(lines.length >= 10, "readable bundle has too few lines");
    expect(Math.max(...lines.map((line) => line.length)) < 500, "readable bundle has a minified line");
    expect(js.includes("//# sourceMappingURL=https://maps.example.invalid/app.7c1d9e42.js.map"), "remote sourceMappingURL missing");
    expect(js.includes("TODO:"), "TODO comment missing");
    expect(js.includes("function computeQuote"), "computeQuote function missing");
    expect(js.includes("isEntitled"), "isEntitled missing");
  });

  check("source map parses and embeds synthetic sourcesContent sentinel", () => {
    const map = JSON.parse(readText("assets/app.3f9a2c7b.js.map"));
    expect(map.version === 3, "map version is not 3");
    expect(Array.isArray(map.sources) && map.sources.length === 2, "expected 2 sources");
    expect(Array.isArray(map.sourcesContent) && map.sourcesContent.length === 2, "expected 2 sourcesContent entries");
    for (const item of map.sourcesContent) {
      expect(typeof item === "string" && item.includes("SYNTHETIC_SOURCES_CONTENT_DO_NOT_ECHO_2026"), "synthetic source sentinel missing");
    }
  });

  check("development vendor bundle contains expected dev/HMR markers", () => {
    const js = readText("assets/vendor.development.js");
    for (const marker of [
      "__VUE_DEVTOOLS_GLOBAL_HOOK__",
      "__webpack_hmr",
      "webpack-dev-server",
      "react-dom.development.js",
      "Vue.config.development"
    ]) {
      expect(js.includes(marker), `missing marker ${marker}`);
    }
  });

  check("intentional shipped source, config, test, docs and env exposures are present", () => {
    expect(readText("src/pricing.ts").includes("export function computeQuote"), "shipped pricing.ts missing content");
    expect(readText("src/pricing.test.ts").includes("fixtureExpectation"), "shipped test missing content");
    expect(JSON.parse(readText("config/dev.json")).environment === "development", "dev config wrong");
    expect(readText("docs/internal-notes.md").includes("Internal notes"), "internal notes missing");
    expect(readText(".gitignore").includes("node_modules/"), ".gitignore missing content");
    expect(readText(".env") === ENV_CONTENT, ".env content is not the deterministic placeholder");
    expect(readText(".env").includes(SYNTHETIC_MARKER), "synthetic marker missing from .env");
  });

  check("JSON fixture files are valid JSON", () => {
    JSON.parse(readText("assets/app.3f9a2c7b.js.map"));
    JSON.parse(readText("config/dev.json"));
  });

  check("fixture contains no personal, absolute or build-machine paths", () => {
    const drivePath = /(?<![A-Za-z0-9_])[A-Za-z]:[\\/]/;
    const posixHome = /\/(?:home|Users|root)\//;
    const workspacePath = /\/(?:workspace|workspaces)\//;
    for (const rel of TEXT_FILES) {
      const text = readText(rel);
      expect(!drivePath.test(text), `${rel} contains a drive-letter path`);
      expect(!posixHome.test(text), `${rel} contains a POSIX home path`);
      expect(!workspacePath.test(text), `${rel} contains a workspace path`);
      expect(!text.includes(HERE), `${rel} contains fixture absolute path`);
      expect(!text.includes(RELEASE_DIR), `${rel} contains release absolute path`);
    }
  });

  check("fixture contains no real credential patterns and only the synthetic placeholder assignment", () => {
    const realCredentialPatterns = [
      /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----/,
      /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
      /\bAIza[0-9A-Za-z_-]{30,}\b/,
      /\bgh[pousr]_[A-Za-z0-9]{30,}\b/,
      /\bsk_live_[0-9A-Za-z]{16,}\b/
    ];
    const assignment = /\b(?:api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token)\b\s*[:=]\s*["']?([^"'\s#]{12,})/gi;
    for (const rel of TEXT_FILES) {
      const text = readText(rel);
      for (const re of realCredentialPatterns) expect(!re.test(text), `${rel} matches a real credential pattern`);
      assignment.lastIndex = 0;
      let match;
      while ((match = assignment.exec(text)) !== null) {
        expect(rel === ".env", `secret-like assignment outside .env in ${rel}`);
        expect(match[1] === SYNTHETIC_MARKER, `unexpected secret-like value in ${rel}`);
      }
    }
  });

  check("fixture tree summary is small and all files are regular non-empty files", () => {
    let totalBytes = 0;
    for (const rel of files) {
      const abs = path.join(RELEASE_DIR, ...rel.split("/"));
      const st = statSync(abs);
      expect(st.isFile(), `${rel} is not a regular file`);
      expect(st.size > 0 && st.size <= 8192, `${rel} has unexpected size`);
      totalBytes += st.size;
    }
    expect(totalBytes < 32 * 1024, `fixture tree too large: ${totalBytes} bytes`);
    expect(existsSync(path.join(RELEASE_DIR, "index.html")), "index.html missing");
  });

  const passed = checks.filter((item) => item.ok).length;
  const total = checks.length;
  for (const item of checks) {
    if (!item.ok) process.stdout.write(`FAIL ${item.name}: ${item.message}\n`);
  }
  if (passed === total) {
    process.stdout.write(`fixture web-demo self-test: ${passed}/${total} checks passed\n`);
    return 0;
  }
  process.stdout.write(`fixture web-demo self-test: ${passed}/${total} checks passed\n`);
  return 1;
}

process.exitCode = main();
