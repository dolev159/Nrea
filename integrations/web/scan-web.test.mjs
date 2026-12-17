// Tests for the optional NREA web release-bundle audit adapter.
// Usage (from repo root): node --test integrations/web/scan-web.test.mjs

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import process from "node:process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  DEFAULT_LIMITS,
  LARGE_BUNDLE_ADVISORY_BYTES,
  analyzeHtml,
  bundleSizeReport,
  classifyBundle,
  countAtOrAbove,
  detectArchitectureSignals,
  devConfigInfo,
  extractSourceMappingUrlTypes,
  isHtmlEntry,
  isInternalDocEntry,
  isJavaScriptEntry,
  isShippedSourceEntry,
  isSourceMapEntry,
  isTestEntry,
  isTextLikeEntry,
  normalizeEntry,
  parseSourceMapInfo,
  scanRelease
} from "./scan-web.mjs";
import { ensureFixtureRelease } from "../../fixtures/web-demo/build-fixture.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, "..", "..");
const FIXTURE_DIR = path.join(REPO_ROOT, "fixtures", "web-demo", "release");
const SCAN_SCRIPT = path.join(HERE, "scan-web.mjs");
const MARKER = "DEMO_ONLY_NOT_A_REAL_SECRET_2026";
const MAP_SENTINEL = "SYNTHETIC_SOURCES_CONTENT_DO_NOT_ECHO_2026";

ensureFixtureRelease();

const TEMP_DIRS = [];

function makeTemp(t, prefix = "nrea-web-test-") {
  const dir = mkdtempSync(path.join(tmpdir(), prefix));
  TEMP_DIRS.push(dir);
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function writeFiles(root, files) {
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(root, ...rel.split("/"));
    mkdirSync(path.dirname(abs), { recursive: true });
    writeFileSync(abs, content);
  }
}

function byRule(report, rule) {
  return report.findings.filter((finding) => finding.rule_id === rule).map((finding) => finding.path);
}

function assertNoLocalPaths(text, tempRoot) {
  assert.equal(/C:[\\/]+Users/i.test(text), false);
  assert.equal(/[A-Za-z]:[\\/]/.test(text), false);
  assert.equal(/[\x00-\x1f\x7f]/.test(text.replace(/\r?\n/g, "")), false);
  if (tempRoot) {
    assert.equal(text.includes(tempRoot), false);
    assert.equal(text.includes(tempRoot.replace(/\\/g, "\\\\")), false);
  }
  assert.equal(text.includes(REPO_ROOT), false);
  assert.equal(text.includes(REPO_ROOT.replace(/\\/g, "\\\\")), false);
}

test("classifiers and normalizers match web exposure patterns", () => {
  assert.equal(isSourceMapEntry("assets/app.js.map"), true);
  assert.equal(isSourceMapEntry("assets/app.css.map"), true);
  assert.equal(isSourceMapEntry("assets/app.js"), false);

  for (const source of ["src/app.ts", "src/app.tsx", "src/app.jsx", "src/App.vue", "src/App.svelte", "src/app.scss", "src/app.less"]) {
    assert.equal(isShippedSourceEntry(source), true, source);
  }
  assert.equal(isShippedSourceEntry("assets/app.js"), false);
  assert.equal(isShippedSourceEntry("assets/app.css"), false);

  assert.equal(isJavaScriptEntry("bundle.js"), true);
  assert.equal(isJavaScriptEntry("bundle.mjs"), true);
  assert.equal(isJavaScriptEntry("bundle.cjs"), true);
  assert.equal(isJavaScriptEntry("bundle.ts"), false);
  assert.equal(isHtmlEntry("index.html"), true);
  assert.equal(isHtmlEntry("index.htm"), true);
  assert.equal(isHtmlEntry("index.js"), false);

  assert.deepEqual(devConfigInfo(".env"), { severity: "high", kind: "env" });
  assert.deepEqual(devConfigInfo("config/prod.env"), { severity: "high", kind: "env" });
  assert.deepEqual(devConfigInfo("config/dev.json"), { severity: "medium", kind: "dev-config" });
  assert.deepEqual(devConfigInfo("application-dev.yml"), { severity: "medium", kind: "dev-config" });
  assert.deepEqual(devConfigInfo(".gitignore"), { severity: "medium", kind: "vcs-metadata" });
  assert.equal(devConfigInfo("vendor.development.js"), null);
  assert.equal(devConfigInfo("device.json"), null);
  assert.equal(devConfigInfo("config/prod.json"), null);

  assert.equal(isInternalDocEntry("README.md"), true);
  assert.equal(isInternalDocEntry("README"), true);
  assert.equal(isInternalDocEntry("docs/internal-notes.md"), true);
  assert.equal(isInternalDocEntry("internal/plan.txt"), true);
  assert.equal(isInternalDocEntry("src/pricing.ts"), false);
  assert.equal(isInternalDocEntry("assets/app.js"), false);

  assert.equal(isTestEntry("tests/pricing.js"), true);
  assert.equal(isTestEntry("src/pricing.test.ts"), true);
  assert.equal(isTestEntry("src/pricing.spec.js"), true);
  assert.equal(isTestEntry("__tests__/app.js"), true);
  assert.equal(isTestEntry("contest.js"), false);

  assert.equal(isTextLikeEntry(".env"), true);
  assert.equal(isTextLikeEntry("assets/app.js.map"), true);
  assert.equal(isTextLikeEntry("README"), true);
  assert.equal(isTextLikeEntry(".gitignore"), false);
  assert.equal(isTextLikeEntry("image.png"), false);

  assert.equal(normalizeEntry("..\\..\\src\\..\\pricing.ts"), "src/pricing.ts");
  assert.equal(normalizeEntry("C:" + "\\Users\\attacker\\config\\dev.json"), "Users/attacker/config/dev.json");
  const hostile = normalizeEntry("/etc/evil\x00\x1f:notes.md");
  assert.equal(hostile, "etc/evil??_notes.md");
  for (const value of [normalizeEntry("..\\..\\src\\..\\pricing.ts"), normalizeEntry("C:" + "\\Users\\attacker\\config\\dev.json"), hostile]) {
    assert.equal(value.includes(".."), false);
    assert.equal(value.includes("\\"), false);
    assert.equal(/[A-Za-z]:/.test(value), false);
    assert.equal(/[\x00-\x1f\x7f]/.test(value), false);
  }

  assert.equal(classifyBundle("", 0).classification, "empty");
  const minified = classifyBundle(`const x = "${"a".repeat(600)}";\n`, 620);
  assert.equal(minified.classification, "minified");
  assert.ok(minified.max_line_length >= 500);
  const readable = classifyBundle("const a = 1;\nconst b = 2;\n", 28);
  assert.equal(readable.classification, "readable");
  assert.equal(readable.lines, 2);
});

test("fixture release: reports source maps, sourcesContent, sources, dev markers, secrets, architecture and HTML advisories", async () => {
  const report = await scanRelease(FIXTURE_DIR);
  assert.equal(report.experimental, true);
  assert.equal(report.root_label, "release");
  assert.equal(report.target_kind, "release-directory");
  assert.equal(report.files.files_found, 13);
  assert.equal(report.files.files_scanned, 13);
  assert.equal(report.files.files_truncated, false);
  assert.equal(report.files.js_files_found, 4);
  assert.equal(report.files.js_files_scanned, 4);
  assert.equal(report.files.source_maps_found, 1);
  assert.equal(report.files.source_maps_inspected, 1);
  assert.equal(report.files.html_files_scanned, 1);
  assert.equal(report.files.bundles_minified, 1);
  assert.equal(report.files.bundles_readable, 3);
  assert.equal(report.files.text.files_scanned, 12);
  assert.ok(report.files.text.bytes_scanned > 0);
  assert.equal(report.files.text.skipped_binary, 0);

  assert.equal(report.bundles.length, 4);
  const minified = report.bundles.find((item) => item.path === "assets/app.3f9a2c7b.js");
  assert.equal(minified.classification, "minified");
  assert.ok(minified.max_line_length >= 500);
  assert.deepEqual(minified.source_mapping_url_types, ["local"]);
  assert.equal(minified.dynamic_code_calls, 2);
  assert.equal(minified.debugger_statements, 1);
  assert.equal(minified.todo_comments, 0);
  const readable = report.bundles.find((item) => item.path === "assets/app.7c1d9e42.js");
  assert.equal(readable.classification, "readable");
  assert.deepEqual(readable.source_mapping_url_types, ["remote"]);
  assert.equal(readable.todo_comments, 1);
  assert.equal(readable.dynamic_code_calls, 0);
  assert.equal(readable.debugger_statements, 0);
  const vendor = report.bundles.find((item) => item.path === "assets/vendor.development.js");
  assert.equal(vendor.classification, "readable");
  const sw = report.bundles.find((item) => item.path === "sw.js");
  assert.equal(sw.classification, "readable");

  assert.equal(report.source_maps.length, 1);
  const map = report.source_maps[0];
  assert.equal(map.path, "assets/app.3f9a2c7b.js.map");
  assert.equal(map.inspected, true);
  assert.equal(map.parsed, true);
  assert.equal(map.is_source_map, true);
  assert.equal(map.sources, 2);
  assert.equal(map.sources_content_entries, 2);
  assert.ok(map.sources_content_bytes > 0);
  assert.match(map.sha256, /^[0-9a-f]{64}$/);

  assert.equal(report.html.length, 1);
  assert.deepEqual(report.html[0], {
    path: "index.html",
    bytes: report.html[0].bytes,
    sha256: report.html[0].sha256,
    script_tags: 4,
    external_scripts: 1,
    external_without_integrity: 1,
    external_scripts_missing_crossorigin: 0,
    inline_scripts: 1,
    link_tags: 0,
    external_links: 0,
    external_links_without_integrity: 0,
    external_links_missing_crossorigin: 0,
    csp_meta_present: false,
    csp_meta_weak: false
  });

  assert.deepEqual(byRule(report, "NREA-WEB-001"), ["assets/app.3f9a2c7b.js.map"]);
  assert.equal(report.findings.find((f) => f.rule_id === "NREA-WEB-001").severity, "high");
  assert.match(report.findings.find((f) => f.rule_id === "NREA-WEB-001").evidence, /2 embedded source entries/);
  assert.match(report.findings.find((f) => f.rule_id === "NREA-WEB-001").evidence, /Source content was not copied/);
  assert.deepEqual(byRule(report, "NREA-WEB-002").sort(), ["assets/app.3f9a2c7b.js", "assets/app.7c1d9e42.js"]);
  assert.ok(report.findings.filter((f) => f.rule_id === "NREA-WEB-002").every((f) => f.severity === "medium"));
  assert.deepEqual(byRule(report, "NREA-WEB-003").sort(), ["src/pricing.test.ts", "src/pricing.ts"]);
  assert.deepEqual(byRule(report, "NREA-WEB-004").sort(), [".env", ".gitignore", "config/dev.json"]);
  assert.equal(report.findings.find((f) => f.rule_id === "NREA-WEB-004" && f.path === ".env").severity, "high");
  assert.deepEqual(byRule(report, "NREA-WEB-005"), ["docs/internal-notes.md"]);
  assert.deepEqual(byRule(report, "NREA-WEB-006"), ["src/pricing.test.ts"]);
  assert.deepEqual(byRule(report, "NREA-WEB-007"), ["assets/vendor.development.js"]);
  const devFinding = report.findings.find((f) => f.rule_id === "NREA-WEB-007");
  assert.equal(devFinding.severity, "medium");
  for (const label of [
    "development bundle filename",
    "webpack-dev-server marker",
    "webpack HMR client marker",
    "React development build marker",
    "Vue development build marker"
  ]) {
    assert.match(devFinding.evidence, new RegExp(label.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
  }
  assert.deepEqual(byRule(report, "NREA-WEB-008"), [".env"]);
  assert.equal(report.findings.find((f) => f.rule_id === "NREA-WEB-008").severity, "high");
  assert.match(report.findings.find((f) => f.rule_id === "NREA-WEB-008").evidence, /value redacted/);
  assert.deepEqual(byRule(report, "NREA-WEB-009"), ["index.html"]);
  assert.deepEqual(byRule(report, "NREA-WEB-010"), ["index.html"]);
  assert.deepEqual(byRule(report, "NREA-WEB-011"), ["index.html"]);
  assert.deepEqual(byRule(report, "NREA-WEB-012"), ["assets/app.3f9a2c7b.js"]);
  assert.match(report.findings.find((f) => f.rule_id === "NREA-WEB-012").evidence, /2 occurrence/);
  assert.deepEqual(byRule(report, "NREA-WEB-013"), ["assets/app.3f9a2c7b.js"]);
  assert.deepEqual(byRule(report, "NREA-WEB-014"), ["assets/app.7c1d9e42.js"]);
  assert.deepEqual(byRule(report, "NREA-WEB-015"), [".env"]);
  assert.deepEqual(byRule(report, "NREA-WEB-016"), []);
  assert.deepEqual(byRule(report, "NREA-WEB-ARCH-001").sort(), ["assets/app.3f9a2c7b.js", "assets/app.7c1d9e42.js"]);
  assert.ok(report.findings.filter((f) => f.rule_id === "NREA-WEB-ARCH-001").every((f) => f.severity === "low"));

  assert.deepEqual(report.summary, { critical: 0, high: 5, medium: 7, low: 6, info: 3, total: 21 });
  assert.equal(countAtOrAbove(report.findings, "high"), 5);
  assert.equal(countAtOrAbove(report.findings, "critical"), 0);
  assert.equal(countAtOrAbove(report.findings, "medium"), 12);
  assert.equal(countAtOrAbove(report.findings, "low"), 18);
  assert.equal(countAtOrAbove(report.findings, "info"), 21);
  assert.equal(countAtOrAbove(report.findings, "none"), 0);

  const serialized = JSON.stringify(report);
  assertNoLocalPaths(serialized, null);
  for (const forbidden of [
    MAP_SENTINEL,
    MARKER,
    "DEMO-LICENSE-KEY",
    "synthetic_placeholder",
    "api.example.invalid",
    "maps.example.invalid",
    "cdn.example.invalid"
  ]) {
    assert.equal(serialized.includes(forbidden), false, `report leaked ${forbidden}`);
  }
});

test("clean production bundle has zero findings and CLI exits 0", async (t) => {
  const tempRoot = makeTemp(t);
  const releaseDir = path.join(tempRoot, "clean-release");
  writeFiles(releaseDir, {
    "index.html": [
      "<!doctype html>",
      '<html lang="en"><head><meta charset="utf-8">',
      '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\' https://cdn.example.invalid">',
      '<script src="https://cdn.example.invalid/lib.js" integrity="sha384-abc123" crossorigin="anonymous"></script>',
      "</head><body>",
      '<script src="assets/app.clean.js"></script>',
      "</body></html>",
      ""
    ].join("\n"),
    "assets/app.clean.js": [
      "async function loadQuote(seats) {",
      "  const response = await fetch(\"/api/quote?seats=\" + encodeURIComponent(seats));",
      "  return response.json();",
      "}",
      "function renderQuote(quote) {",
      "  const priceCents = quote.priceCents;",
      "  const entitlement = quote.entitlement;",
      "  const licenseKey = quote.licenseKey;",
      "  return { priceCents, entitlement, licenseKey };",
      "}",
      ""
    ].join("\n")
  });

  const report = await scanRelease(releaseDir);
  assert.equal(report.target_kind, "release-directory");
  assert.equal(report.files.files_scanned, 2);
  assert.equal(report.files.js_files_scanned, 1);
  assert.equal(report.files.html_files_scanned, 1);
  assert.equal(report.files.bundles_readable, 1);
  assert.equal(report.files.bundles_minified, 0);
  assert.equal(report.findings.length, 0);
  assert.deepEqual(report.summary, { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 });
  assert.equal(report.html[0].external_without_integrity, 0);
  assert.equal(report.html[0].external_scripts_missing_crossorigin, 0);
  assert.equal(report.html[0].external_links_without_integrity, 0);
  assert.equal(report.html[0].csp_meta_present, true);
  assert.equal(report.html[0].csp_meta_weak, false);
  assert.equal(report.html[0].inline_scripts, 0);
  const cleanBundle = report.bundles[0];
  assert.equal(cleanBundle.size_bucket, "small");
  assert.equal(cleanBundle.obfuscation_cost_tier, "low");
  assert.deepEqual(bundleSizeReport(0), { size_bucket: "small", obfuscation_cost_tier: "low" });
  assert.deepEqual(bundleSizeReport(100 * 1024), { size_bucket: "medium", obfuscation_cost_tier: "moderate" });
  assert.deepEqual(bundleSizeReport(LARGE_BUNDLE_ADVISORY_BYTES), { size_bucket: "large", obfuscation_cost_tier: "high" });
  assert.deepEqual(bundleSizeReport(2 * 1024 * 1024), { size_bucket: "very-large", obfuscation_cost_tier: "high" });

  const jsonPath = path.join(tempRoot, "clean-report.json");
  const run = spawnSync(process.execPath, [SCAN_SCRIPT, releaseDir, "--json", jsonPath], {
    encoding: "utf8",
    windowsHide: true
  });
  assert.equal(run.status, 0, run.stderr);
  assert.match(run.stdout, /0 finding\(s\)/);
  const written = JSON.parse(readFileSync(jsonPath, "utf8"));
  assert.deepEqual(written.findings, []);
  assertNoLocalPaths(JSON.stringify(written), tempRoot);
});

test("sourceMappingURL comments: local, remote and data-URI detection without echoing URLs", async (t) => {
  const tempRoot = makeTemp(t);
  const releaseDir = path.join(tempRoot, "maps");
  writeFiles(releaseDir, {
    "local.js": 'console.log("local");\n//# sourceMappingURL=local.js.map\n',
    "remote.js": 'console.log("remote");\n//# sourceMappingURL=https://maps.example.invalid/app.js.map?token=SHOULD_NOT_ECHO\n',
    "data.js": 'console.log("data");\n//# sourceMappingURL=data:application/json;base64,QUJDREVGR0g=\n',
    "style.css": "body { color: #111; }\n/*# sourceMappingURL=style.css.map */\n"
  });

  assert.deepEqual(extractSourceMappingUrlTypes("//# sourceMappingURL=a.js.map"), ["local"]);
  assert.deepEqual(extractSourceMappingUrlTypes("//# sourceMappingURL=https://cdn.example.invalid/a.map"), ["remote"]);
  assert.deepEqual(extractSourceMappingUrlTypes("//# sourceMappingURL=//cdn.example.invalid/a.map"), ["remote"]);
  assert.deepEqual(extractSourceMappingUrlTypes("//# sourceMappingURL=data:application/json;base64,AAAA"), ["data-uri"]);
  assert.deepEqual(extractSourceMappingUrlTypes("/*# sourceMappingURL=a.css.map */"), ["local"]);
  assert.deepEqual(extractSourceMappingUrlTypes("no map comment"), []);

  const report = await scanRelease(releaseDir);
  const refs = report.findings.filter((finding) => finding.rule_id === "NREA-WEB-002");
  assert.equal(refs.length, 4);
  const byPath = new Map(refs.map((finding) => [finding.path, finding]));
  assert.equal(byPath.get("local.js").severity, "medium");
  assert.match(byPath.get("local.js").evidence, /type: local/);
  assert.equal(byPath.get("remote.js").severity, "medium");
  assert.match(byPath.get("remote.js").evidence, /type: remote/);
  assert.equal(byPath.get("data.js").severity, "high");
  assert.match(byPath.get("data.js").evidence, /type: data-uri/);
  assert.equal(byPath.get("style.css").severity, "medium");
  assert.match(byPath.get("style.css").evidence, /type: local/);
  for (const finding of refs) assert.match(finding.evidence, /URL not echoed/);

  const serialized = JSON.stringify(report);
  assertNoLocalPaths(serialized, tempRoot);
  for (const forbidden of ["local.js.map", "style.css.map", "maps.example.invalid", "SHOULD_NOT_ECHO", "QUJDREVGR0g"]) {
    assert.equal(serialized.includes(forbidden), false, `report leaked ${forbidden}`);
  }

  const single = await scanRelease(path.join(releaseDir, "remote.js"));
  assert.equal(single.target_kind, "js-bundle");
  assert.equal(single.root_label, "remote.js");
  assert.deepEqual(byRule(single, "NREA-WEB-002"), ["remote.js"]);
  assert.equal(single.summary.medium, 1);
});

test("source maps: sourcesContent is high with bounded counts/bytes and content is never echoed", async (t) => {
  const tempRoot = makeTemp(t);
  const releaseDir = path.join(tempRoot, "source-maps");
  const content = "UNIQUE_SOURCE_SENTINEL_ABC";
  writeFiles(releaseDir, {
    "with-content.js.map": JSON.stringify({
      version: 3,
      sources: ["a.ts"],
      sourcesContent: [content, "SECOND_SOURCE_SENTINEL"],
      names: [],
      mappings: "AAAA"
    }),
    "empty-content.js.map": JSON.stringify({
      version: 3,
      sources: ["a.ts"],
      sourcesContent: [""],
      names: [],
      mappings: "AAAA"
    }),
    "sections.js.map": JSON.stringify({
      version: 3,
      sections: [
        {
          offset: { line: 0, column: 0 },
          map: { version: 3, sources: ["b.ts"], sourcesContent: ["SECTION_SENTINEL"], names: [], mappings: "AAAA" }
        }
      ]
    }),
    "no-content.js.map": JSON.stringify({ version: 3, sources: ["a.ts"], names: [], mappings: "AAAA" }),
    "invalid.map": "this is not JSON"
  });

  const parsed = parseSourceMapInfo(readFileSync(path.join(releaseDir, "with-content.js.map"), "utf8"));
  assert.equal(parsed.parsed, true);
  assert.equal(parsed.isSourceMap, true);
  assert.equal(parsed.sourcesContentEntries, 2);
  assert.equal(parsed.sourcesContentBytes, Buffer.byteLength(content, "utf8") + Buffer.byteLength("SECOND_SOURCE_SENTINEL", "utf8"));
  assert.equal(parseSourceMapInfo("not json").parsed, false);
  assert.equal(parseSourceMapInfo("[1,2]").isSourceMap, false);
  assert.equal(parseSourceMapInfo('{"hello":"world"}').isSourceMap, false);

  const report = await scanRelease(releaseDir);
  assert.equal(report.files.source_maps_found, 5);
  assert.equal(report.files.source_maps_inspected, 5);
  assert.equal(report.source_maps.length, 5);
  const mapFindings = report.findings.filter((finding) => finding.rule_id === "NREA-WEB-001");
  assert.equal(mapFindings.length, 5);
  const byPath = new Map(mapFindings.map((finding) => [finding.path, finding]));
  assert.equal(byPath.get("with-content.js.map").severity, "high");
  assert.match(byPath.get("with-content.js.map").evidence, /2 embedded source entries/);
  assert.equal(byPath.get("empty-content.js.map").severity, "high");
  assert.match(byPath.get("empty-content.js.map").evidence, /1 embedded source entry \(0 bytes\)/);
  assert.equal(byPath.get("sections.js.map").severity, "high");
  assert.equal(byPath.get("no-content.js.map").severity, "medium");
  assert.match(byPath.get("no-content.js.map").evidence, /no embedded sourcesContent detected/);
  assert.equal(byPath.get("invalid.map").severity, "medium");
  assert.match(byPath.get("invalid.map").evidence, /not parsed as a standard JSON source map/);
  assert.equal(report.summary.high, 3);
  assert.equal(report.summary.medium, 2);

  const record = report.source_maps.find((item) => item.path === "with-content.js.map");
  assert.equal(record.inspected, true);
  assert.equal(record.parsed, true);
  assert.equal(record.is_source_map, true);
  assert.equal(record.sources_content_entries, 2);
  assert.equal(record.sources_content_bytes, parsed.sourcesContentBytes);
  assert.match(record.sha256, /^[0-9a-f]{64}$/);

  const serialized = JSON.stringify(report);
  assertNoLocalPaths(serialized, tempRoot);
  for (const forbidden of [content, "SECOND_SOURCE_SENTINEL", "SECTION_SENTINEL", "a.ts", "b.ts"]) {
    assert.equal(serialized.includes(forbidden), false, `report leaked ${forbidden}`);
  }

  const skippedDir = path.join(tempRoot, "oversized-map");
  writeFiles(skippedDir, {
    "big.js.map": JSON.stringify({
      version: 3,
      sources: ["a.ts"],
      sourcesContent: ["OVERSIZED_MAP_SENTINEL"],
      names: [],
      mappings: "AAAA"
    })
  });
  const skipped = await scanRelease(skippedDir, { limits: { maxTextBytes: 64 } });
  assert.equal(skipped.source_maps.length, 1);
  assert.equal(skipped.source_maps[0].inspected, false);
  assert.match(skipped.source_maps[0].error, /maxTextBytes/);
  assert.equal(skipped.findings.find((finding) => finding.rule_id === "NREA-WEB-001").severity, "medium");
  assert.match(skipped.findings.find((finding) => finding.rule_id === "NREA-WEB-001").evidence, /not inspected/);
  assert.ok(skipped.notes.some((note) => note.includes("source map was not inspected")));
  assert.equal(JSON.stringify(skipped).includes("OVERSIZED_MAP_SENTINEL"), false);
});

test("development build and HMR markers are detected by path and content without false positives", async (t) => {
  const tempRoot = makeTemp(t);
  const releaseDir = path.join(tempRoot, "dev-markers");
  writeFiles(releaseDir, {
    "assets/vendor.development.js": [
      "window.__VUE_DEVTOOLS_GLOBAL_HOOK__ = window.__VUE_DEVTOOLS_GLOBAL_HOOK__ || {};",
      "/* webpack-dev-server __webpack_hmr webpackHotUpdate */",
      "window.ReactDevMarker = 'react-dom.development.js';",
      "window.VueDevMarker = 'Vue.config.development';",
      ""
    ].join("\n"),
    "assets/react-dom.development.js": "console.log('dev vendor');\n",
    "assets/clean.js": 'const mode = "NODE_ENV";\nconst env = "development";\nconsole.log(mode, env);\n',
    "index.html": "<!doctype html><script src=\"https://cdn.example.invalid/webpack-dev-server-client.js\"></script><script>var x=1;</script>\n"
  });

  const report = await scanRelease(releaseDir);
  const devFindings = report.findings.filter((finding) => finding.rule_id === "NREA-WEB-007");
  assert.deepEqual(devFindings.map((finding) => finding.path).sort(), [
    "assets/react-dom.development.js",
    "assets/vendor.development.js",
    "index.html"
  ]);
  const vendorFinding = devFindings.find((finding) => finding.path === "assets/vendor.development.js");
  assert.equal(vendorFinding.severity, "medium");
  for (const label of [
    "development bundle filename",
    "webpack-dev-server marker",
    "webpack HMR client marker",
    "React development build marker",
    "Vue development build marker"
  ]) {
    assert.match(vendorFinding.evidence, new RegExp(label));
  }
  const reactFinding = devFindings.find((finding) => finding.path === "assets/react-dom.development.js");
  assert.match(reactFinding.evidence, /development bundle filename/);
  assert.equal(devFindings.some((finding) => finding.path === "assets/clean.js"), false);
  assert.equal(byRule(report, "NREA-WEB-004").includes("assets/vendor.development.js"), false);
});

test("credential patterns are critical/high, redacted in report and CLI output, and never echoed", async (t) => {
  const tempRoot = makeTemp(t);
  const releaseDir = path.join(tempRoot, "secrets");
  const pem = ["-----BEGIN ", "RSA PRIVATE KEY-----"].join("");
  const cloud = ["AKIA", "Z7Q2LMN4PRSTUVWX"].join("");
  const google = ["AIza", "SyA1234567890abcdefghijklmnopqrstuv"].join("");
  const github = ["ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"].join("");
  const stripe = ["sk_live_", "51AbCdEfGhIjKlMnOpQrStUv"].join("");
  const assignmentValue = "synthetic_placeholder_value_1234567890";
  writeFiles(releaseDir, {
    "assets/leaky.js": [
      `const key = ${JSON.stringify(pem)};`,
      `const aws = ${JSON.stringify(cloud)};`,
      `const googleKey = ${JSON.stringify(google)};`,
      `const gh = ${JSON.stringify(github)};`,
      `const stripeKey = ${JSON.stringify(stripe)};`,
      `const apiKey = ${JSON.stringify(assignmentValue)};`,
      ""
    ].join("\n"),
    ".env": `API_KEY=${MARKER}\n`
  });

  const report = await scanRelease(releaseDir);
  const secretFindings = report.findings.filter((finding) => finding.rule_id === "NREA-WEB-008");
  assert.deepEqual(secretFindings.map((finding) => finding.path).sort(), [".env", "assets/leaky.js"]);
  const leaky = secretFindings.find((finding) => finding.path === "assets/leaky.js");
  assert.equal(leaky.severity, "critical");
  for (const label of [
    "PEM private-key header",
    "cloud access key pattern",
    "Google API key pattern",
    "GitHub token pattern",
    "Stripe live secret-key pattern",
    "secret-like assignment"
  ]) {
    assert.match(leaky.evidence, new RegExp(label));
  }
  assert.match(leaky.evidence, /value redacted/);
  const envFinding = secretFindings.find((finding) => finding.path === ".env");
  assert.equal(envFinding.severity, "high");
  assert.match(envFinding.evidence, /secret-like assignment/);
  assert.deepEqual(byRule(report, "NREA-WEB-015"), [".env"]);

  const serialized = JSON.stringify(report);
  assertNoLocalPaths(serialized, tempRoot);
  for (const forbidden of [pem, cloud, google, github, stripe, assignmentValue, MARKER]) {
    assert.equal(serialized.includes(forbidden), false, `report leaked secret value`);
  }

  const jsonPath = path.join(tempRoot, "secret-report.json");
  const run = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, releaseDir, "--json", jsonPath, "--fail-on", "critical"],
    { encoding: "utf8", windowsHide: true }
  );
  assert.equal(run.status, 1, run.stderr);
  const written = readFileSync(jsonPath, "utf8");
  for (const forbidden of [pem, cloud, google, github, stripe, assignmentValue, MARKER]) {
    assert.equal(written.includes(forbidden), false, `CLI JSON leaked secret value`);
    assert.equal(run.stdout.includes(forbidden), false, `CLI stdout leaked secret value`);
    assert.equal(run.stderr.includes(forbidden), false, `CLI stderr leaked secret value`);
  }
});

test("architecture advisory: positive pricing/entitlement/license logic and negative API-client code", async (t) => {
  const tempRoot = makeTemp(t);
  const releaseDir = path.join(tempRoot, "arch");
  writeFiles(releaseDir, {
    "positive-pricing.js": "function computeQuote(seats) { const subtotalCents = seats * 4900; return { subtotalCents, discountBps: 1500 }; }\n",
    "positive-entitlement.js": 'function isEntitled(user) { return user.plan === "pro"; }\n',
    "positive-license.js": 'function validateLicense(key) { return key === "valid"; }\n',
    "positive-plan.js": 'const tier = "enterprise" === user.plan ? 1 : 0;\n',
    "negative-api.js": [
      "async function loadQuote(seats) {",
      '  const response = await fetch("/api/quote?seats=" + encodeURIComponent(seats));',
      "  const quote = await response.json();",
      "  const priceCents = quote.priceCents;",
      "  const entitlement = quote.entitlement;",
      "  const licenseKey = quote.licenseKey;",
      '  const plan = "pro";',
      "  return { priceCents, entitlement, licenseKey, plan };",
      "}",
      ""
    ].join("\n"),
    "negative-words.js": 'const marketing = { pro: true, enterprise: "coming soon", premium: false };\n'
  });

  const report = await scanRelease(releaseDir);
  const archFindings = report.findings.filter((finding) => finding.rule_id === "NREA-WEB-ARCH-001");
  assert.deepEqual(archFindings.map((finding) => finding.path).sort(), [
    "positive-entitlement.js",
    "positive-license.js",
    "positive-plan.js",
    "positive-pricing.js"
  ]);
  for (const finding of archFindings) {
    assert.equal(finding.severity, "low");
    assert.equal(finding.category, "architecture-advisory");
    assert.match(finding.evidence, /not semantic proof/);
    assert.match(finding.remediation, /server you control/);
  }
  assert.equal(archFindings.some((finding) => finding.path.startsWith("negative-")), false);

  assert.equal(detectArchitectureSignals('if (seats > 5) { return false; }').triggered, false);
  assert.deepEqual(detectArchitectureSignals('if (seats > 5) { return false; }').signals, ["seat-limit-decision"]);
  assert.equal(detectArchitectureSignals('const priceCents = quote.priceCents;').triggered, false);
  assert.equal(detectArchitectureSignals('const tier = "enterprise" === user.plan ? 1 : 0;').triggered, true);
});

test("HTML checks: external script SRI advisory, CSP meta advisory and inline script informational", (t) => {
  const tempRoot = makeTemp(t);
  const releaseDir = path.join(tempRoot, "html");
  writeFiles(releaseDir, {
    "bad.html": [
      "<!doctype html><html><head>",
      '<script src="https://cdn.example.invalid/one.js"></script>',
      '<script src="https://cdn.example.invalid/two.js" integrity="sha384-ok"></script>',
      "</head><body>",
      '<script src="//cdn.example.invalid/three.js"></script>',
      "<script>window.inlineDemo = true;</script>",
      "</body></html>",
      ""
    ].join("\n"),
    "good.html": [
      "<!doctype html><html><head>",
      '<meta content="default-src \'self\'" http-equiv="Content-Security-Policy">',
      '<script src="https://cdn.example.invalid/lib.js" integrity="sha384-abc" crossorigin="anonymous"></script>',
      '<script src="assets/app.js"></script>',
      "</head><body></body></html>",
      ""
    ].join("\n"),
    "assets/app.js": 'console.log("clean");\n'
  });

  const analyzed = analyzeHtml(
    '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'">' +
      '<script src="https://cdn.example.invalid/a.js" integrity="sha384-x"></script>' +
      "<script>var x = 1;</script>"
  );
  assert.equal(analyzed.script_tags, 2);
  assert.equal(analyzed.external_scripts, 1);
  assert.equal(analyzed.external_without_integrity, 0);
  assert.equal(analyzed.inline_scripts, 1);
  assert.equal(analyzed.csp_meta_present, true);
  const emptyCsp = analyzeHtml('<meta http-equiv="Content-Security-Policy" content="  "><script src="https://x.invalid/a.js"></script>');
  assert.equal(emptyCsp.csp_meta_present, false);
  assert.equal(emptyCsp.external_without_integrity, 1);

  return scanRelease(releaseDir).then((report) => {
    const sri = report.findings.filter((finding) => finding.rule_id === "NREA-WEB-009");
    assert.deepEqual(sri.map((finding) => finding.path), ["bad.html"]);
    assert.equal(sri[0].severity, "low");
    assert.match(sri[0].evidence, /2 external script tag\(s\) reference remote scripts without a non-empty integrity attribute \(3 external script tag\(s\) total\)/);
    const csp = report.findings.filter((finding) => finding.rule_id === "NREA-WEB-010");
    assert.deepEqual(csp.map((finding) => finding.path), ["bad.html"]);
    assert.equal(csp[0].severity, "low");
    const inline = report.findings.filter((finding) => finding.rule_id === "NREA-WEB-011");
    assert.deepEqual(inline.map((finding) => finding.path), ["bad.html"]);
    assert.equal(inline[0].severity, "info");
    assert.equal(report.findings.some((finding) => finding.path === "good.html"), false);
    assert.equal(report.html.length, 2);
    assert.equal(report.html.find((item) => item.path === "good.html").csp_meta_present, true);
  });
});

test("HTML link SRI and crossorigin advisories: positive and negative cases", async (t) => {
  const tempRoot = makeTemp(t);
  const releaseDir = path.join(tempRoot, "html-sri");
  writeFiles(releaseDir, {
    "bad.html": [
      "<!doctype html><html><head>",
      '<link rel="stylesheet" href="https://cdn.example.invalid/site.css">',
      '<link rel="preload" as="script" href="//cdn.example.invalid/preload.js">',
      '<link rel="stylesheet" href="https://cdn.example.invalid/with-integrity.css" integrity="sha384-abc">',
      '<script src="https://cdn.example.invalid/with-integrity.js" integrity="sha384-def"></script>',
      "</head><body></body></html>",
      ""
    ].join("\n"),
    "good.html": [
      "<!doctype html><html><head>",
      '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; style-src \'self\' https://cdn.example.invalid">',
      '<link rel="stylesheet" href="https://cdn.example.invalid/site.css" integrity="sha384-ok" crossorigin="anonymous">',
      '<link rel="preload" as="style" href="//cdn.example.invalid/theme.css" integrity="sha384-theme" crossorigin>',
      '<link rel="stylesheet" href="assets/local.css">',
      '<script src="https://cdn.example.invalid/lib.js" integrity="sha384-abc" crossorigin="anonymous"></script>',
      "</head><body></body></html>",
      ""
    ].join("\n"),
    "assets/local.css": "body { color: #111; }\n"
  });

  const analyzed = analyzeHtml([
    '<link rel="stylesheet" href="https://cdn.example.invalid/a.css">',
    '<link rel="stylesheet" href="assets/local.css">',
    '<link rel="icon" href="https://cdn.example.invalid/favicon.ico">',
    '<script src="https://cdn.example.invalid/b.js" integrity="sha384-x"></script>',
    '<script src="https://cdn.example.invalid/c.js" integrity="sha384-y" crossorigin></script>'
  ].join(""));
  assert.equal(analyzed.link_tags, 3);
  assert.equal(analyzed.external_links, 1);
  assert.equal(analyzed.external_links_without_integrity, 1);
  assert.equal(analyzed.external_links_missing_crossorigin, 0);
  assert.equal(analyzed.external_scripts, 2);
  assert.equal(analyzed.external_without_integrity, 0);
  assert.equal(analyzed.external_scripts_missing_crossorigin, 1);

  const report = await scanRelease(releaseDir);
  const linkFindings = report.findings.filter((finding) => finding.rule_id === "NREA-WEB-017");
  assert.deepEqual(linkFindings.map((finding) => finding.path), ["bad.html"]);
  assert.equal(linkFindings[0].severity, "low");
  assert.match(linkFindings[0].evidence, /2 external link tag\(s\) reference remote stylesheet\/preload resources without a non-empty integrity attribute \(3 external link tag\(s\) total\)/);
  const crossoriginFindings = report.findings.filter((finding) => finding.rule_id === "NREA-WEB-018");
  assert.deepEqual(crossoriginFindings.map((finding) => finding.path), ["bad.html"]);
  assert.equal(crossoriginFindings[0].severity, "low");
  assert.match(crossoriginFindings[0].evidence, /2 external tag\(s\) include an integrity attribute without a crossorigin attribute \(1 script\(s\), 1 link\(s\)\)/);
  assert.match(crossoriginFindings[0].remediation, /crossorigin="anonymous"/);
  assert.equal(report.findings.some((finding) => finding.path === "good.html"), false);
  const good = report.html.find((item) => item.path === "good.html");
  assert.equal(good.external_links, 2);
  assert.equal(good.external_links_without_integrity, 0);
  assert.equal(good.external_links_missing_crossorigin, 0);
  assert.equal(good.external_scripts_missing_crossorigin, 0);
  const bad = report.html.find((item) => item.path === "bad.html");
  assert.equal(bad.link_tags, 3);
  assert.equal(bad.external_links, 3);
  assert.equal(bad.external_links_without_integrity, 2);
  assert.equal(bad.external_links_missing_crossorigin, 1);
  assert.equal(bad.external_scripts_missing_crossorigin, 1);
});

test("CSP meta weak-directive advisory and security-header guidance: positive and negative cases", async (t) => {
  const tempRoot = makeTemp(t);
  const releaseDir = path.join(tempRoot, "html-csp");
  writeFiles(releaseDir, {
    "weak.html": [
      "<!doctype html><html><head>",
      '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\' \'unsafe-inline\' \'unsafe-eval\'">',
      "</head><body></body></html>",
      ""
    ].join("\n"),
    "wildcard.html": [
      "<!doctype html><html><head>",
      '<meta http-equiv="Content-Security-Policy" content="default-src *">',
      "</head><body></body></html>",
      ""
    ].join("\n"),
    "strict.html": [
      "<!doctype html><html><head>",
      '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\' https://cdn.example.invalid">',
      "</head><body></body></html>",
      ""
    ].join("\n"),
    "missing.html": "<!doctype html><html><head></head><body></body></html>\n"
  });

  assert.equal(analyzeHtml('<meta http-equiv="Content-Security-Policy" content="default-src \'self\'">').csp_meta_weak, false);
  assert.equal(analyzeHtml('<meta http-equiv="Content-Security-Policy" content="script-src \'unsafe-inline\'">').csp_meta_weak, true);
  assert.equal(analyzeHtml('<meta http-equiv="Content-Security-Policy" content="default-src *">').csp_meta_weak, true);

  const report = await scanRelease(releaseDir);
  const weak = report.findings.filter((finding) => finding.rule_id === "NREA-WEB-019");
  assert.deepEqual(weak.map((finding) => finding.path).sort(), ["weak.html", "wildcard.html"]);
  for (const finding of weak) {
    assert.equal(finding.severity, "low");
    assert.equal(finding.category, "html-csp-advisory");
    assert.match(finding.evidence, /unsafe-inline, unsafe-eval or wildcard/);
    assert.match(finding.remediation, /nonces\/hashes/);
  }
  assert.equal(weak.some((finding) => finding.path === "strict.html"), false);
  const missing = report.findings.filter((finding) => finding.rule_id === "NREA-WEB-010");
  assert.deepEqual(missing.map((finding) => finding.path), ["missing.html"]);
  assert.match(missing[0].evidence, /HTTP response headers were not inspected/);
  assert.match(missing[0].remediation, /HSTS/);
  assert.match(missing[0].remediation, /X-Content-Type-Options: nosniff/);
  assert.equal(report.findings.some((finding) => finding.path === "strict.html"), false);
  assert.equal(report.html.find((item) => item.path === "strict.html").csp_meta_weak, false);
  assert.equal(report.html.find((item) => item.path === "weak.html").csp_meta_weak, true);
});

test("bundle size and obfuscation-cost reporting: small bundles stay quiet, large bundles get an advisory", async (t) => {
  const tempRoot = makeTemp(t);
  const releaseDir = path.join(tempRoot, "bundle-size");
  const largeBody = `const payload = "${"a".repeat(LARGE_BUNDLE_ADVISORY_BYTES)}";\n`;
  writeFiles(releaseDir, {
    "assets/small.js": 'console.log("small");\n',
    "assets/large.js": largeBody,
    "assets/blob.js": Buffer.from([0x00, 0x01, 0x02])
  });

  const report = await scanRelease(releaseDir);
  const small = report.bundles.find((item) => item.path === "assets/small.js");
  assert.equal(small.size_bucket, "small");
  assert.equal(small.obfuscation_cost_tier, "low");
  const large = report.bundles.find((item) => item.path === "assets/large.js");
  assert.equal(large.size_bucket, "large");
  assert.equal(large.obfuscation_cost_tier, "high");
  assert.equal(large.bytes, Buffer.byteLength(largeBody, "utf8"));
  const blob = report.bundles.find((item) => item.path === "assets/blob.js");
  assert.equal(blob.status, "uninspected");
  assert.equal(blob.size_bucket, "small");
  assert.equal(blob.obfuscation_cost_tier, "low");

  const sizeFindings = report.findings.filter((finding) => finding.rule_id === "NREA-WEB-020");
  assert.deepEqual(sizeFindings.map((finding) => finding.path), ["assets/large.js"]);
  assert.equal(sizeFindings[0].severity, "info");
  assert.equal(sizeFindings[0].category, "bundle-size-advisory");
  assert.match(sizeFindings[0].evidence, /size bucket: large; heuristic obfuscation-cost tier: high/);
  assert.match(sizeFindings[0].remediation, /not secrecy/);
  assert.equal(report.findings.some((finding) => finding.path === "assets/small.js"), false);

  const belowThreshold = path.join(tempRoot, "below-threshold");
  writeFiles(belowThreshold, { "assets/near.js": `const x = "${"b".repeat(LARGE_BUNDLE_ADVISORY_BYTES - 64)}";\n` });
  const nearReport = await scanRelease(belowThreshold);
  assert.equal(nearReport.bundles[0].size_bucket, "medium");
  assert.equal(nearReport.bundles[0].obfuscation_cost_tier, "moderate");
  assert.deepEqual(byRule(nearReport, "NREA-WEB-020"), []);
});

test("dynamic code, debugger statements and internal TODO comments are bounded heuristics", async (t) => {
  const tempRoot = makeTemp(t);
  const releaseDir = path.join(tempRoot, "js-markers");
  writeFiles(releaseDir, {
    "noisy.js": [
      "function run(code) {",
      "  // TODO: internal note only",
      "  const a = eval(code);",
      '  const b = new Function("return 1")();',
      "  debugger;",
      "  return a + b;",
      "}",
      ""
    ].join("\n"),
    "clean.js": [
      'const evaluateResult = "evaluate(";',
      "const debuggerMode = false;",
      'const url = "https://example.invalid/todo";',
      "console.log(evaluateResult, debuggerMode, url);",
      ""
    ].join("\n")
  });

  const report = await scanRelease(releaseDir);
  assert.deepEqual(byRule(report, "NREA-WEB-012"), ["noisy.js"]);
  assert.equal(report.findings.find((finding) => finding.rule_id === "NREA-WEB-012").severity, "info");
  assert.match(report.findings.find((finding) => finding.rule_id === "NREA-WEB-012").evidence, /2 occurrence/);
  assert.deepEqual(byRule(report, "NREA-WEB-013"), ["noisy.js"]);
  assert.equal(report.findings.find((finding) => finding.rule_id === "NREA-WEB-013").severity, "low");
  assert.deepEqual(byRule(report, "NREA-WEB-014"), ["noisy.js"]);
  assert.equal(report.findings.find((finding) => finding.rule_id === "NREA-WEB-014").severity, "low");
  const noisy = report.bundles.find((item) => item.path === "noisy.js");
  assert.equal(noisy.dynamic_code_calls, 2);
  assert.equal(noisy.debugger_statements, 1);
  assert.equal(noisy.todo_comments, 1);
  const clean = report.bundles.find((item) => item.path === "clean.js");
  assert.equal(clean.dynamic_code_calls, 0);
  assert.equal(clean.debugger_statements, 0);
  assert.equal(clean.todo_comments, 0);
  assert.equal(report.findings.some((finding) => finding.path === "clean.js"), false);
});

test("binary, oversized and skipped files are handled fail-closed where claimed clean would be wrong", async (t) => {
  const tempRoot = makeTemp(t);
  const binaryDir = path.join(tempRoot, "binary");
  writeFiles(binaryDir, {
    "assets/blob.js": Buffer.from([0x00, 0x01, 0x02, 0x03, 0xff]),
    "assets/blob.map": Buffer.from([0x00, 0x01, 0x02]),
    "plain.txt": Buffer.from([0x00, 0x41])
  });
  const binaryReport = await scanRelease(binaryDir);
  assert.equal(binaryReport.files.text.skipped_binary, 3);
  assert.equal(binaryReport.files.text.files_scanned, 0);
  assert.deepEqual(byRule(binaryReport, "NREA-WEB-016"), ["assets/blob.js"]);
  assert.equal(binaryReport.findings.find((finding) => finding.rule_id === "NREA-WEB-016").severity, "high");
  assert.match(binaryReport.findings.find((finding) => finding.rule_id === "NREA-WEB-016").evidence, /binary data/);
  assert.equal(binaryReport.findings.find((finding) => finding.rule_id === "NREA-WEB-001").severity, "medium");
  assert.match(binaryReport.findings.find((finding) => finding.rule_id === "NREA-WEB-001").evidence, /not inspected/);
  assert.equal(binaryReport.bundles.find((item) => item.path === "assets/blob.js").status, "uninspected");
  assert.equal(binaryReport.source_maps[0].inspected, false);
  assert.ok(binaryReport.notes.some((note) => note.includes("binary=3")));

  const singleDir = path.join(tempRoot, "single");
  writeFiles(singleDir, { "big.js": `eval("x");${"a".repeat(200)}` });
  const single = await scanRelease(path.join(singleDir, "big.js"), { limits: { maxTextBytes: 64 } });
  assert.equal(single.target_kind, "js-bundle");
  assert.deepEqual(byRule(single, "NREA-WEB-016"), ["big.js"]);
  assert.equal(single.bundles[0].status, "uninspected");
  assert.match(single.bundles[0].error, /maxTextBytes/);
  assert.equal(single.findings.some((finding) => finding.rule_id === "NREA-WEB-012"), false);
  assert.equal(single.files.text.skipped_size_limit, 1);

  const jsonPath = path.join(tempRoot, "big-report.json");
  const run = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, path.join(singleDir, "big.js"), "--max-text-bytes", "64", "--json", jsonPath, "--fail-on", "high"],
    { encoding: "utf8", windowsHide: true }
  );
  assert.equal(run.status, 1, run.stderr);
  assert.equal(JSON.parse(readFileSync(jsonPath, "utf8")).summary.high, 1);

  const dir = path.join(tempRoot, "dir-big");
  writeFiles(dir, {
    "assets/big.js": `console.log("${"a".repeat(200)}");\n`,
    "assets/small.js": 'console.log("ok");\n'
  });
  const dirReport = await scanRelease(dir, { limits: { maxTextBytes: 64 } });
  assert.equal(dirReport.files.text.skipped_size_limit, 1);
  assert.equal(dirReport.bundles.find((item) => item.path === "assets/big.js").status, "skipped");
  assert.equal(dirReport.bundles.find((item) => item.path === "assets/small.js").status, "inspected");
  assert.deepEqual(byRule(dirReport, "NREA-WEB-016"), []);
  assert.ok(dirReport.notes.some((note) => note.includes("size=1")));
});

test("text, directory-file and search-depth bounds are enforced", async (t) => {
  const tempRoot = makeTemp(t);
  const releaseDir = path.join(tempRoot, "bounds");
  const markerText = `marker: ${MARKER}\n`;
  writeFiles(releaseDir, {
    "a-large.txt": `${"x".repeat(199)}\n`,
    "b-small.txt": markerText,
    "c-small.txt": markerText,
    "d-small.txt": markerText,
    "e-small.txt": markerText
  });

  const fileBounded = await scanRelease(releaseDir, { limits: { maxDirFiles: 10, maxTextFiles: 1, maxTextBytes: 64 } });
  assert.equal(fileBounded.files.files_found, 5);
  assert.equal(fileBounded.files.files_scanned, 5);
  assert.equal(fileBounded.files.text.files_scanned, 1);
  assert.equal(fileBounded.files.text.skipped_size_limit, 1);
  assert.equal(fileBounded.files.text.skipped_file_budget, 3);
  assert.deepEqual(byRule(fileBounded, "NREA-WEB-015"), ["b-small.txt"]);
  assert.ok(fileBounded.notes.some((note) => note.includes("file_budget=3")));

  const byteBounded = await scanRelease(releaseDir, {
    limits: { maxDirFiles: 10, maxTextFiles: 10, maxTextBytes: 1000, maxTotalTextBytes: 50 }
  });
  assert.equal(byteBounded.files.text.files_scanned, 1);
  assert.equal(byteBounded.files.text.bytes_scanned, markerText.length);
  assert.equal(byteBounded.files.text.skipped_size_limit, 0);
  assert.equal(byteBounded.files.text.skipped_byte_budget, 4);
  assert.ok(byteBounded.notes.some((note) => note.includes("byte_budget=4")));

  const dirBounded = await scanRelease(releaseDir, { limits: { maxDirFiles: 3 } });
  assert.equal(dirBounded.files.files_found, 5);
  assert.equal(dirBounded.files.files_scanned, 3);
  assert.equal(dirBounded.files.files_truncated, true);
  assert.ok(dirBounded.notes.some((note) => note.includes("directory file limit reached")));

  const depthRoot = path.join(tempRoot, "depth");
  writeFiles(depthRoot, {
    "root.txt": "plain\n",
    "nested/deep.txt": "plain\n"
  });
  const shallow = await scanRelease(depthRoot, { limits: { maxSearchDepth: 0 } });
  assert.equal(shallow.files.files_found, 1);
  assert.equal(shallow.files.files_scanned, 1);
  const deep = await scanRelease(depthRoot, { limits: { maxSearchDepth: 1 } });
  assert.equal(deep.files.files_found, 2);
});

test("CLI writes JSON, gates on --fail-on, accepts bounds flags and handles usage errors", (t) => {
  const tempRoot = makeTemp(t);
  const reportPath = path.join(tempRoot, "web-report.json");

  const gated = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, FIXTURE_DIR, "--json", reportPath, "--fail-on", "high"],
    { encoding: "utf8", windowsHide: true }
  );
  assert.equal(gated.status, 1, gated.stderr);
  assert.match(gated.stdout, /13 file\(s\), 4 JS bundle\(s\) \(1 minified, 3 readable\), 1\/1 source map\(s\) inspected, 21 finding\(s\)/);
  assert.match(gated.stderr, /at or above severity "high"/);
  assert.equal(existsSync(reportPath), true);
  const reportText = readFileSync(reportPath, "utf8");
  const report = JSON.parse(reportText);
  assert.equal(report.summary.total, 21);
  assertNoLocalPaths(reportText, tempRoot);

  const criticalOnly = spawnSync(process.execPath, [SCAN_SCRIPT, FIXTURE_DIR, "--fail-on", "critical"], {
    encoding: "utf8",
    windowsHide: true
  });
  assert.equal(criticalOnly.status, 0, criticalOnly.stderr);
  assert.match(criticalOnly.stdout, /21 finding\(s\)/);

  const noneThreshold = spawnSync(process.execPath, [SCAN_SCRIPT, FIXTURE_DIR, "--fail-on", "none"], {
    encoding: "utf8",
    windowsHide: true
  });
  assert.equal(noneThreshold.status, 0, noneThreshold.stderr);

  const singleBundle = path.join(FIXTURE_DIR, "assets", "app.3f9a2c7b.js");
  const singleHigh = spawnSync(process.execPath, [SCAN_SCRIPT, singleBundle, "--fail-on", "high"], {
    encoding: "utf8",
    windowsHide: true
  });
  assert.equal(singleHigh.status, 0, singleHigh.stderr);
  assert.match(singleHigh.stdout, /4 finding\(s\)/);
  const singleJson = path.join(tempRoot, "single-report.json");
  const singleMedium = spawnSync(
    process.execPath,
    [SCAN_SCRIPT, singleBundle, "--json", singleJson, "--fail-on", "medium"],
    { encoding: "utf8", windowsHide: true }
  );
  assert.equal(singleMedium.status, 1, singleMedium.stderr);
  const singleReport = JSON.parse(readFileSync(singleJson, "utf8"));
  assert.equal(singleReport.target_kind, "js-bundle");
  assert.equal(singleReport.root_label, "app.3f9a2c7b.js");
  assert.deepEqual(singleReport.summary, { critical: 0, high: 0, medium: 1, low: 2, info: 1, total: 4 });

  const boundedPath = path.join(tempRoot, "bounded-report.json");
  const boundedRun = spawnSync(
    process.execPath,
    [
      SCAN_SCRIPT,
      FIXTURE_DIR,
      "--json",
      boundedPath,
      "--max-dir-files",
      "2",
      "--max-text-files",
      "1",
      "--max-text-bytes",
      "64",
      "--max-total-text-bytes",
      "64",
      "--max-search-depth",
      "1",
      "--fail-on",
      "none"
    ],
    { encoding: "utf8", windowsHide: true }
  );
  assert.equal(boundedRun.status, 0, boundedRun.stderr);
  const bounded = JSON.parse(readFileSync(boundedPath, "utf8"));
  assert.equal(bounded.limits.maxDirFiles, 2);
  assert.equal(bounded.limits.maxTextFiles, 1);
  assert.equal(bounded.limits.maxTextBytes, 64);
  assert.equal(bounded.limits.maxTotalTextBytes, 64);
  assert.equal(bounded.limits.maxSearchDepth, 1);
  assert.equal(bounded.files.files_scanned, 2);
  assert.equal(bounded.files.files_truncated, true);

  const help = spawnSync(process.execPath, [SCAN_SCRIPT, "--help"], { encoding: "utf8", windowsHide: true });
  assert.equal(help.status, 0);
  assert.match(help.stdout, /Usage: node scan-web\.mjs/);

  const badThreshold = spawnSync(process.execPath, [SCAN_SCRIPT, FIXTURE_DIR, "--fail-on", "bogus"], {
    encoding: "utf8",
    windowsHide: true
  });
  assert.equal(badThreshold.status, 2);
  assert.match(badThreshold.stderr, /unknown --fail-on/);

  const missingTarget = spawnSync(process.execPath, [SCAN_SCRIPT, path.join(tempRoot, "does-not-exist")], {
    encoding: "utf8",
    windowsHide: true
  });
  assert.equal(missingTarget.status, 2);
  assert.match(missingTarget.stderr, /target not found/);

  const nonJsFile = spawnSync(process.execPath, [SCAN_SCRIPT, path.join(FIXTURE_DIR, "src", "pricing.ts")], {
    encoding: "utf8",
    windowsHide: true
  });
  assert.equal(nonJsFile.status, 2);
  assert.match(nonJsFile.stderr, /target must be a release directory or a \.js bundle file/);

  const unknownOption = spawnSync(process.execPath, [SCAN_SCRIPT, FIXTURE_DIR, "--nope"], {
    encoding: "utf8",
    windowsHide: true
  });
  assert.equal(unknownOption.status, 2);
  assert.match(unknownOption.stderr, /unknown option --nope/);

  const badLimit = spawnSync(process.execPath, [SCAN_SCRIPT, FIXTURE_DIR, "--max-dir-files", "abc"], {
    encoding: "utf8",
    windowsHide: true
  });
  assert.equal(badLimit.status, 2);
  assert.match(badLimit.stderr, /--max-dir-files expects a positive integer/);

  const badDepth = spawnSync(process.execPath, [SCAN_SCRIPT, FIXTURE_DIR, "--max-search-depth", "-1"], {
    encoding: "utf8",
    windowsHide: true
  });
  assert.equal(badDepth.status, 2);
  assert.match(badDepth.stderr, /--max-search-depth expects a non-negative integer/);
});

test("report paths stay relative and hostile embedded path strings are never echoed", async (t) => {
  const tempRoot = makeTemp(t);
  const releaseDir = path.join(tempRoot, "hostile");
  const hostilePath = ["C:", "\\", "Users", "\\", "attacker", "\\", "secret.js"].join("");
  writeFiles(releaseDir, {
    "assets/app.js": `// TODO remove ${hostilePath}\nconst p = ${JSON.stringify(hostilePath)};\n`,
    "assets/app.js.map": JSON.stringify({
      version: 3,
      sources: [hostilePath],
      sourcesContent: [`const secretPath = ${JSON.stringify(hostilePath)};`],
      names: [],
      mappings: "AAAA"
    })
  });

  const report = await scanRelease(releaseDir);
  assert.equal(report.root_label, "hostile");
  const serialized = JSON.stringify(report);
  assertNoLocalPaths(serialized, tempRoot);
  assert.equal(serialized.includes("attacker"), false);
  assert.equal(serialized.includes("secretPath"), false);
  for (const finding of report.findings) {
    assert.ok(finding.path.length > 0);
    assert.equal(finding.path.includes(".."), false, finding.path);
    assert.equal(finding.path.includes("\\"), false, finding.path);
    assert.equal(/[A-Za-z]:/.test(finding.path), false, finding.path);
    assert.equal(/[\x00-\x1f\x7f]/.test(finding.evidence), false, finding.rule_id);
  }

  const fixtureReport = await scanRelease(FIXTURE_DIR);
  assertNoLocalPaths(JSON.stringify(fixtureReport), null);
  for (const finding of fixtureReport.findings) {
    assert.equal(finding.path.includes("\\"), false, finding.path);
    assert.equal(/[A-Za-z]:/.test(finding.path), false, finding.path);
    assert.equal(finding.path.includes(".."), false, finding.path);
  }
});

test("inline JS and CSS map metadata uses UTF-8 byte counts and redacts source and URL", async (t) => {
  const root = makeTemp(t);
  const source = `${MAP_SENTINEL} 🎨`;
  const map = { mappings: "", sources: ["private-name.ts", "other.ts"], sourcesContent: [source, null] };
  const payload = Buffer.from(JSON.stringify({ sections: [{ map }] })).toString("base64");
  writeFiles(root, {
    "app.js": `//# sourceMappingURL=data:application/json;charset=utf-8;base64,${payload}\n`,
    "app.css": `/*# sourceMappingURL=data:application/json,${encodeURIComponent(JSON.stringify(map))} */`,
    "empty.js": `//# sourceMappingURL=data:application/json,${encodeURIComponent('{"mappings":""}')}`
  });
  const report = await scanRelease(root);
  assert.equal(report.files.source_maps_found, 0);
  assert.equal(report.inline_source_maps.length, 3);
  for (const record of report.inline_source_maps) {
    const empty = record.path === "empty.js";
    assert.equal(record.status, "inspected");
    assert.equal(record.sources, empty ? 0 : 2);
    assert.equal(record.sources_content_entries, empty ? 0 : 1);
    assert.equal(record.sources_content_bytes, empty ? 0 : Buffer.byteLength(source));
  }
  const single = await scanRelease(path.join(root, "app.js"));
  assert.equal(single.inline_source_maps[0].sources_content_entries, 1);
  for (const forbidden of [MAP_SENTINEL, "private-name.ts", payload, "data:application"]) {
    assert.equal(JSON.stringify(report).includes(forbidden), false);
  }
});

test("invalid, incomplete and over-limit inline maps never imply zero source", async (t) => {
  const root = makeTemp(t);
  const encode = (text) => `application/json;base64,${Buffer.from(text).toString("base64")}`;
  const valid = encode('{"mappings":""}');
  const invalid = [
    "text/plain,unhandled", "application/json,%FF", "application/json;broken",
    encode(Buffer.from([0xff])), encode("not JSON"), encode("{}"), `${valid}!`,
    encode('{"sections":[{"url":"external.map"}]}'),
    encode('{"mappings":"","sourcesContent":[123]}'),
    encode(JSON.stringify({ sections: Array(1001).fill({ map: { mappings: "" } }) })),
    encode(JSON.stringify({ sections: [{ map: { sections: [{ map: { sections: [{ map: {} }] } }] } }] })),
    encode(" ".repeat(256 * 1024) + '{"mappings":""}')
  ];
  writeFiles(root, { "app.js": invalid.map(value => `//# sourceMappingURL=data:${value}`).join("\n") });
  const report = await scanRelease(root);
  assert.equal(report.inline_source_maps.length, invalid.length);
  for (const record of report.inline_source_maps) {
    assert.equal(record.status, "uninspected");
    assert.equal(record.sources_content_entries, null);
    assert.equal(record.sources_content_bytes, null);
    assert.ok(record.error);
  }
  assert.equal(report.findings.find(item => item.rule_id === "NREA-WEB-002").severity, "high");
  assert.doesNotMatch(JSON.stringify(report), /external\.map|unhandled|%FF/);
});

test("inline map cap is separate from classification of local and remote references", async (t) => {
  const root = makeTemp(t);
  const local = "//# sourceMappingURL=main.map\n";
  const inline = `//# sourceMappingURL=data:application/json,${encodeURIComponent('{"mappings":""}')}\n`;
  writeFiles(root, { "app.js": local.repeat(20) + inline.repeat(21) + "//# sourceMappingURL=//example.invalid/ignored" });
  const report = await scanRelease(root);
  assert.deepEqual(report.bundles[0].source_mapping_url_types, ["local", "remote", "data-uri"]);
  assert.equal(report.inline_source_maps.length, 20);
  assert.equal(report.inline_source_maps.at(-1).index, 19);
  assert.ok(report.notes.some(note => note.includes("inline map limit: skipped 1")));
  assert.equal(report.findings.find(item => item.rule_id === "NREA-WEB-002").severity, "high");
});

test("default limits are frozen, invalid limits are rejected and temporary test directories are cleaned up", async () => {
  assert.equal(Object.isFrozen(DEFAULT_LIMITS), true);
  assert.equal(DEFAULT_LIMITS.maxDirFiles, 5000);
  assert.equal(DEFAULT_LIMITS.maxSearchDepth, 8);
  assert.equal(DEFAULT_LIMITS.maxTextFiles, 500);
  assert.equal(DEFAULT_LIMITS.maxTextBytes, 512 * 1024);
  assert.equal(DEFAULT_LIMITS.maxTotalTextBytes, 4 * 1024 * 1024);
  await assert.rejects(
    () => scanRelease(FIXTURE_DIR, { limits: { maxTextFiles: 0 } }),
    /limit maxTextFiles must be a positive integer/
  );
  await assert.rejects(
    () => scanRelease(FIXTURE_DIR, { limits: { maxSearchDepth: -1 } }),
    /limit maxSearchDepth must be a non-negative integer/
  );
  assert.ok(TEMP_DIRS.length > 0);
  for (const dir of TEMP_DIRS) {
    assert.equal(existsSync(dir), false, `temp directory was not removed: ${path.basename(dir)}`);
  }
});
