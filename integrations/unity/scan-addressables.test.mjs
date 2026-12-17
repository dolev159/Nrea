// Tests for the optional NREA Unity Addressables release-artifact scanner.
// Experimental, synthetic-fixture-validated only; not real Unity Addressables validation.
// Usage (from repo root): node --test integrations/unity/scan-addressables.test.mjs

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import process from "node:process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  AddressablesFormatError,
  DEFAULT_LIMITS,
  VALIDATION_SCOPE,
  countAtOrAbove,
  localPathKind,
  normalizeEntry,
  parseStrictJson,
  redactLocalPath,
  sanitizeUrl,
  scanRelease,
  summarizeFindings
} from "./scan-addressables.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, "..", "..");
const FIXTURE_ROOT = path.join(REPO_ROOT, "fixtures", "unity-demo", "addressables");
const CLEAN_DIR = path.join(FIXTURE_ROOT, "clean");
const LEAKY_DIR = path.join(FIXTURE_ROOT, "leaky");
const CLEAN_CATALOG = path.join(CLEAN_DIR, "aa", "catalog.json");
const SCAN_SCRIPT = path.join(HERE, "scan-addressables.mjs");
const TEMP_PREFIX = "nrea-addressables-test-";

const TEMP_DIRS = [];
const FAKE_SECRET = ["DEMO", "ONLY", "NOT", "A", "REAL", "SECRET", "1234"].join("_");
const FAKE_PEM = ["-----BEGIN ", "PRIVATE KEY-----"].join("");
const FAKE_CLOUD_KEY = ["AKIA", "ABCDEFGHIJKLMNOP"].join("");
const FAKE_BEARER = ["Bearer ", "A".repeat(24)].join("");

function makeTemp(t) {
  const dir = mkdtempSync(path.join(tmpdir(), TEMP_PREFIX));
  TEMP_DIRS.push(dir);
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function writeFixtureFile(root, rel, content) {
  const abs = path.join(root, ...rel.split("/"));
  mkdirSync(path.dirname(abs), { recursive: true });
  writeFileSync(abs, content);
  return abs;
}

function sha256File(file) {
  return createHash("sha256").update(readFileSync(file)).digest("hex");
}

function snapshotTree(dir) {
  const result = {};
  const walk = (abs, rel) => {
    for (const entry of readdirSync(abs, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const childAbs = path.join(abs, entry.name);
      const childRel = rel ? `${rel}/${entry.name}` : entry.name;
      if (entry.isDirectory()) walk(childAbs, childRel);
      else if (entry.isFile()) result[childRel] = sha256File(childAbs);
    }
  };
  walk(dir, "");
  return result;
}

function runCli(args) {
  return spawnSync(process.execPath, [SCAN_SCRIPT, ...args], {
    cwd: REPO_ROOT,
    encoding: "utf8"
  });
}

function ruleIds(report) {
  return report.findings.map((finding) => finding.rule_id);
}

function findingsByRule(report, ruleId) {
  return report.findings.filter((finding) => finding.rule_id === ruleId);
}

function findingByRule(report, ruleId) {
  return report.findings.find((finding) => finding.rule_id === ruleId);
}

function assertNoAbsolutePaths(value, extraForbidden = []) {
  const text = typeof value === "string" ? value : JSON.stringify(value);
  assert.ok(!text.includes(REPO_ROOT), "report must not contain the repository absolute path");
  assert.ok(!text.includes(tmpdir()), "report must not contain the temp directory path");
  assert.ok(
    !/(?:^|[^A-Za-z0-9])[A-Za-z]:[\\/]/.test(text),
    "report must not contain a Windows drive path"
  );
  assert.ok(!text.includes("/home/"), "report must not contain a raw /home/ path");
  assert.ok(!text.includes("/Users/"), "report must not contain a raw /Users/ path");
  for (const forbidden of extraForbidden) {
    assert.ok(!text.includes(forbidden), `report must not contain forbidden value ${forbidden}`);
  }
}

const MINIMAL_CATALOG = '{"m_InternalIds":[]}\n';
const MINIMAL_SETTINGS = '{"m_BuildSettings":{"m_LocalBuildPath":"aa"}}\n';

test("classifiers redact local paths, sanitize URLs and normalize labels", () => {
  assert.equal(normalizeEntry("../../etc/passwd"), "etc/passwd");
  const syntheticUserPath = ["C:", "Users", "demo", "secret.txt"].join("\\");
  assert.equal(normalizeEntry(syntheticUserPath), "Users/demo/secret.txt");

  assert.equal(localPathKind("C:/BuildAgents/ci/Addressables/x.bundle"), "windows-drive");
  assert.equal(localPathKind("/home/ci/build/x.bundle"), "posix-absolute");
  assert.equal(localPathKind("file:///C:/BuildAgents/x.bundle"), "file-uri");
  assert.equal(localPathKind("https://cdn.demo.invalid/aa/x.bundle"), null);

  const windowsHome = ["C:", "Users", "demo", "project", "file.cs"].join("/");
  assert.equal(redactLocalPath(windowsHome), "[redacted-home]/project/file.cs");
  assert.equal(redactLocalPath("D:/BuildAgents/ci/file"), "[redacted-local-drive]/BuildAgents/ci/file");
  assert.equal(redactLocalPath("/home/ci/build/file"), "[redacted-home]/build/file");
  assert.equal(redactLocalPath("file:///home/ci/build/file"), "[redacted-file-uri]/build/file");
  assert.equal(redactLocalPath("\\\\server\\share\\dir\\file"), "[redacted-unc]/dir/file");
  const truncated = redactLocalPath("/home/ci/" + "long-segment/".repeat(10), 40);
  assert.ok(truncated.length <= 40);
  assert.ok(truncated.endsWith("..."));

  const sanitized = sanitizeUrl(
    "https://demo-user:demo-pass@cdn.demo.invalid/aa/x?token=SYNTHETIC_QUERY_VALUE&v=1#frag"
  );
  assert.equal(sanitized.url, "https://cdn.demo.invalid/aa/x?token=[redacted]&v=1#[redacted]");
  assert.equal(sanitized.credentials_present, true);
  assert.equal(sanitized.query_redacted, true);
  assert.equal(sanitized.secret_like_query, true);
  assert.equal(sanitized.fragment_present, true);
  assert.equal(sanitized.insecure_http, false);
  assert.ok(!sanitized.url.includes("demo-user"));
  assert.ok(!sanitized.url.includes("demo-pass"));
  assert.ok(!sanitized.url.includes("SYNTHETIC_QUERY_VALUE"));

  const insecure = sanitizeUrl("http://localhost:8080/aa?version=1");
  assert.equal(insecure.insecure_http, true);
  assert.equal(insecure.query_redacted, false);
  assert.equal(insecure.url, "http://localhost:8080/aa?version=1");

  const fallback = sanitizeUrl("http://user:pass@bad host/x?token=SECRET");
  assert.equal(fallback.valid, false);
  assert.equal(fallback.credentials_present, true);
  assert.ok(!fallback.url.includes("user:pass"));
  assert.ok(!fallback.url.includes("SECRET"));

  const opaqueQuery = sanitizeUrl(`https://cdn.demo.invalid/aa?debug=${FAKE_SECRET}`);
  assert.equal(opaqueQuery.url, "https://cdn.demo.invalid/aa?debug=[redacted]");
  assert.equal(opaqueQuery.query_redacted, true);
  assert.equal(opaqueQuery.secret_like_query, true);
  assert.ok(!opaqueQuery.url.includes(FAKE_SECRET));
});

test("strict JSON parser accepts valid JSON and rejects duplicate keys, malformed syntax and bounds", () => {
  const parsed = parseStrictJson(
    '{"a":1,"b":[true,false,null,-2.5e2,"line\\n\\u0041\\uD83D\\uDE00"],"__proto__":{"polluted":true}}'
  );
  assert.equal(Object.getPrototypeOf(parsed), null);
  assert.equal(Object.prototype.polluted, undefined);
  assert.equal(parsed.a, 1);
  assert.deepEqual(parsed.b, [true, false, null, -250, "line\nA😀"]);
  assert.equal(parsed["__proto__"].polluted, true);

  const invalidCases = [
    ["duplicate-key", '{"a":1,"a":2}', "duplicate-key"],
    ["duplicate-escaped-key", '{"a":1,"\\u0061":2}', "duplicate-key"],
    ["trailing-comma-object", '{"a":1,}', "malformed-json"],
    ["trailing-comma-array", "[1,]", "malformed-json"],
    ["trailing-data", '{"a":1} x', "malformed-json"],
    ["comment", '{/*x*/"a":1}', "malformed-json"],
    ["single-quotes", "{'a':1}", "malformed-json"],
    ["invalid-escape", '{"a":"\\x41"}', "malformed-json"],
    ["unescaped-control", '{"a":"line\nbreak"}', "malformed-json"],
    ["lone-high-surrogate", '{"a":"\\uD800"}', "malformed-json"],
    ["lone-low-surrogate", '{"a":"\\uDC00"}', "malformed-json"],
    ["bad-surrogate-pair", '{"a":"\\uD800\\u0041"}', "malformed-json"],
    ["leading-zero", '{"a":01}', "malformed-json"],
    ["nan", '{"a":NaN}', "malformed-json"],
    ["infinite-number", '{"a":1e400}', "malformed-json"],
    ["empty", "", "malformed-json"],
    ["truncated", '{"a":', "malformed-json"]
  ];
  for (const [name, text, reason] of invalidCases) {
    assert.throws(
      () => parseStrictJson(text),
      (err) => err instanceof AddressablesFormatError && err.details.reason === reason,
      name
    );
  }

  const depthOk = parseStrictJson('{"a":{"b":1}}', { maxDepth: 2 });
  assert.equal(depthOk.a.b, 1);
  assert.throws(
    () => parseStrictJson('{"a":{"b":1}}', { maxDepth: 1 }),
    (err) => err instanceof AddressablesFormatError && err.details.reason === "bounds-exceeded"
  );
  assert.equal(parseStrictJson('{"a":1}', { maxNodes: 2 }).a, 1);
  assert.throws(
    () => parseStrictJson('{"a":1}', { maxNodes: 1 }),
    (err) => err instanceof AddressablesFormatError && err.details.reason === "bounds-exceeded"
  );
  assert.equal(parseStrictJson('"abc"', { maxStringLength: 3 }), "abc");
  assert.throws(
    () => parseStrictJson('"abcd"', { maxStringLength: 3 }),
    (err) => err instanceof AddressablesFormatError && err.details.reason === "bounds-exceeded"
  );
  assert.throws(() => parseStrictJson("{}", { maxDepth: 0 }), /maxDepth must be a positive integer/);
  assert.throws(() => parseStrictJson(Buffer.from("{}")), /JSON input must be a string/);
});

test("clean synthetic fixture parses all artifacts and passes the default high gate", async () => {
  const report = await scanRelease(CLEAN_DIR);
  assert.equal(report.experimental, true);
  assert.equal(report.validation_scope, VALIDATION_SCOPE);
  assert.match(report.validation_scope, /synthetic fixtures/);
  assert.match(report.validation_scope, /real Unity 6000\.7\.0f1 Addressables 4\.2\.0 JSON-catalog build/);
  assert.match(report.validation_scope, /binary catalogs/);
  assert.equal(report.target_kind, "release-directory");
  assert.equal(report.root_label, "clean");
  assert.equal(report.scan_complete, true);
  assert.equal(report.scan_truncated_reasons.length, 0);
  assert.equal(report.artifacts_found, 4);
  assert.equal(report.artifacts_scanned, 4);
  assert.equal(report.artifacts_truncated, false);
  assert.equal(report.files_found, 4);
  assert.equal(report.files_scanned, 4);
  assert.deepEqual(
    report.artifacts.map((artifact) => [artifact.path, artifact.kind, artifact.complete]),
    [
      ["aa/catalog.hash", "catalog_hash", true],
      ["aa/catalog.json", "catalog", true],
      ["aa/link.xml", "link_xml", true],
      ["aa/settings.json", "settings", true]
    ]
  );
  const catalog = report.artifacts.find((artifact) => artifact.kind === "catalog");
  const settings = report.artifacts.find((artifact) => artifact.kind === "settings");
  const hash = report.artifacts.find((artifact) => artifact.kind === "catalog_hash");
  const linkXml = report.artifacts.find((artifact) => artifact.kind === "link_xml");
  assert.equal(catalog.json.root_type, "object");
  assert.ok(catalog.json.strings_inspected > 0);
  assert.ok(settings.json.strings_inspected > 0);
  assert.equal(hash.hash.hash_like, true);
  assert.equal(hash.hash.chars, 64);
  assert.equal(linkXml.xml.root, "linker");
  assert.equal(linkXml.xml.preserve_assembly_count, 1);
  assert.equal(linkXml.xml.preserve_type_count, 1);
  assert.equal(linkXml.xml.doctype_present, false);
  assert.equal(linkXml.xml.entity_declaration_present, false);

  assert.equal(report.local_paths_total, 0);
  assert.equal(report.remote_urls_total, 0);
  assert.equal(report.secret_like_total, 0);
  assert.ok(report.load_path_config_total > 0);
  assert.ok(
    report.load_path_config.some(
      (config) =>
        config.key === "m_LocalBuildPath" &&
        config.remote === false &&
        config.value.startsWith("[UnityEngine.AddressableAssets")
    )
  );
  assert.ok(
    report.load_path_config.some(
      (config) =>
        config.key === "m_RemoteLoadPath" &&
        config.remote === true &&
        config.value === "{SyntheticCleanRemoteLoadPath}/aa"
    )
  );

  assert.deepEqual(
    ruleIds(report).sort(),
    ["NREA-ADDR-001", "NREA-ADDR-001", "NREA-ADDR-001", "NREA-ADDR-001", "NREA-ADDR-003"]
  );
  assert.equal(findingByRule(report, "NREA-ADDR-003").severity, "low");
  assert.equal(findingByRule(report, "NREA-ADDR-008"), undefined);
  assert.equal(findingByRule(report, "NREA-ADDR-009"), undefined);
  assert.equal(report.summary.critical, 0);
  assert.equal(report.summary.high, 0);
  assert.equal(report.summary.medium, 0);
  assert.equal(report.summary.low, 1);
  assert.equal(report.summary.info, 4);
  assert.equal(countAtOrAbove(report.findings, "high"), 0);
  assert.equal(countAtOrAbove(report.findings, "low"), 1);
  assertNoAbsolutePaths(report);
});

test("leaky synthetic fixture reports local paths, remote config, shipped files and redacted secrets", async () => {
  const before = snapshotTree(LEAKY_DIR);
  const report = await scanRelease(LEAKY_DIR);
  const after = snapshotTree(LEAKY_DIR);
  assert.deepEqual(after, before, "scanner must never rewrite inspected artifacts");

  assert.equal(report.target_kind, "release-directory");
  assert.equal(report.root_label, "leaky");
  assert.equal(report.scan_complete, true);
  assert.equal(report.artifacts_found, 4);
  assert.equal(report.artifacts_scanned, 4);
  assert.equal(report.files_found, 7);
  assert.equal(report.files_scanned, 7);
  assert.ok(report.artifacts.every((artifact) => artifact.complete));
  for (const artifact of report.artifacts) {
    const rel = artifact.path;
    assert.equal(artifact.sha256, before[rel], `sha256 mismatch for ${rel}`);
  }

  assert.equal(report.local_paths_total, 8);
  assert.ok(report.local_paths.some((entry) => entry.kind === "windows-drive"));
  assert.ok(report.local_paths.some((entry) => entry.kind === "posix-absolute"));
  assert.ok(
    report.local_paths.some(
      (entry) =>
        entry.source === "aa/catalog.json" &&
        entry.location === "$.m_InternalIds[0]" &&
        entry.redacted_value === "[redacted-local-drive]/BuildAgents/ci/Addressables/ServerData/aa/pricing.bundle"
    )
  );
  assert.ok(
    report.local_paths.some(
      (entry) =>
        entry.source === "aa/catalog.json" &&
        entry.location === "$.m_InternalIds[1]" &&
        entry.redacted_value === "[redacted-home]/build/Addressables/ServerData/aa/scenes.bundle"
    )
  );

  assert.equal(report.remote_urls_total, 7);
  const safeUrl = report.remote_urls.find(
    (entry) => entry.location === "$.m_InternalIds[2]" && entry.source === "aa/catalog.json"
  );
  assert.equal(safeUrl.url, "https://cdn.demo.invalid/aa/pricing.bundle?version=1");
  assert.equal(safeUrl.query_redacted, false);
  assert.equal(safeUrl.insecure_http, false);
  const localHttp = report.remote_urls.find(
    (entry) => entry.location === "$.m_InternalIds[3]" && entry.source === "aa/catalog.json"
  );
  assert.equal(localHttp.url, "http://127.0.0.1:8080/aa/local.bundle");
  assert.equal(localHttp.insecure_http, true);
  const tokenUrl = report.remote_urls.find(
    (entry) => entry.location === "$.m_InternalIds[4]" && entry.source === "aa/catalog.json"
  );
  assert.equal(tokenUrl.url, "https://cdn.demo.invalid/aa/private.bundle?token=[redacted]");
  assert.equal(tokenUrl.query_redacted, true);
  assert.equal(tokenUrl.secret_like_query, true);

  assert.ok(
    report.load_path_config.some(
      (config) =>
        config.source === "aa/settings.json" &&
        config.key === "Remote.LoadPath" &&
        config.remote === true &&
        config.value === "https://cdn.demo.invalid/aa"
    )
  );
  assert.ok(
    report.load_path_config.some(
      (config) =>
        config.source === "aa/settings.json" &&
        config.key === "m_LocalBuildPath" &&
        config.remote === false
    )
  );
  assert.ok(
    report.load_path_config.some(
      (config) =>
        config.source === "aa/settings.json" &&
        config.key === "Remote.BuildPath" &&
        config.remote === true &&
        config.value.startsWith("[redacted-local-drive]/")
    )
  );

  assert.equal(report.secret_like_total, 3);
  const labels = report.secret_like.map((entry) => entry.label);
  assert.ok(labels.includes("secret-like key/value"));
  assert.ok(labels.includes("secret-like URL component"));
  assert.ok(labels.includes("secret-like key/value assignment"));
  for (const entry of report.secret_like) {
    assert.equal(entry.redacted, "[redacted-secret-like]");
  }
  assert.ok(!JSON.stringify(report).includes(FAKE_SECRET), "secret value must never appear in report");

  const sourceMap = findingByRule(report, "NREA-ADDR-004");
  assert.ok(sourceMap);
  assert.equal(sourceMap.path, "aa/WebGL/Demo.js.map");
  assert.equal(sourceMap.severity, "medium");
  const devConfig = findingByRule(report, "NREA-ADDR-005");
  assert.ok(devConfig);
  assert.equal(devConfig.path, "config/dev.json");
  assert.equal(devConfig.severity, "medium");
  const docs = findingByRule(report, "NREA-ADDR-006");
  assert.ok(docs);
  assert.equal(docs.path, "docs/dev-notes.md");
  assert.equal(docs.severity, "medium");

  const localCatalog = findingByRule(report, "NREA-ADDR-002");
  assert.ok(localCatalog);
  assert.equal(localCatalog.severity, "medium");
  assert.ok(findingsByRule(report, "NREA-ADDR-002").some((finding) => finding.path === "aa/settings.json"));
  assert.ok(findingsByRule(report, "NREA-ADDR-002").some((finding) => finding.path === "aa/WebGL/Demo.js.map"));
  const remoteCatalog = findingByRule(report, "NREA-ADDR-003");
  assert.ok(remoteCatalog);
  assert.equal(remoteCatalog.severity, "high");
  assert.match(remoteCatalog.evidence, /insecure-http/);
  assert.match(remoteCatalog.evidence, /secret-like-url-component/);
  const secretCatalog = findingByRule(report, "NREA-ADDR-007");
  assert.ok(secretCatalog);
  assert.equal(secretCatalog.severity, "high");
  assert.equal(findingsByRule(report, "NREA-ADDR-007").length, 2);
  assert.equal(findingsByRule(report, "NREA-ADDR-008").length, 0);
  assert.equal(findingsByRule(report, "NREA-ADDR-009").length, 0);

  assert.equal(report.summary.critical, 0);
  assert.equal(report.summary.high, 4);
  assert.equal(report.summary.medium, 6);
  assert.equal(report.summary.low, 0);
  assert.equal(report.summary.info, 4);
  assert.equal(countAtOrAbove(report.findings, "high"), 4);
  assertNoAbsolutePaths(report, [FAKE_SECRET, "C:/BuildAgents", "/home/ci"]);
});

test("fixture parent directory discovers clean and leaky artifacts with relative paths", async () => {
  const report = await scanRelease(FIXTURE_ROOT);
  assert.equal(report.root_label, "addressables");
  assert.equal(report.artifacts_found, 8);
  assert.equal(report.artifacts_scanned, 8);
  assert.equal(report.files_found, 11);
  assert.equal(report.files_scanned, 11);
  assert.equal(report.scan_complete, true);
  assert.ok(report.artifacts.some((artifact) => artifact.path === "clean/aa/catalog.json"));
  assert.ok(report.artifacts.some((artifact) => artifact.path === "leaky/aa/catalog.json"));
  assert.equal(report.summary.high, 4);
  assert.equal(report.summary.medium, 6);
  assert.equal(report.summary.low, 1);
  assert.equal(report.summary.info, 8);
  assert.equal(findingByRule(report, "NREA-ADDR-009"), undefined);
  assertNoAbsolutePaths(report, [FAKE_SECRET, "C:/BuildAgents", "/home/ci"]);
});

test("missing catalog fails closed low and single artifact target notes limited scope", async (t) => {
  const dir = makeTemp(t);
  writeFixtureFile(dir, "aa/settings.json", MINIMAL_SETTINGS);
  writeFixtureFile(dir, "readme.txt", "Synthetic release notes only.\n");
  const report = await scanRelease(dir);
  const missing = findingByRule(report, "NREA-ADDR-009");
  assert.ok(missing);
  assert.equal(missing.severity, "low");
  assert.equal(missing.path, path.basename(dir));
  assert.equal(countAtOrAbove(report.findings, "high"), 0);
  assert.equal(countAtOrAbove(report.findings, "low"), 1);
  assert.equal(report.artifacts_scanned, 1);
  assert.equal(report.artifacts[0].kind, "settings");
  assert.equal(report.artifacts[0].complete, true);
  assert.ok(report.notes.some((note) => note.includes("no catalog.json found")));
  assertNoAbsolutePaths(report);

  const emptyDir = makeTemp(t);
  const emptyReport = await scanRelease(emptyDir);
  assert.equal(findingByRule(emptyReport, "NREA-ADDR-009").severity, "low");
  assert.equal(emptyReport.artifacts_found, 0);
  assert.equal(emptyReport.scan_complete, true);

  const single = await scanRelease(CLEAN_CATALOG);
  assert.equal(single.target_kind, "artifact-file");
  assert.equal(single.root_label, "catalog.json");
  assert.equal(single.artifacts_found, 1);
  assert.equal(single.artifacts_scanned, 1);
  assert.equal(single.artifacts[0].kind, "catalog");
  assert.equal(single.artifacts[0].complete, true);
  assert.equal(findingByRule(single, "NREA-ADDR-009"), undefined);
  assert.ok(single.notes.some((note) => note.includes("single artifact file target")));
  assert.equal(single.summary.high, 0);
  assertNoAbsolutePaths(single);
});

test("malformed JSON, duplicate keys, encoding, shape, hash and link.xml fail closed high", async (t) => {
  const cases = [
    {
      name: "duplicate-key",
      rel: "catalog.json",
      content: '{"m_InternalIds":[],"m_InternalIds":[]}',
      reason: "duplicate-key",
      pattern: /duplicate object key/
    },
    {
      name: "syntax-error",
      rel: "catalog.json",
      content: '{"m_InternalIds":[}',
      reason: "malformed-json",
      pattern: /strict JSON parse failed/
    },
    {
      name: "bom",
      rel: "catalog.json",
      content: Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(MINIMAL_CATALOG, "utf8")]),
      reason: "malformed-encoding",
      pattern: /byte-order mark/
    },
    {
      name: "invalid-utf8",
      rel: "catalog.json",
      content: Buffer.from([0x7b, 0xff, 0x7d]),
      reason: "malformed-encoding",
      pattern: /not valid UTF-8/
    },
    {
      name: "unrecognized-catalog-shape",
      rel: "catalog.json",
      content: '{"hello":"world"}',
      reason: "unrecognized-shape",
      pattern: /lacks recognizable Addressables catalog fields/
    },
    {
      name: "settings-root-array",
      rel: "settings.json",
      content: "[]",
      reason: "invalid-shape",
      pattern: /root must be a JSON object/
    },
    {
      name: "unrecognized-settings-shape",
      rel: "settings.json",
      content: '{"hello":"world"}',
      reason: "unrecognized-shape",
      pattern: /lacks recognizable Addressables settings fields/
    },
    {
      name: "malformed-hash",
      rel: "catalog.hash",
      content: "not-a-hash\n",
      reason: "malformed-hash",
      pattern: /expected 16-128 hexadecimal/
    },
    {
      name: "empty-hash",
      rel: "catalog.hash",
      content: " \n\t",
      reason: "malformed-hash",
      pattern: /catalog.hash is empty/
    },
    {
      name: "malformed-link-xml",
      rel: "link.xml",
      content: "<not-linker />\n",
      reason: "malformed-xml",
      pattern: /expected a <linker> XML document/
    },
    {
      name: "invalid-utf8-link-xml",
      rel: "link.xml",
      content: Buffer.from([0x3c, 0xff, 0x3e]),
      reason: "malformed-encoding",
      pattern: /not valid UTF-8/
    }
  ];

  for (const item of cases) {
    const dir = makeTemp(t);
    writeFixtureFile(dir, item.rel, item.content);
    const report = await scanRelease(dir);
    assert.equal(report.scan_complete, false, item.name);
    const artifact = report.artifacts[0];
    assert.equal(artifact.complete, false, item.name);
    assert.equal(artifact.error !== null, true, item.name);
    assert.ok(artifact.limited_reasons.includes(item.reason), `${item.name}: ${artifact.limited_reasons}`);
    assert.match(artifact.error, item.pattern, item.name);
    const fail = findingsByRule(report, "NREA-ADDR-008").find((finding) => finding.path === item.rel);
    assert.ok(fail, item.name);
    assert.equal(fail.severity, "high", item.name);
    assert.equal(findingsByRule(report, "NREA-ADDR-001").some((finding) => finding.path === item.rel), false, item.name);
    assert.equal(report.summary.high >= 1, true, item.name);
    assertNoAbsolutePaths(report);
    if (item.name === "malformed-hash") {
      assert.equal(artifact.hash.hash_like, false);
      assert.equal(artifact.hash.value_preview, "[redacted-non-hash]");
      assert.ok(!JSON.stringify(report).includes("not-a-hash"));
    }
  }

  const dir = makeTemp(t);
  writeFixtureFile(dir, "catalog.json", MINIMAL_CATALOG);
  writeFixtureFile(dir, "settings.json", '{"m_BuildSettings":{"m_LocalBuildPath":"aa"},"m_BuildSettings":{}}');
  const report = await scanRelease(dir);
  assert.equal(report.scan_complete, false);
  assert.equal(report.artifacts.find((artifact) => artifact.kind === "catalog").complete, true);
  const settings = report.artifacts.find((artifact) => artifact.kind === "settings");
  assert.equal(settings.complete, false);
  assert.ok(settings.limited_reasons.includes("duplicate-key"));
  assert.equal(findingsByRule(report, "NREA-ADDR-008").length, 1);
});

test("oversized artifacts fail closed before hashing and JSON bounds fail closed", async (t) => {
  const oversized = await scanRelease(CLEAN_DIR, { limits: { maxJsonBytes: 32 } });
  assert.equal(oversized.scan_complete, false);
  for (const kind of ["catalog", "settings"]) {
    const artifact = oversized.artifacts.find((item) => item.kind === kind);
    assert.equal(artifact.complete, false, kind);
    assert.equal(artifact.sha256, null, kind);
    assert.ok(artifact.bytes > 32, kind);
    assert.ok(artifact.limited_reasons.includes("bounds-exceeded"), kind);
    assert.match(artifact.error, /exceeds limit 32; it was not opened or hashed/, kind);
  }
  for (const kind of ["catalog_hash", "link_xml"]) {
    const artifact = oversized.artifacts.find((item) => item.kind === kind);
    assert.equal(artifact.complete, true, kind);
  }
  assert.equal(findingsByRule(oversized, "NREA-ADDR-008").length, 2);
  assert.equal(findingsByRule(oversized, "NREA-ADDR-001").length, 2);
  assertNoAbsolutePaths(oversized);

  const fileLimit = await scanRelease(CLEAN_DIR, { limits: { maxFileBytes: 32 } });
  assert.equal(fileLimit.scan_complete, false);
  for (const artifact of fileLimit.artifacts) {
    assert.equal(artifact.complete, false);
    assert.equal(artifact.sha256, null);
    assert.ok(artifact.limited_reasons.includes("bounds-exceeded"));
  }
  assert.equal(findingsByRule(fileLimit, "NREA-ADDR-008").length, 4);
  assert.equal(findingsByRule(fileLimit, "NREA-ADDR-001").length, 0);

  const totalLimit = await scanRelease(CLEAN_DIR, { limits: { maxTotalBytes: 20 } });
  assert.equal(totalLimit.scan_complete, false);
  for (const artifact of totalLimit.artifacts) {
    assert.equal(artifact.complete, false);
    assert.equal(artifact.sha256, null);
    assert.match(artifact.error, /maxTotalBytes 20/);
  }

  const depthDir = makeTemp(t);
  writeFixtureFile(depthDir, "catalog.json", '{"m_InternalIds":[[["x"]]]}');
  const depthLimited = await scanRelease(depthDir, { limits: { maxJsonDepth: 2 } });
  assert.equal(depthLimited.artifacts[0].complete, false);
  assert.ok(depthLimited.artifacts[0].limited_reasons.includes("bounds-exceeded"));
  assert.match(depthLimited.artifacts[0].error, /maxJsonDepth 2/);
  assert.equal(findingsByRule(depthLimited, "NREA-ADDR-008")[0].severity, "high");

  const nodeLimited = await scanRelease(CLEAN_DIR, { limits: { maxJsonNodes: 2 } });
  const nodeCatalog = nodeLimited.artifacts.find((artifact) => artifact.kind === "catalog");
  assert.equal(nodeCatalog.complete, false);
  assert.ok(nodeCatalog.limited_reasons.includes("bounds-exceeded"));
  assert.match(nodeCatalog.error, /maxJsonNodes 2/);

  const stringLimited = await scanRelease(CLEAN_DIR, { limits: { maxJsonStringLength: 10 } });
  const stringCatalog = stringLimited.artifacts.find((artifact) => artifact.kind === "catalog");
  assert.equal(stringCatalog.complete, false);
  assert.ok(stringCatalog.limited_reasons.includes("bounds-exceeded"));
  assert.match(stringCatalog.error, /maxJsonStringLength 10/);

  await assert.rejects(
    scanRelease(CLEAN_DIR, { limits: { maxJsonBytes: 0 } }),
    /limit maxJsonBytes must be a positive integer/
  );
  await assert.rejects(
    scanRelease(CLEAN_DIR, { limits: { maxSearchDepth: -1 } }),
    /limit maxSearchDepth must be a non-negative integer/
  );
  await assert.rejects(
    scanRelease(CLEAN_DIR, { limits: { maxJsonDepth: 999 } }),
    /limit maxJsonDepth must be at most 256/
  );
});

test("directory and text bounds fail closed high instead of silently truncating", async (t) => {
  const dir = makeTemp(t);
  writeFixtureFile(dir, "aa/catalog.json", MINIMAL_CATALOG);
  writeFixtureFile(dir, "aa/notes.txt", "Synthetic notes file with enough text for a size bound.\n");
  writeFixtureFile(dir, "aa/extra1.txt", "extra one\n");
  writeFixtureFile(dir, "aa/extra2.txt", "extra two\n");

  const textLimited = await scanRelease(dir, { limits: { maxTextBytes: 20 } });
  assert.equal(textLimited.scan_complete, false);
  assert.ok(textLimited.scan_truncated_reasons.includes("max-text-bytes"));
  assert.equal(findingsByRule(textLimited, "NREA-ADDR-008").some((finding) => finding.severity === "high"), true);
  assert.ok(textLimited.notes.some((note) => note.includes("maxTextBytes 20")));

  const totalTextLimited = await scanRelease(dir, { limits: { maxTotalTextBytes: 35 } });
  assert.equal(totalTextLimited.scan_complete, false);
  assert.ok(totalTextLimited.scan_truncated_reasons.includes("max-total-text-bytes"));
  assert.equal(findingsByRule(totalTextLimited, "NREA-ADDR-008").length, 1);

  const fileLimited = await scanRelease(dir, { limits: { maxFiles: 1 } });
  assert.equal(fileLimited.scan_complete, false);
  assert.equal(fileLimited.files_truncated, true);
  assert.equal(fileLimited.files_found, 4);
  assert.equal(fileLimited.files_scanned, 2);
  assert.ok(fileLimited.scan_truncated_reasons.includes("max-files"));
  assert.equal(findingsByRule(fileLimited, "NREA-ADDR-008").length, 1);

  const artifactLimited = await scanRelease(CLEAN_DIR, { limits: { maxAddressablesFiles: 2 } });
  assert.equal(artifactLimited.artifacts_found, 4);
  assert.equal(artifactLimited.artifacts_scanned, 2);
  assert.equal(artifactLimited.artifacts_truncated, true);
  assert.ok(artifactLimited.scan_truncated_reasons.includes("max-addressables-files"));
  assert.equal(findingsByRule(artifactLimited, "NREA-ADDR-008").length, 1);

  const entriesLimited = await scanRelease(CLEAN_DIR, { limits: { maxEntriesVisited: 1 } });
  assert.equal(entriesLimited.artifacts_found, 0);
  assert.equal(entriesLimited.scan_complete, false);
  assert.ok(entriesLimited.scan_truncated_reasons.includes("max-entries-visited"));
  assert.ok(findingsByRule(entriesLimited, "NREA-ADDR-008").some((finding) => finding.severity === "high"));
  assert.ok(findingsByRule(entriesLimited, "NREA-ADDR-009").some((finding) => finding.severity === "low"));

  const depthLimited = await scanRelease(CLEAN_DIR, { limits: { maxSearchDepth: 0 } });
  assert.equal(depthLimited.artifacts_found, 0);
  assert.equal(depthLimited.scan_complete, false);
  assert.ok(depthLimited.scan_truncated_reasons.includes("max-search-depth"));
  assert.ok(findingsByRule(depthLimited, "NREA-ADDR-008").some((finding) => finding.severity === "high"));
  assert.ok(findingsByRule(depthLimited, "NREA-ADDR-009").some((finding) => finding.severity === "low"));
});

test("secret-like patterns and URL credentials are detected and never echoed", async (t) => {
  const dir = makeTemp(t);
  const catalog = {
    m_InternalIds: [
      "https://demo-user:demo-pass@cdn.demo.invalid/aa/x?api_key=SYNTHETIC_QUERY_VALUE&v=1"
    ],
    notePem: `${FAKE_PEM}\nSYNTHETIC_BODY`,
    noteCloud: FAKE_CLOUD_KEY,
    noteBearer: FAKE_BEARER,
    password: FAKE_SECRET,
    nested: { clientSecret: FAKE_SECRET }
  };
  writeFixtureFile(dir, "catalog.json", JSON.stringify(catalog, null, 2));
  writeFixtureFile(dir, "notes.txt", `Synthetic text\n{"apiKey": "${FAKE_SECRET}"}\n`);
  const report = await scanRelease(dir);
  assert.equal(report.artifacts[0].complete, true);
  assert.equal(report.secret_like_total >= 7, true);
  const secretFinding = findingByRule(report, "NREA-ADDR-007");
  assert.ok(secretFinding);
  assert.equal(secretFinding.severity, "critical");
  assert.equal(findingsByRule(report, "NREA-ADDR-007").length, 2);
  assert.ok(report.secret_like.some((entry) => entry.label === "PEM private-key header" && entry.severity === "critical"));
  assert.ok(report.secret_like.some((entry) => entry.label === "cloud access key pattern"));
  assert.ok(report.secret_like.some((entry) => entry.label === "Bearer token pattern"));
  assert.ok(report.secret_like.some((entry) => entry.label === "secret-like key/value"));
  assert.ok(report.secret_like.some((entry) => entry.label === "URL userinfo credentials"));
  assert.ok(report.secret_like.some((entry) => entry.label === "secret-like URL component"));

  const remote = report.remote_urls[0];
  assert.equal(remote.credentials_present, true);
  assert.equal(remote.query_redacted, true);
  assert.equal(remote.secret_like_query, true);
  assert.ok(!remote.url.includes("demo-user"));
  assert.ok(!remote.url.includes("demo-pass"));
  assert.ok(!remote.url.includes("SYNTHETIC_QUERY_VALUE"));
  assert.equal(remote.url, "https://cdn.demo.invalid/aa/x?api_key=[redacted]&v=1");
  const remoteFinding = findingByRule(report, "NREA-ADDR-003");
  assert.equal(remoteFinding.severity, "high");
  assert.match(remoteFinding.evidence, /url-credentials/);
  assert.match(remoteFinding.evidence, /secret-like-url-component/);

  const text = JSON.stringify(report);
  for (const forbidden of [
    FAKE_SECRET,
    FAKE_PEM,
    FAKE_CLOUD_KEY,
    FAKE_BEARER,
    "SYNTHETIC_BODY",
    "demo-user",
    "demo-pass",
    "SYNTHETIC_QUERY_VALUE"
  ]) {
    assert.ok(!text.includes(forbidden), `report must not contain ${forbidden}`);
  }
  for (const entry of report.secret_like) {
    assert.equal(entry.redacted, "[redacted-secret-like]");
  }
  assertNoAbsolutePaths(report);
});

test("CLI JSON/exit behavior matches the other NREA adapters", async (t) => {
  const dir = makeTemp(t);
  const cleanJson = path.join(dir, "out", "clean-report.json");
  const cleanRun = runCli([CLEAN_DIR, "--json", cleanJson, "--fail-on", "high"]);
  assert.equal(cleanRun.status, 0, cleanRun.stderr);
  assert.match(cleanRun.stdout, /unity-addressables-adapter \(experimental\): 4\/4 artifact\(s\)/);
  assert.match(cleanRun.stdout, /NREA-ADDR-003/);
  const cleanReport = JSON.parse(readFileSync(cleanJson, "utf8"));
  assert.equal(cleanReport.experimental, true);
  assert.equal(cleanReport.validation_scope, VALIDATION_SCOPE);
  assert.equal(cleanReport.summary.high, 0);
  assertNoAbsolutePaths(cleanReport);

  assert.equal(runCli([CLEAN_DIR, "--fail-on", "low"]).status, 1);
  assert.match(runCli([CLEAN_DIR, "--fail-on", "low"]).stderr, /at or above severity "low"/);
  assert.equal(runCli([CLEAN_DIR, "--fail-on", "info"]).status, 1);
  assert.equal(runCli([CLEAN_DIR, "--fail-on-severity", "high"]).status, 0);

  const leakyJson = path.join(dir, "leaky-report.json");
  const leakyRun = runCli([LEAKY_DIR, "--json", leakyJson, "--fail-on", "high"]);
  assert.equal(leakyRun.status, 1);
  assert.match(leakyRun.stderr, /4 finding\(s\) at or above severity "high"/);
  assert.match(leakyRun.stdout, /NREA-ADDR-004/);
  assert.ok(!leakyRun.stdout.includes(FAKE_SECRET));
  const leakyReport = JSON.parse(readFileSync(leakyJson, "utf8"));
  assert.equal(leakyReport.summary.high, 4);
  assert.ok(!JSON.stringify(leakyReport).includes(FAKE_SECRET));
  assertNoAbsolutePaths(leakyReport, [FAKE_SECRET, "C:/BuildAgents", "/home/ci"]);

  assert.equal(runCli([LEAKY_DIR, "--fail-on", "none"]).status, 0);
  assert.equal(runCli([LEAKY_DIR, "--fail-on", "critical"]).status, 0);

  const corruptDir = makeTemp(t);
  writeFixtureFile(corruptDir, "catalog.json", '{"m_InternalIds":[],"m_InternalIds":[]}');
  const corruptJson = path.join(dir, "corrupt-report.json");
  const corruptRun = runCli([corruptDir, "--json", corruptJson, "--fail-on", "high"]);
  assert.equal(corruptRun.status, 1);
  const corruptReport = JSON.parse(readFileSync(corruptJson, "utf8"));
  assert.equal(corruptReport.scan_complete, false);
  assert.equal(findingsByRule(corruptReport, "NREA-ADDR-008")[0].severity, "high");
  assertNoAbsolutePaths(corruptReport);

  const oversizedJson = path.join(dir, "oversized-report.json");
  const oversizedRun = runCli([
    CLEAN_DIR,
    "--json",
    oversizedJson,
    "--max-json-bytes",
    "32",
    "--fail-on",
    "high"
  ]);
  assert.equal(oversizedRun.status, 1);
  const oversizedReport = JSON.parse(readFileSync(oversizedJson, "utf8"));
  assert.equal(oversizedReport.artifacts.find((artifact) => artifact.kind === "catalog").sha256, null);
  assert.match(
    oversizedReport.artifacts.find((artifact) => artifact.kind === "catalog").error,
    /exceeds limit 32/
  );
  assertNoAbsolutePaths(oversizedReport);

  assert.equal(runCli([LEAKY_DIR, "--max-files", "1"]).status, 1);
  assert.equal(runCli([CLEAN_CATALOG]).status, 0);

  const helpRun = runCli(["--help"]);
  assert.equal(helpRun.status, 0);
  assert.match(helpRun.stdout, /Usage: node scan-addressables\.mjs/);
  assert.match(helpRun.stdout, /Experimental: validated against synthetic fixtures/);
  assert.equal(runCli([]).status, 2);
  assert.equal(runCli([path.join(dir, "missing")]).status, 2);
  assert.equal(runCli([CLEAN_DIR, "--bogus"]).status, 2);
  assert.equal(runCli([CLEAN_DIR, "--json"]).status, 2);
  assert.equal(runCli([CLEAN_DIR, "--fail-on", "bogus"]).status, 2);
  assert.equal(runCli([CLEAN_DIR, "--max-json-depth", "0"]).status, 2);
  assert.equal(runCli([CLEAN_DIR, "--max-json-depth", "999"]).status, 2);
  assert.equal(runCli([CLEAN_DIR, "--max-files", "0"]).status, 2);
  assert.equal(runCli([CLEAN_DIR, "--max-json-bytes", "999999999"]).status, 2);
  assert.equal(runCli([CLEAN_CATALOG.replace("catalog.json", "settings.json"), "--max-search-depth", "x"]).status, 2);
  assert.equal(runCli([path.join(REPO_ROOT, "README.md")]).status, 2);
});

test("summary helpers and defaults are bounded", () => {
  assert.equal(DEFAULT_LIMITS.maxJsonBytes, 2 * 1024 * 1024);
  assert.equal(DEFAULT_LIMITS.maxJsonDepth, 64);
  assert.equal(DEFAULT_LIMITS.maxFiles, 500);
  const summary = summarizeFindings([
    { severity: "critical" },
    { severity: "high" },
    { severity: "medium" },
    { severity: "low" },
    { severity: "low" },
    { severity: "info" }
  ]);
  assert.deepEqual(summary, { critical: 1, high: 1, medium: 1, low: 2, info: 1, total: 6 });
  const findings = [
    { severity: "critical" },
    { severity: "high" },
    { severity: "medium" },
    { severity: "low" },
    { severity: "info" }
  ];
  assert.equal(countAtOrAbove(findings, "none"), 0);
  assert.equal(countAtOrAbove(findings, "critical"), 1);
  assert.equal(countAtOrAbove(findings, "high"), 2);
  assert.equal(countAtOrAbove(findings, "medium"), 3);
  assert.equal(countAtOrAbove(findings, "low"), 4);
  assert.equal(countAtOrAbove(findings, "info"), 5);
});

test("mixed URL/path config values and path lists are fully redacted", async (t) => {
  const dir = makeTemp(t);
  const user = "alice";
  const home = ["C:", "Users", user].join("\\");
  const build = ["C:", "build"].join("\\");
  const token = ["SYNTHETIC", "SECRET", "1234567890"].join("_");
  writeFixtureFile(dir, "aa/catalog.json", MINIMAL_CATALOG);
  writeFixtureFile(
    dir,
    "aa/settings.json",
    JSON.stringify({
      m_BuildSettings: {
        m_RemoteLoadPath: `https://cdn.example.invalid/aa ${home}\\secret-project`,
        m_RemoteCatalogLoadPath: `https://cdn.example.invalid/cat api_key=${token}`,
        m_LocalBuildPath: `${build};${home}\\second-project`
      }
    })
  );
  const report = await scanRelease(dir);
  const text = JSON.stringify(report);
  for (const forbidden of [user, token, build, home, `Users\\${user}`]) {
    assert.ok(!text.includes(forbidden), `report leaked ${forbidden}`);
  }
  assert.ok(text.includes("[redacted"));
  assertNoAbsolutePaths(report, [user]);
  const fileUriPath = ["file:", "", "C:", "Users", user, "proj"].join("/");
  const fileUri = redactLocalPath(`${fileUriPath}?token=${token}`);
  assert.ok(!fileUri.includes(user) && !fileUri.includes("SYNTHETIC"));
  const extended = redactLocalPath(["\\\\?\\", home, "secret-project"].join("\\"));
  assert.ok(!extended.includes(user));
});

function runtimeSettings(overrides = {}) {
  return {
    m_buildTarget: "StandaloneWindows64",
    m_SettingsHash: "0123456789abcdef0123456789abcdef",
    m_CatalogLocations: [
      {
        m_Keys: ["AddressablesMainContentCatalog"],
        m_InternalId: "{UnityEngine.AddressableAssets.Addressables.RuntimePath}/catalog.json",
        m_Provider: "UnityEngine.AddressableAssets.ResourceProviders.JsonCatalogProvider",
        m_Dependencies: [],
        m_ResourceType: {
          m_AssemblyName: "Unity.Addressables",
          m_ClassName: "UnityEngine.AddressableAssets.ResourceLocators.JsonContentCatalogData"
        },
        SerializedData: [7, 21, 85, 0, 255]
      }
    ],
    m_LogResourceManagerExceptions: true,
    m_ExtraInitializationData: [],
    m_DisableCatalogUpdateOnStart: false,
    m_IsLocalCatalogInBundle: false,
    m_CertificateHandlerType: { m_AssemblyName: "", m_ClassName: "" },
    m_AddressablesVersion: "4.2.0",
    m_maxConcurrentWebRequests: 3,
    m_CatalogRequestsTimeout: 0,
    ...overrides
  };
}

function cloneRuntimeSettings(overrides = {}) {
  return { ...JSON.parse(JSON.stringify(runtimeSettings())), ...overrides };
}

test("real Addressables 4.2.0 runtime settings schema is audited safely", async (t) => {
  const dir = makeTemp(t);
  writeFixtureFile(dir, "aa/catalog.json", MINIMAL_CATALOG);
  writeFixtureFile(dir, "aa/settings.json", JSON.stringify(runtimeSettings()));
  const report = await scanRelease(dir);
  assert.equal(report.scan_complete, true);
  const settings = report.artifacts.find((artifact) => artifact.kind === "settings");
  assert.equal(settings.complete, true);
  assert.equal(settings.error, null);
  assert.equal(settings.json.settings_schema, "runtime");
  assert.equal(settings.json.addressables_version, "4.2.0");
  assert.equal(settings.json.build_target, "StandaloneWindows64");
  assert.equal(settings.json.catalog_location_count, 1);
  assert.equal(findingsByRule(report, "NREA-ADDR-008").length, 0);
  assert.equal(findingsByRule(report, "NREA-ADDR-001").length, 2);
  assert.equal(report.summary.critical, 0);
  assert.equal(report.summary.high, 0);
  assert.equal(report.summary.medium, 0);
  assert.equal(report.local_paths_total, 0);
  assert.equal(report.remote_urls_total, 0);
  assert.equal(report.secret_like_total, 0);
  assert.equal(report.load_path_config_total, 1);
  assert.deepEqual(report.load_path_config[0], {
    source: "aa/settings.json",
    location: "$.m_CatalogLocations[0].m_InternalId",
    key: "CatalogLocation.InternalId",
    remote: false,
    is_url: false,
    value: "{UnityEngine.AddressableAssets.Addressables.RuntimePath}/catalog.json"
  });
  assert.ok(report.notes.some((note) => note.includes("runtime settings schema validated")));
  assert.ok(report.notes.some((note) => note.includes("not decoded")));
  assertNoAbsolutePaths(report);
});

test("runtime settings report remote catalog URLs and local path exposure with redaction", async (t) => {
  const dir = makeTemp(t);
  const token = ["DEMO", "ONLY", "NOT", "A", "REAL", "SECRET", "1234"].join("_");
  const localCatalog = ["C:", "BuildAgents", "ci", "aa", "catalog.json"].join("/");
  const settings = cloneRuntimeSettings();
  settings.m_CatalogLocations[0].m_InternalId = `http://127.0.0.1:8080/aa/catalog.json?token=${token}`;
  settings.m_CatalogLocations.push({
    m_Keys: ["LocalCatalog"],
    m_InternalId: localCatalog,
    m_Provider: "UnityEngine.AddressableAssets.ResourceProviders.JsonCatalogProvider",
    m_Dependencies: [],
    m_ResourceType: {
      m_AssemblyName: "Unity.Addressables",
      m_ClassName: "UnityEngine.AddressableAssets.ResourceLocators.JsonContentCatalogData"
    },
    SerializedData: []
  });
  writeFixtureFile(dir, "aa/catalog.json", MINIMAL_CATALOG);
  writeFixtureFile(dir, "aa/settings.json", JSON.stringify(settings));
  const report = await scanRelease(dir);
  const settingsArtifact = report.artifacts.find((artifact) => artifact.kind === "settings");
  assert.equal(settingsArtifact.complete, true);
  assert.equal(report.scan_complete, true);
  assert.equal(report.load_path_config_total, 2);
  assert.equal(report.remote_urls_total >= 1, true);
  assert.equal(report.local_paths_total >= 1, true);
  assert.equal(report.secret_like_total >= 1, true);
  const remoteFinding = findingByRule(report, "NREA-ADDR-003");
  assert.ok(remoteFinding);
  assert.equal(remoteFinding.severity, "high");
  assert.match(remoteFinding.evidence, /insecure-http/);
  assert.match(remoteFinding.evidence, /secret-like-url-component/);
  const localFinding = findingByRule(report, "NREA-ADDR-002");
  assert.ok(localFinding);
  assert.equal(localFinding.severity, "medium");
  assert.match(localFinding.evidence, /\[redacted-local-drive\]\/BuildAgents\/ci\/aa\/catalog\.json/);
  const secretFinding = findingByRule(report, "NREA-ADDR-007");
  assert.ok(secretFinding);
  assert.equal(secretFinding.severity, "high");
  const remoteConfig = report.load_path_config.find(
    (config) => config.location === "$.m_CatalogLocations[0].m_InternalId"
  );
  assert.equal(remoteConfig.remote, true);
  assert.equal(remoteConfig.value, "http://127.0.0.1:8080/aa/catalog.json?token=[redacted]");
  const localConfig = report.load_path_config.find(
    (config) => config.location === "$.m_CatalogLocations[1].m_InternalId"
  );
  assert.equal(localConfig.remote, false);
  assert.equal(localConfig.value, "[redacted-local-drive]/BuildAgents/ci/aa/catalog.json");
  const text = JSON.stringify(report);
  assert.ok(!text.includes(token), "runtime settings URL token must never appear in report");
  assertNoAbsolutePaths(report, [token]);
});

test("runtime settings fail closed on unknown, malformed, wrong-type, duplicate and oversized inputs", async (t) => {
  const cases = [
    {
      name: "unknown-top-level-field",
      mutate: (settings) => {
        settings.unexpectedField = "value";
      },
      reason: "unrecognized-shape",
      pattern: /unexpected top-level field/
    },
    {
      name: "missing-required-field",
      mutate: (settings) => {
        delete settings.m_CatalogLocations;
      },
      reason: "unrecognized-shape",
      pattern: /missing required field m_CatalogLocations/
    },
    {
      name: "unsupported-version-major",
      mutate: (settings) => {
        settings.m_AddressablesVersion = "9.9.9";
      },
      reason: "unsupported-settings-version",
      pattern: /not a supported Addressables 4\.x version/
    },
    {
      name: "malformed-version",
      mutate: (settings) => {
        settings.m_AddressablesVersion = "4.x";
      },
      reason: "unsupported-settings-version",
      pattern: /not a supported Addressables 4\.x version/
    },
    {
      name: "catalog-locations-wrong-type",
      mutate: (settings) => {
        settings.m_CatalogLocations = {};
      },
      reason: "invalid-shape",
      pattern: /m_CatalogLocations must be an array/
    },
    {
      name: "boolean-wrong-type",
      mutate: (settings) => {
        settings.m_LogResourceManagerExceptions = "true";
      },
      reason: "invalid-shape",
      pattern: /m_LogResourceManagerExceptions must be a boolean/
    },
    {
      name: "concurrent-requests-out-of-range",
      mutate: (settings) => {
        settings.m_maxConcurrentWebRequests = 2048;
      },
      reason: "invalid-shape",
      pattern: /m_maxConcurrentWebRequests must be an integer 1-1024/
    },
    {
      name: "catalog-location-unknown-field",
      mutate: (settings) => {
        settings.m_CatalogLocations[0].unexpected = true;
      },
      reason: "invalid-shape",
      pattern: /m_CatalogLocations\[0\] has an unexpected field/
    },
    {
      name: "catalog-location-internal-id-wrong-type",
      mutate: (settings) => {
        settings.m_CatalogLocations[0].m_InternalId = 42;
      },
      reason: "invalid-shape",
      pattern: /m_InternalId must be a string/
    },
    {
      name: "catalog-location-serialized-data-not-bytes",
      mutate: (settings) => {
        settings.m_CatalogLocations[0].SerializedData = [1, 300, "x"];
      },
      reason: "invalid-shape",
      pattern: /SerializedData must be an array of byte values/
    },
    {
      name: "catalog-location-resource-type-malformed",
      mutate: (settings) => {
        settings.m_CatalogLocations[0].m_ResourceType = { m_AssemblyName: "A" };
      },
      reason: "invalid-shape",
      pattern: /m_ResourceType must be a SerializedType object/
    },
    {
      name: "initialization-data-malformed",
      mutate: (settings) => {
        settings.m_ExtraInitializationData = [{ m_Id: "Init", m_ObjectType: { m_AssemblyName: "", m_ClassName: "" }, m_Data: 5 }];
      },
      reason: "invalid-shape",
      pattern: /m_ExtraInitializationData\[0\]\.m_Data must be a string/
    },
    {
      name: "secret-unknown-top-level-field-not-echoed",
      mutate: (settings) => {
        settings.password = FAKE_SECRET;
      },
      reason: "unrecognized-shape",
      pattern: /unexpected top-level field/,
      forbidden: FAKE_SECRET
    }
  ];

  for (const item of cases) {
    const dir = makeTemp(t);
    const settings = cloneRuntimeSettings();
    item.mutate(settings);
    writeFixtureFile(dir, "aa/catalog.json", MINIMAL_CATALOG);
    writeFixtureFile(dir, "aa/settings.json", JSON.stringify(settings));
    const report = await scanRelease(dir);
    assert.equal(report.scan_complete, false, item.name);
    const artifact = report.artifacts.find((entry) => entry.kind === "settings");
    assert.equal(artifact.complete, false, item.name);
    assert.ok(artifact.limited_reasons.includes(item.reason), `${item.name}: ${artifact.limited_reasons}`);
    assert.match(artifact.error, item.pattern, item.name);
    const fail = findingsByRule(report, "NREA-ADDR-008").find((finding) => finding.path === "aa/settings.json");
    assert.ok(fail, item.name);
    assert.equal(fail.severity, "high", item.name);
    assertNoAbsolutePaths(report, item.forbidden ? [item.forbidden] : []);
  }

  const duplicateDir = makeTemp(t);
  const duplicateJson = JSON.stringify(runtimeSettings()).replace(
    '"m_buildTarget":"StandaloneWindows64"',
    '"m_buildTarget":"StandaloneWindows64","m_buildTarget":"Other"'
  );
  writeFixtureFile(duplicateDir, "aa/catalog.json", MINIMAL_CATALOG);
  writeFixtureFile(duplicateDir, "aa/settings.json", duplicateJson);
  const duplicateReport = await scanRelease(duplicateDir);
  assert.equal(duplicateReport.scan_complete, false);
  const duplicateSettings = duplicateReport.artifacts.find((entry) => entry.kind === "settings");
  assert.ok(duplicateSettings.limited_reasons.includes("duplicate-key"));
  assert.equal(findingsByRule(duplicateReport, "NREA-ADDR-008")[0].severity, "high");

  const malformedDir = makeTemp(t);
  writeFixtureFile(malformedDir, "aa/catalog.json", MINIMAL_CATALOG);
  writeFixtureFile(malformedDir, "aa/settings.json", '{"m_buildTarget":');
  const malformedReport = await scanRelease(malformedDir);
  assert.equal(malformedReport.scan_complete, false);
  assert.ok(
    malformedReport.artifacts
      .find((entry) => entry.kind === "settings")
      .limited_reasons.includes("malformed-json")
  );
  assert.equal(findingsByRule(malformedReport, "NREA-ADDR-008")[0].severity, "high");

  const oversizedDir = makeTemp(t);
  writeFixtureFile(oversizedDir, "aa/catalog.json", MINIMAL_CATALOG);
  writeFixtureFile(oversizedDir, "aa/settings.json", JSON.stringify(runtimeSettings()));
  const oversizedReport = await scanRelease(oversizedDir, { limits: { maxJsonBytes: 32 } });
  assert.equal(oversizedReport.scan_complete, false);
  const oversizedSettings = oversizedReport.artifacts.find((entry) => entry.kind === "settings");
  assert.equal(oversizedSettings.complete, false);
  assert.equal(oversizedSettings.sha256, null);
  assert.ok(oversizedSettings.limited_reasons.includes("bounds-exceeded"));
  assert.match(oversizedSettings.error, /exceeds limit 32; it was not opened or hashed/);
  assert.equal(findingsByRule(oversizedReport, "NREA-ADDR-008")[0].severity, "high");
});

test("runtime settings secret-like values are detected and never echoed", async (t) => {
  const dir = makeTemp(t);
  const settings = cloneRuntimeSettings();
  settings.m_ExtraInitializationData = [
    {
      m_Id: "SyntheticInit",
      m_ObjectType: { m_AssemblyName: "Demo.Assembly", m_ClassName: "Demo.SyntheticInit" },
      m_Data: FAKE_CLOUD_KEY
    }
  ];
  writeFixtureFile(dir, "aa/catalog.json", MINIMAL_CATALOG);
  writeFixtureFile(dir, "aa/settings.json", JSON.stringify(settings));
  const report = await scanRelease(dir);
  const settingsArtifact = report.artifacts.find((artifact) => artifact.kind === "settings");
  assert.equal(settingsArtifact.complete, true);
  assert.equal(settingsArtifact.json.settings_schema, "runtime");
  assert.equal(report.secret_like_total >= 1, true);
  const secretFinding = findingByRule(report, "NREA-ADDR-007");
  assert.ok(secretFinding);
  assert.equal(secretFinding.severity, "critical");
  assert.ok(report.secret_like.some((entry) => entry.label === "cloud access key pattern"));
  assert.ok(!JSON.stringify(report).includes(FAKE_CLOUD_KEY));
  for (const entry of report.secret_like) {
    assert.equal(entry.redacted, "[redacted-secret-like]");
  }
  assertNoAbsolutePaths(report, [FAKE_CLOUD_KEY]);
});

test("temporary test directories were removed", () => {
  assert.ok(TEMP_DIRS.length > 0);
  for (const dir of TEMP_DIRS) {
    assert.equal(existsSync(dir), false, `temp dir left behind: ${dir}`);
  }
});
