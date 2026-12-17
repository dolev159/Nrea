import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { scanRelease } from "../integrations/web/scan-web.mjs";

const root = mkdtempSync(path.join(tmpdir(), "nrea-esbuild-"));
const source = "// NREA_PRIVATE_SOURCE_CONTROL\nexport const twice = (units: number): number => units * 2;\n";
const sourceBytes = Buffer.byteLength(source);
const build = (...args) => execFileSync("esbuild", args, { cwd: root, encoding: "utf8", timeout: 30000 });
const digest = (bytes) => createHash("sha256").update(bytes).digest("hex");
const rows = [];
try {
  const version = build("--version").trim();
  writeFileSync(path.join(root, "input.ts"), source);
  let reference;
  for (const mode of ["inline", "no-content", "external", "private"]) {
    const dir = path.join(root, mode);
    mkdirSync(dir);
    const inline = mode === "inline" || mode === "no-content";
    const embedded = mode === "inline" || mode === "external";
    build("input.ts", "--bundle", "--minify", "--platform=node", "--format=cjs", "--log-level=error",
      `--outfile=${mode}/app.cjs`, `--sourcemap=${inline ? "inline" : "external"}`,
      `--sources-content=${mode === "no-content" ? "false" : "true"}`);
    const bundle = path.join(dir, "app.cjs");
    if (mode === "private") renameSync(`${bundle}.map`, path.join(root, "private.map"));
    const bytes = readFileSync(bundle);
    const executable = bytes.toString("utf8").split("//# sourceMappingURL=")[0];
    reference ??= executable;
    assert.equal(executable, reference);
    const run = execFileSync(process.execPath, ["-e", 'console.log(require("./app.cjs").twice(21))'],
      { cwd: dir, timeout: 10000, encoding: "utf8" });
    assert.equal(run.trim(), "42");
    const report = await scanRelease(dir);
    const maps = [...report.source_maps, ...(report.inline_source_maps ?? [])];
    assert.equal(maps.length, mode === "private" ? 0 : 1, mode);
    const record = maps[0];
    if (record) {
      assert.equal(record.sources_content_entries, embedded ? 1 : 0, mode);
      assert.equal(record.sources_content_bytes, embedded ? sourceBytes : 0, mode);
    }
    const rules = report.findings.filter(item => ["NREA-WEB-001", "NREA-WEB-002"].includes(item.rule_id));
    assert.deepEqual(rules.map(item => item.severity), mode === "private" ? [] : ["high"], mode);
    assert.doesNotMatch(JSON.stringify(report), /NREA_PRIVATE_SOURCE_CONTROL|input\.ts|data:application/);
    rows.push({ mode, bundle_bytes: bytes.length, bundle_sha256: digest(bytes),
      source_map_findings: rules.map(item => item.rule_id), sources_content_bytes: record?.sources_content_bytes ?? null,
      functional_result: Number(run) });
  }
  console.log(JSON.stringify({ label: "MEASURED", node: process.version, esbuild: version, platform: process.platform,
    source_bytes: sourceBytes, source_sha256: digest(source), executable_text_sha256: digest(reference), rows }, null, 2));
} finally {
  rmSync(root, { recursive: true, force: true });
}
