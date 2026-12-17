import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const script = fileURLToPath(new URL("./signed-demo.mjs", import.meta.url));

function runDemo(context, ...args) {
  const cwd = mkdtempSync(join(tmpdir(), "nrea demo test "));
  context.after(() => rmSync(cwd, { recursive: true, force: true }));
  const temp = args.length ? join(cwd, "absent") : cwd;
  const result = spawnSync(process.execPath, [script, ...args], {
    cwd,
    env: { ...process.env, TEMP: temp, TMP: temp, TMPDIR: temp },
    encoding: "utf8",
    timeout: 15000
  });
  assert.ifError(result.error);
  assert.deepEqual(readdirSync(cwd), []);
  return result;
}

test("signed demo rejects a same-size edit and verifies restoration", context => {
  const result = runDemo(context);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stderr, "");
  assert.deepEqual(result.stdout.trim().split(/\r?\n/), [
    "Original: PASS — signature trusted, game.dat matches",
    "Changed: REJECT — signature trusted, game.dat changed",
    "Restored: PASS — signature trusted, game.dat matches",
    "Require both a trusted signature and matching files before using a release."
  ]);
});

test("the demo does not accept an artifact directory", context => {
  const result = runDemo(context, ".");
  assert.equal(result.status, 2);
  assert.equal(result.stdout, "");
  assert.match(result.stderr, /Usage:.*no arguments/);
});

test("help works without a writable temporary directory", context => {
  for (const flag of ["--help", "-h"]) {
    const result = runDemo(context, flag);
    assert.equal(result.status, 0);
    assert.equal(result.stderr, "");
    assert.match(result.stdout, /PASS → REJECT → PASS/);
    assert.match(result.stdout, /verify-manifest.mjs with --public-key and --require-signature/);
  }
});
