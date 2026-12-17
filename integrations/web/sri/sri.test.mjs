import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { webcrypto } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const cli = fileURLToPath(new URL('./sri.mjs', import.meta.url));
const script = Buffer.from('console.log("synthetic")\n');
const style = Buffer.from('body { color: blue }\n');
const prefix = '<!doctype html><meta charset="utf-8">';

function project(context, html) {
  const root = mkdtempSync(join(tmpdir(), 'nrea-sri-'));
  context.after(() => rmSync(root, { recursive: true, force: true }));
  mkdirSync(join(root, 'assets'));
  writeFileSync(join(root, 'assets/app.js'), script);
  writeFileSync(join(root, 'assets/app.css'), style);
  writeFileSync(join(root, 'index.html'), html);
  return root;
}

function run(root, args, status = 0) {
  const result = spawnSync(process.execPath, [cli, ...args], { cwd: root, encoding: 'utf8', timeout: 10000 });
  assert.equal(result.status, status, result.stdout + result.stderr);
  if (status === 2) return assert.match(result.stderr, /Usage:/);
  assert.equal(result.stderr, '');
  const report = JSON.parse(result.stdout);
  assert.equal(report.ok, status === 0);
  if (status) assert.deepEqual(Object.keys(report), ['ok', 'reason']);
  return report;
}

const stamp = ['stamp', 'index.html', 'stamped.html'];
const check = ['check', 'stamped.html'];

async function integrity(bytes) {
  return `sha384-${Buffer.from(await webcrypto.subtle.digest('SHA-384', bytes)).toString('base64')}`;
}

test('preserve source bytes around attributes and verify JS, CSS and repeated references', async context => {
  const html = `${prefix}<!-- café 🦀 -->\r\n<LINK rel=stylesheet href=/assets/app.css>\n` +
    '<link rel="modulepreload" href="./assets/app.js"><SCRIPT type=module src=assets/app.js></SCRIPT>' +
    '<script>const text = "<link>";</script>';
  const root = project(context, html);
  assert.deepEqual(run(root, stamp), { ok: true, files: 2, references: 3, added: 3 });
  assert.equal(readFileSync(join(root, 'index.html'), 'utf8'), html);
  const expected = html.replace('<LINK ', `<LINK integrity="${await integrity(style)}" `)
    .replace('<link ', `<link integrity="${await integrity(script)}" `)
    .replace('<SCRIPT ', `<SCRIPT integrity="${await integrity(script)}" `);
  assert.equal(readFileSync(join(root, 'stamped.html'), 'utf8'), expected);
  assert.equal(run(root, check).added, 0);
  assert.equal(run(root, ['stamp', 'stamped.html', 'copy.html']).added, 0);
  assert.equal(readFileSync(join(root, 'copy.html'), 'utf8'), expected);
});

test('refuse stale hashes rather than silently stamping changed bytes', context => {
  const root = project(context, `${prefix}<link rel=preload as=style href=assets/app.css>`);
  assert.equal(run(root, ['check', 'index.html'], 1).reason, 'missing_integrity');
  run(root, stamp);
  writeFileSync(join(root, 'assets/app.css'), 'changed');
  assert.equal(run(root, check, 1).reason, 'integrity_mismatch');
  assert.equal(run(root, ['stamp', 'stamped.html', 'copy.html'], 1).reason, 'integrity_mismatch');
  assert.throws(() => readFileSync(join(root, 'copy.html')), { code: 'ENOENT' });
});

test('reject remote, ambiguous or noncanonical references without disclosing values', context => {
  for (const reference of ['//example.invalid/a', 'https://example.invalid/a', 'assets/app.js?query',
    '../file', 'assets%2fapp.js', 'assets\\app.js', 'file:', '']) {
    const root = project(context, `${prefix}<script src="${reference}"></script>`);
    assert.equal(run(root, stamp, 1).reason, 'unsupported_url');
  }
});

test('require an unambiguous HTML document with eligible local resources', context => {
  for (const [html, reason] of [
    ['<base href="/"><script src=assets/app.js></script>', 'base_url'],
    ['<script src="a" src="b"></script>', 'invalid_html'],
    ['<!-- <script src="ignored"></script> --><script>1</script>', 'no_resources'],
    ['<link rel=stylesheet>', 'missing_href'],
    ['<svg><script href="assets/app.js"></script></svg>', 'foreign_resource'],
    ['<script src=assets/app.js integrity=""></script>', 'integrity_mismatch'],
    ['<script src=assets/app.js></script>'.repeat(513), 'reference_limit'],
  ]) {
    assert.equal(run(project(context, prefix + html), stamp, 1).reason, reason);
  }
});

test('reject symlinked files and directory components', context => {
  const root = project(context, `${prefix}<script src=assets/link.js></script>`);
  symlinkSync('app.js', join(root, 'assets/link.js'));
  assert.equal(run(root, stamp, 1).reason, 'not_regular');
  symlinkSync('assets', join(root, 'linked'), 'dir');
  writeFileSync(join(root, 'index.html'), `${prefix}<script src=linked/app.js></script>`);
  assert.equal(run(root, stamp, 1).reason, 'not_directory');
});

test('no overwrite, out-of-directory stamp, oversized document or extra arguments', context => {
  const root = project(context, `${prefix}<script src=assets/app.js></script>`);
  run(root, stamp);
  assert.equal(run(root, stamp, 1).reason, 'invalid_input_or_io');
  assert.equal(run(root, ['stamp', 'index.html', 'assets/index.html'], 1).reason, 'output_path');
  run(root, [...check, 'unused'], 2);
  writeFileSync(join(root, 'index.html'), Buffer.alloc(1024 * 1024 + 1));
  assert.equal(run(root, stamp, 1).reason, 'byte_limit');
});
