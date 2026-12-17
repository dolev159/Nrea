import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const packager = resolve(process.argv[2]);
const { createPackage, getRawHeader } = await import(pathToFileURL(join(packager, 'lib/asar.js')));
const version = JSON.parse(readFileSync(join(packager, 'package.json'))).version;
const verifier = fileURLToPath(new URL('verify_asar.py', import.meta.url));
const directory = mkdtempSync(join(tmpdir(), 'nrea-asar-'));
const archive = join(directory, 'app.asar');
const source = join(directory, 'source');
const python = process.argv[3] || 'python3';

function check(pin, expected) {
  const args = [verifier, archive];
  if (pin) args.push('--header-sha256', pin);
  const result = spawnSync(python, args, { encoding: 'utf8', timeout: 10000 });
  const report = JSON.parse(result.stdout);
  assert.equal(result.status, report.status === 'rejected' ? 1 : 0);
  assert.equal(report.reason ?? report.status, expected);
  return report;
}

try {
  mkdirSync(source);
  writeFileSync(join(source, 'empty'), '');
  writeFileSync(join(source, 'block'), Buffer.alloc(4194305));
  writeFileSync(join(source, 'other'), 'CHECK');
  await createPackage(source, archive);
  const pin = createHash('sha256').update(getRawHeader(archive).headerString).digest('hex');
  const original = check(pin, 'pin_matched');
  assert.deepEqual([original.files, original.blocks, original.payload_bytes], [3, 4, 4194310]);
  const changed = readFileSync(archive);
  changed[changed.length - 1] ^= 1;
  writeFileSync(archive, changed);
  const payloadChange = check(pin, 'block_hash');
  writeFileSync(join(source, 'other'), 'OTHER');
  await createPackage(source, archive);
  const replacement = check(null, 'self_consistent');
  const pinnedReplacement = check(pin, 'header_pin');
  console.log(JSON.stringify({ measurement: 'MEASURED', node: process.version,
    python: execFileSync(python, ['--version'], { encoding: 'utf8' }).trim(), asar: version,
    original, payloadChange, replacement, pinnedReplacement }, null, 2));
} finally {
  rmSync(directory, { recursive: true, force: true });
}
