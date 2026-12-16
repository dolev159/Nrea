// Deterministic build of the first-party NREA WASM protection fixture.
// Compiles tools/wasm-hardening/assembly/index.ts with AssemblyScript to
// fixtures/js-protect-demo-wasm/release/app.wasm and optionally emits the
// wabt wasm2wat disassembly to --wat-out <path>.
//
// Usage (from repo root, after `npm ci` in tools/wasm-hardening):
//   node tools/wasm-hardening/build.mjs [--wat-out <path>] [--check]
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..', '..');
const releaseDir = path.join(root, 'fixtures', 'js-protect-demo-wasm', 'release');
const outWasm = path.join(releaseDir, 'app.wasm');
const ascJs = path.join(here, 'node_modules', 'assemblyscript', 'bin', 'asc.js');
const source = path.join(here, 'assembly', 'index.ts');

const argv = process.argv.slice(2);
let watOut = null;
let checkOnly = false;
for (let i = 0; i < argv.length; i += 1) {
  if (argv[i] === '--wat-out') { watOut = path.resolve(argv[++i]); }
  else if (argv[i] === '--check') { checkOnly = true; }
  else { throw new Error(`Unknown argument: ${argv[i]}`); }
}

const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');

const scratch = mkdtempSync(path.join(tmpdir(), 'nrea-wasm-build-'));
process.on('exit', () => { try { rmSync(scratch, { recursive: true, force: true }); } catch {} });
let built;
{
  const tmpWasm = path.join(scratch, 'app.wasm');
  const asc = spawnSync(process.execPath, [
    ascJs,
    source,
    '--target', 'release',
    '--runtime', 'stub',
    '--optimize',
    '--noAssert',
    '--outFile', tmpWasm
  ], { cwd: here, encoding: 'utf8' });
  if (asc.status !== 0) {
    process.stderr.write(asc.stdout || '');
    process.stderr.write(asc.stderr || '');
    throw new Error(`AssemblyScript compile failed with exit code ${asc.status}`);
  }
  const warnings = `${asc.stdout || ''}${asc.stderr || ''}`.trim();
  if (warnings.length > 0) {
    throw new Error(`AssemblyScript emitted diagnostics:\n${warnings}`);
  }
  built = readFileSync(tmpWasm);
}

// Validate the module is a real, self-contained WASM module with no imports.
const mod = new WebAssembly.Module(built);
const imports = WebAssembly.Module.imports(mod);
if (imports.length !== 0) {
  throw new Error(`Unexpected WASM imports: ${JSON.stringify(imports)}`);
}

if (checkOnly) {
  const existing = readFileSync(outWasm);
  if (!existing.equals(built)) {
    throw new Error('Determinism check failed: rebuilt app.wasm differs from committed release/app.wasm');
  }
} else {
  mkdirSync(releaseDir, { recursive: true });
  writeFileSync(outWasm, built);
}

let watText = null;
if (watOut) {
  // wabt's wasm2wat CLI (Apache-2.0). We spawn the packaged Node script directly
  // so the build works the same on Windows and POSIX without shell wrappers.
  const wasm2wat = path.join(here, 'node_modules', 'wabt', 'bin', 'wasm2wat');
  const watTmp = path.join(scratch, 'app.wat');
  const dis = spawnSync(process.execPath, [wasm2wat, outWasm, '-o', watTmp], { cwd: here, encoding: 'utf8' });
  if (dis.status !== 0) {
    process.stderr.write(dis.stdout || '');
    process.stderr.write(dis.stderr || '');
    throw new Error(`wasm2wat failed with exit code ${dis.status}`);
  }
  watText = readFileSync(watTmp, 'utf8');
  mkdirSync(path.dirname(watOut), { recursive: true });
  writeFileSync(watOut, watText, 'utf8');
}

const asVersion = JSON.parse(readFileSync(path.join(here, 'node_modules', 'assemblyscript', 'package.json'), 'utf8')).version;
const wabtVersion = JSON.parse(readFileSync(path.join(here, 'node_modules', 'wabt', 'package.json'), 'utf8')).version;
console.log(JSON.stringify({
  ok: true,
  mode: checkOnly ? 'check' : 'build',
  assemblyscript_version: asVersion,
  wabt_version: wabtVersion,
  wasm_bytes: built.length,
  wasm_sha256: sha256(built),
  wat_out: watOut ? path.relative(root, watOut).replace(/\\/g, '/') : null,
  wat_bytes: watText ? Buffer.byteLength(watText, 'utf8') : null
}, null, 2));
