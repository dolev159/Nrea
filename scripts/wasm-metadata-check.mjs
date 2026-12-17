import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const fixture = path.join(root, 'fixtures/js-protect-demo-wasm');
const tools = path.join(root, 'tools/wasm-hardening');
const asc = path.resolve(process.argv[2] ?? path.join(tools, 'node_modules/assemblyscript/bin/asc.js'));
const run = (program, args, options = {}) => execFileSync(program, args, {
  encoding: 'utf8', cwd: root, timeout: 60000, ...options,
}).trim();
const work = mkdtempSync(path.join(tmpdir(), 'nrea-wasm-'));
try {
  const probe = path.join(work, process.platform === 'win32' ? 'probe.exe' : 'probe');
  run('rustc', ['--edition=2021', '-o', probe, '-'], { input: `
    #[path = "crates/nrea-scan/src/wasm.rs"] mod wasm;
    fn main() {
        let path = std::env::args_os().nth(1).unwrap();
        let info = wasm::scan(std::path::Path::new(&path)).unwrap();
        println!("{} {} {}", info.names, info.debug, info.references);
    }
  ` });
  const variants = [];
  for (const debug of [true, false]) {
    const variant = debug ? 'debug' : 'release';
    const dir = path.join(work, variant);
    mkdirSync(dir);
    const wasm = path.join(dir, 'app.wasm');
    const flags = ['--target', 'release', '--runtime', 'stub', '--optimize', '--noAssert'];
    if (debug) flags.push('--debug', '--sourceMap');
    run(process.execPath, [asc, 'assembly/index.ts', ...flags, '--outFile', wasm], { cwd: tools });
    const bytes = readFileSync(wasm);
    if (!debug) assert.deepEqual(bytes, readFileSync(path.join(fixture, 'release/app.wasm')));
    const module = new WebAssembly.Module(bytes);
    const count = name => WebAssembly.Module.customSections(module, name).length;
    const names = count('name');
    const references = count('sourceMappingURL') + count('external_debug_info');
    assert.equal(names, Number(debug));
    assert.equal(references, Number(debug));
    const counts = run(probe, [wasm]).split(' ').map(Number);
    assert.deepEqual(counts, [names, 0, references]);
    copyFileSync(path.join(fixture, 'release/loader.js'), path.join(dir, 'loader.js'));
    const result = run(process.execPath, [path.join(fixture, 'test.js'), dir]);
    const passed = Number(/^SELF-TEST PASS checks=(\d+) /.exec(result)?.[1]);
    assert.equal(passed, 19);
    variants.push({ variant, flags, bytes: bytes.length,
      sha256: createHash('sha256').update(bytes).digest('hex'),
      names, debug_sections: counts[1], references, checks_passed: passed });
  }
  console.log(JSON.stringify({ label: 'MEASURED: built-in metadata reader and first-party Node fixture',
    node: process.version, rustc: run('rustc', ['--version']),
    assemblyscript: run(process.execPath, [asc, '--version']), variants }, null, 2));
} finally {
  rmSync(work, { recursive: true, force: true });
}
