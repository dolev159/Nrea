"""Build only the first-party Rust quote fixture and check it in V8 and Wasmtime."""
import hashlib
import importlib.metadata
import json
from pathlib import Path
import platform
import subprocess
import tempfile

import wasmtime


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'fixtures/rust-abi-demo'
CASES = json.loads((SOURCE / 'cases.json').read_text(encoding='utf-8'))
PROBE = '''
#[path = "crates/nrea-scan/src/wasm.rs"] mod wasm;
fn main() {
    let path = std::env::args_os().nth(1).unwrap();
    let metadata = wasm::scan(std::path::Path::new(&path)).unwrap();
    println!("{} {} {}", metadata.names, metadata.debug, metadata.references);
}
'''
V8 = '''
const fs = require('node:fs');
const moduleBytes = fs.readFileSync(process.argv[1]);
const compiled = new WebAssembly.Module(moduleBytes);
const {quote_cents} = new WebAssembly.Instance(compiled, {}).exports;
const sections = name => WebAssembly.Module.customSections(compiled, name).length;
const cases = JSON.parse(fs.readFileSync(0, 'utf8'));
console.log(JSON.stringify({
  node: process.version, v8: process.versions.v8,
  results: cases.map(([tier, seats]) => quote_cents(tier, seats)),
  functions: WebAssembly.Module.exports(compiled).filter(item => item.kind === 'function').map(item => item.name),
  names: sections('name'), info: sections('.debug_info'),
  references: sections('sourceMappingURL') + sections('external_debug_info')
}));
'''


def run(*args, cwd=ROOT, stdin=None):
    return subprocess.run(args, check=True, cwd=cwd, text=True, input=stdin,
                          stdout=subprocess.PIPE, timeout=60).stdout.strip()


def check(work, probe, debug):
    flags = ['--target=wasm32-unknown-unknown', '--edition=2021', '--crate-type=cdylib',
             '-Cpanic=abort', '-Copt-level=2', f'-Cdebuginfo={debug}']
    binary = work / 'quote.wasm'
    run('rustc', *flags, f'--remap-path-prefix={SOURCE}=.', 'quote.rs', '-o', binary, cwd=SOURCE)
    data = binary.read_bytes()
    names, dwarf, references = map(int, run(probe, binary).split())
    node = json.loads(run('node', '-e', V8, binary, stdin=json.dumps(CASES)))
    if node['functions'] != ['quote_cents']:
        raise AssertionError('unexpected Wasm function exports')
    if (names, references) != (node['names'], node['references']) or references:
        raise AssertionError('unexpected name or reference metadata')
    if bool(dwarf) != bool(debug) or bool(node['info']) != bool(debug):
        raise AssertionError('expected DWARF only in the debug build')
    store = wasmtime.Store()
    module = wasmtime.Module(store.engine, data)
    instance = wasmtime.Instance(store, module, [])
    quote = instance.exports(store)['quote_cents']
    totals = [quote(store, tier, seats) for tier, seats, _ in CASES]
    expected = [total for _, _, total in CASES]
    if not expected or totals != expected or node['results'] != expected:
        raise AssertionError(f'quote mismatch at debuginfo={debug}')
    return {
        'flags': flags, 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest(),
        'function_exports': node['functions'], 'names': names, 'debug_sections': dwarf,
        'references': references, 'v8_cases_passed': len(expected), 'wasmtime_cases_passed': len(expected),
        'node': node['node'], 'v8': node['v8'],
    }


def main():
    if platform.system() != 'Linux' or platform.machine() != 'x86_64':
        raise SystemExit('This replay requires Linux x86_64.')
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        probe = work / 'reader'
        run('rustc', '--edition=2021', '-o', probe, '-', stdin=PROBE)
        results = [check(work, probe, debug) for debug in (2, 0)]
    print(json.dumps({
        'measurement': 'MEASURED: Rust Wasm metadata and fixture compatibility, not AI reconstruction',
        'platform': 'Linux x86_64', 'python': platform.python_version(),
        'rustc': run('rustc', '--version'), 'wasmtime': importlib.metadata.version('wasmtime'),
        'cases_sha256': hashlib.sha256((SOURCE / 'cases.json').read_bytes()).hexdigest(),
        'source_sha256': hashlib.sha256((SOURCE / 'quote.rs').read_bytes()).hexdigest(),
        'results': results,
    }, indent=2))


if __name__ == '__main__':
    main()
