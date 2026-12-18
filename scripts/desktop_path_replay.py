"""Check first-party Mach-O and Windows build paths, including private PDBs, from Linux."""
import json
import os
from pathlib import Path
import platform
import runpy
import shutil
import struct
import subprocess
from tempfile import TemporaryDirectory

from native_path_replay import FIXTURE, SOURCE, compile_in, compiler_path, digest


WINDOWS = 'x86_64-windows-gnu'
MAC_CPUS = {'x86_64-macos': 0x01000007, 'aarch64-macos': 0x0100000C}
TARGETS = (*MAC_CPUS, WINDOWS)
ROOTS = ('agent-alpha', 'agent-bravo')
VARIANTS = ('original', 'remapped', 'staged')
MACH = runpy.run_path(str(FIXTURE.parent / 'macho-audit-demo/self-test.py'))
PE = runpy.run_path(str(FIXTURE.parent / 'native-exports-demo/self-test.py'))


def text_section(data, target):
    if target == WINDOWS:
        info = PE['parse_pe'](data)
        coff = struct.unpack_from('<I', data, 60)[0] + 4
        if struct.unpack_from('<H', data, coff)[0] != 0x8664 or b'quote.pdb\0' not in data:
            raise ValueError('expected x64 PE with PDB reference')
        section, = [item for item in info['sections'] if item['name'] == '.text']
        offset, size = section['rptr'], section['rsize']
    else:
        info = MACH['parse_thin'](data)
        if (not info['is64'] or info['be'] or info['filetype'] != 2
                or struct.unpack_from('<I', data, 4)[0] != MAC_CPUS[target]):
            raise ValueError('unexpected Mach-O executable target')
        section, = [item for item in info['sections'] if item['name'] == '__text']
        offset, size = section['offset'], section['size']
    if not size or offset + size > len(data):
        raise ValueError('missing code bytes')
    return data[offset:offset + size]


def describe(data, roots):
    return {'bytes': len(data), 'sha256': digest(data),
            'roots': [root.name for root in roots if os.fsencode(root) in data]}


def build(work, target, source, variant, roots):
    directory = roots[-1] if variant == 'staged' else source
    if directory != source:
        shutil.copyfile(source / SOURCE.name, directory / SOURCE.name)
    cache = work / 'cache' / directory.name
    flags = ['-target', target, '-g']
    remap = [] if variant == 'original' else [f'-ffile-prefix-map={directory}=.']
    executable = 'quote.exe' if target == WINDOWS else 'quote'
    for filename in ('quote.o', executable, 'quote.pdb'):
        (directory / filename).unlink(missing_ok=True)
    compile_in(directory, cache, *flags, '-O2', *remap, '-c', SOURCE.name, '-o', 'quote.o')
    compile_in(directory, cache, *flags, 'quote.o', '-o', executable)
    binary = (directory / executable).read_bytes()
    obj = (directory / 'quote.o').read_bytes()
    if b'quote.c' not in obj:
        raise ValueError('missing source filename in debug object')
    row = {'target': target, 'source': source.name, 'variant': variant,
           'object': describe(obj, roots), 'binary': describe(binary, roots),
           'text_sha256': digest(text_section(binary, target))}
    if target == WINDOWS:
        pdb = (directory / 'quote.pdb').read_bytes()
        if not pdb.startswith(b'Microsoft C/C++ MSF 7.00') or b'quote.c' not in pdb:
            raise ValueError('expected compiler PDB with source name')
        row['pdb'] = describe(pdb, roots)
    return row


def check(rows):
    expected = {(target, root, variant) for target in TARGETS for root in ROOTS for variant in VARIANTS}
    if len(rows) != len(expected) or {(row['target'], row['source'], row['variant']) for row in rows} != expected:
        raise ValueError('missing or duplicate build')
    for target in TARGETS:
        builds = [row for row in rows if row['target'] == target]
        if len({row['text_sha256'] for row in builds}) != 1:
            raise ValueError(f'{target}: code section changed')
        for row in builds:
            variant = row['variant']
            origin = ['stage'] if variant == 'staged' else [row['source']]
            if target == WINDOWS:
                paths = {'object': origin, 'binary': [], 'pdb': origin}
            else:
                paths = {'object': origin if variant == 'original' else [],
                         'binary': origin if variant == 'original' else []}
            for artifact, wanted in paths.items():
                if row.get(artifact, {}).get('roots') != wanted:
                    raise ValueError(f'{target} / {variant} / {artifact}: unexpected path exposure')


def main():
    if (platform.system(), platform.machine()) != ('Linux', 'x86_64'):
        raise SystemExit('requires Linux x86-64')
    version = subprocess.check_output([compiler_path(), 'version'], text=True, timeout=10).strip()
    if version != '0.14.1':
        raise SystemExit('use the pinned Zig version for this regression')
    with TemporaryDirectory() as temp:
        work = Path(temp).resolve()
        roots = [work / name for name in (*ROOTS, 'stage')]
        for root in roots:
            root.mkdir()
        for source in roots[:-1]:
            shutil.copyfile(SOURCE, source / SOURCE.name)
        rows = [build(work, target, source, variant, roots) for target in TARGETS
                for source in roots[:-1] for variant in VARIANTS]
        check(rows)
    print(json.dumps({'measurement': 'MEASURED', 'zig': version, 'source_sha256': digest(SOURCE.read_bytes()),
                      'execution': 'NOT MEASURED', 'builds': rows}, indent=2))


if __name__ == '__main__':
    main()
