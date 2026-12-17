"""Build Windows DLLs from one object, link consumers and check export contracts."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

import pefile

from dll_contract import MACHINES


CHECKER = Path(__file__).resolve().with_name('dll_contract.py')
LIBRARY = '''int seat_rate(void) { return 42; }
int quote(int seats) { return seat_rate() * seats; }
int revision(void) { return 1; }
int build_number = 1;
'''
CLIENT = '''__declspec(dllimport) int quote(int);
__declspec(dllimport) int revision(void);
int mainCRTStartup(void) { return quote(2) == 84 && revision() == 1 ? 0 : 1; }
'''
VARIANTS = {
    'baseline': ['quote @7', 'revision @8', 'seat_rate @9'],
    'public': ['quote @7', 'revision @8'],
    'renumbered': ['quote @8', 'revision @7'],
    'ordinal_only': ['quote @7', 'revision @8 NONAME'],
    'data': ['quote @7', 'revision=build_number @8 DATA'],
    'forwarder': ['quote @7', 'revision=OTHER.revision @8'],
}


def run(root, *command, status=0):
    result = subprocess.run(command, cwd=root, capture_output=True, text=True, timeout=90)
    if result.returncode != status:
        raise RuntimeError(f'{Path(command[0]).name} returned {result.returncode}, expected {status}: '
                           f'{result.stdout[:160]} {result.stderr[:160]}')
    return result.stdout.strip()


def build(zig, root, machine, target):
    (root / 'library.c').write_text(LIBRARY, encoding='ascii')
    (root / 'client.c').write_text(CLIENT, encoding='ascii')
    for unit in ('library', 'client'):
        run(root, zig, 'cc', '-target', target + '-windows-msvc', '-O2', '-g0', '-c',
            unit + '.c', '-o', unit + '.obj')
    results = {}
    for variant, exports in VARIANTS.items():
        definition = 'LIBRARY quote\nEXPORTS\n' + '\n'.join(exports) + '\n'
        (root / 'quote.def').write_text(definition, encoding='ascii')
        run(root, zig, 'lld-link', '/dll', '/noentry', '/Brepro', '/def:quote.def',
            '/out:quote.dll', '/implib:quote.lib', 'library.obj')
        command = [sys.executable, CHECKER, 'quote.dll', '--machine', machine,
                   '--export', '7:quote', '--export', '8:revision']
        policy = json.loads(run(root, *command, status=0 if variant == 'public' else 1))
        expected = {
            'baseline': 'export_count', 'public': None, 'renumbered': 'export_mismatch',
            'ordinal_only': 'export_count', 'data': 'not_code', 'forwarder': 'forwarded_export',
        }
        if policy.get('reason') != expected[variant] or policy['ok'] != (variant == 'public'):
            raise RuntimeError(f'Unexpected contract result for {variant}')
        dll = (root / 'quote.dll').read_bytes()
        result = {'policy': policy, 'bytes': len(dll), 'sha256': hashlib.sha256(dll).hexdigest()}
        if variant in ('baseline', 'public', 'renumbered'):
            run(root, zig, 'lld-link', '/entry:mainCRTStartup', '/subsystem:console',
                '/Brepro', '/out:client.exe', 'client.obj', 'quote.lib')
            with pefile.PE(str(root / 'client.exe')) as client:
                imports = [(entry.dll, symbol.name) for entry in client.DIRECTORY_ENTRY_IMPORT
                           for symbol in entry.imports]
                linked = [(b'quote.dll', b'quote'), (b'quote.dll', b'revision')]
                if sorted(imports) != linked or client.FILE_HEADER.Machine != MACHINES[machine][0]:
                    raise RuntimeError('Unexpected linked imports or consumer architecture')
                result['linked_imports'] = len(imports)
            with pefile.PE(data=dll) as binary:
                result['named_exports'] = binary.DIRECTORY_ENTRY_EXPORT.struct.NumberOfNames
                sections = [section for section in binary.sections if section.IMAGE_SCN_MEM_EXECUTE]
                if len(sections) != 1:
                    raise RuntimeError('Expected one executable section')
                result['code_sha256'] = hashlib.sha256(sections[0].get_data()).hexdigest()
        results[variant] = result
    if results['public']['code_sha256'] != results['baseline']['code_sha256']:
        raise RuntimeError('Executable bytes differ')
    return results


def replay(zig):
    report = {'label': 'MEASURED', 'zig': run(None, zig, 'version'), 'pefile': pefile.__version__,
              'windows_runtime': 'NOT MEASURED', 'targets': {}}
    for machine, target in [('x86', 'x86'), ('x64', 'x86_64'), ('arm64', 'aarch64')]:
        with tempfile.TemporaryDirectory() as directory:
            report['targets'][machine] = build(zig, Path(directory), machine, target)
    return report


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('Usage: python replay_dll.py <path-to-zig>')
    print(json.dumps(replay(Path(sys.argv[1]).resolve(strict=True)), indent=2))
