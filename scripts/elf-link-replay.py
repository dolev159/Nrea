"""Cross-check Nrea ELF policy metadata on fresh first-party quote builds (Linux x86-64)."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import elftools
from elftools.elf.elffile import ELFFile


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / 'fixtures/native-demo'
FLAGS = ['-Wl,-z,relro,-z,now,-z,noexecstack']


def reference(binary):
    with binary.open('rb') as stream:
        elf = ELFFile(stream)
        segments = list(elf.iter_segments())
        dynamic, = [segment for segment in segments if segment['p_type'] == 'PT_DYNAMIC']
        now = any(tag.entry.d_tag == 'DT_BIND_NOW'
                  or (tag.entry.d_tag == 'DT_FLAGS' and tag.entry.d_val & 8)
                  or (tag.entry.d_tag == 'DT_FLAGS_1' and tag.entry.d_val & 1)
                  for tag in dynamic.iter_tags())
        return elf['e_machine'], {
            'nonexec_stack': any(segment['p_type'] == 'PT_GNU_STACK' and not segment['p_flags'] & 1
                                 for segment in segments),
            'relro_segment': any(segment['p_type'] == 'PT_GNU_RELRO' and segment['p_memsz'] > 0
                                 for segment in segments),
            'bind_now': now,
            'writable_executable_load': any(segment['p_type'] == 'PT_LOAD' and segment['p_flags'] & 3 == 3
                                            for segment in segments),
        }


def replay(directory, zig, checker):
    rows = []
    native = []
    targets = [('native_default', [], 'EM_X86_64'), ('native_explicit', FLAGS, 'EM_X86_64'),
               ('cross_explicit', ['-target', 'aarch64-linux-gnu', *FLAGS], 'EM_AARCH64')]
    for label, options, expected_arch in targets:
        binary = directory / label
        flags = ['-O2', '-s', *options]
        subprocess.run([zig, 'cc', *flags, FIXTURE / 'src/quote.c', '-o', binary], check=True, timeout=180)
        machine, expected = reference(binary)
        process = subprocess.run([checker, binary], capture_output=True, timeout=10)
        result = json.loads(process.stdout)
        passes = all(expected[key] for key in ('nonexec_stack', 'relro_segment', 'bind_now')) \
            and not expected['writable_executable_load']
        if (machine != expected_arch or process.returncode != int(not passes)
                or result != {**expected, 'status': 'pass' if passes else 'findings'}):
            raise RuntimeError(f'indicator disagreement for {label}')
        if options and not passes:
            raise RuntimeError(f'explicit linker policy not observed for {label}')
        if machine == 'EM_X86_64':
            native.append(binary)
        rows.append({'label': label, 'machine': machine, 'flags': flags,
                     'sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
                     'bytes': binary.stat().st_size, 'report': result, 'pyelftools_agrees': True})
    subprocess.run(['bash', FIXTURE / 'tests/test-quote.sh', *native], check=True, timeout=30,
                   capture_output=True)
    return rows


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('zig', type=Path)
    parser.add_argument('checker', type=Path)
    args = parser.parse_args()
    compiler = args.zig.resolve(strict=True)
    with TemporaryDirectory() as temp:
        records = replay(Path(temp), compiler, args.checker.resolve(strict=True))
    print(json.dumps({'measurement': 'MEASURED', 'pyelftools': elftools.__version__,
                      'zig': subprocess.check_output([compiler, 'version'], text=True, timeout=10).strip(),
                      'native_test_quote_and_equivalence': 'passed', 'arm_execution': 'NOT MEASURED',
                      'builds': records}, indent=2))
