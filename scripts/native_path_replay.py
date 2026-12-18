"""Rebuild only NREA's quote fixture, testing source and staging paths independently."""
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
from tempfile import TemporaryDirectory


FIXTURE = Path(__file__).resolve().parents[1] / 'fixtures/native-demo'
SOURCE = FIXTURE / 'src/quote.c'


def compiler_path():
    import ziglang

    return Path(ziglang.__file__).resolve().with_name('zig')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def compile_in(directory, cache, *args):
    env = dict(os.environ, ZIG_GLOBAL_CACHE_DIR=str(cache / 'global'), ZIG_LOCAL_CACHE_DIR=str(cache / 'local'))
    subprocess.run([compiler_path(), 'cc', *args], cwd=directory, env=env, check=True, timeout=180)


def inspect(binary, obj, sources, stages, sdk):
    from elftools.elf.elffile import ELFFile

    data = binary.read_bytes()
    object_data = obj.read_bytes()
    with binary.open('rb') as stream:
        elf = ELFFile(stream)
        if elf['e_machine'] != 'EM_X86_64':
            raise ValueError('expected x86-64 ELF')
        text = elf.get_section_by_name('.text').data()
        dwarf = elf.get_dwarf_info()
        unit, = [unit for unit in dwarf.iter_CUs()
                 if unit.get_top_DIE().attributes['DW_AT_name'].value.split(b'/')[-1] == b'quote.c']
        directory = unit.get_top_DIE().attributes['DW_AT_comp_dir'].value
        lines = dwarf.line_program_for_CU(unit)
        rows = sum(entry.state is not None for entry in lines.get_entries())
    return {
        'sha256': digest(data), 'object_sha256': digest(object_data), 'bytes': len(data),
        'text_sha256': digest(text), 'line_table_rows': rows, 'relative_comp_dir': directory == b'.',
        'object_roots': [root.name for root in sources if os.fsencode(root) in object_data],
        'exe_roots': [root.name for root in sources if os.fsencode(root) in data],
        'stage_roots': [root.name for root in stages if os.fsencode(root) in data],
        'sdk_visible': os.fsencode(sdk) in data,
    }


def check(records):
    expected = {(root, variant) for root in ('agent-alpha', 'agent-bravo')
                for variant in ('original', 'remapped', 'stage-east', 'stage-west')}
    if len(records) != len(expected) or {(row['source'], row['variant']) for row in records} != expected:
        raise ValueError('missing or duplicate build')
    if len({row['text_sha256'] for row in records}) != 1:
        raise ValueError('machine code differs')
    if len({row['line_table_rows'] for row in records}) != 1 or not records[0]['line_table_rows']:
        raise ValueError('missing or inconsistent line tables')
    if len({row['object_sha256'] for row in records if row['variant'] != 'original'}) != 1:
        raise ValueError('remapped objects differ')
    for row in records:
        variant = row['variant']
        source = [row['source']]
        staged = variant.startswith('stage-')
        if (row['object_roots'] != (source if variant == 'original' else [])
                or row['exe_roots'] != ([] if staged else source)
                or row['stage_roots'] != ([variant] if staged else [])
                or row['relative_comp_dir'] != (variant != 'original')):
            raise ValueError(f"unexpected path exposure: {row['source']} / {variant}")
    staged_hashes = set()
    for stage in ('stage-east', 'stage-west'):
        first, second = [row['sha256'] for row in records if row['variant'] == stage]
        if first != second:
            raise ValueError('staged links differ across source directories')
        staged_hashes.add(first)
    if len(staged_hashes) != 2:
        raise ValueError('changing the stage did not change the binary')


def replay(work, sdk):
    sources = [work / label for label in ('agent-alpha', 'agent-bravo')]
    stages = [work / label for label in ('stage-east', 'stage-west')]
    for root in sources + stages:
        root.mkdir()
    records = []
    binaries = []
    for root in sources:
        shutil.copyfile(SOURCE, root / SOURCE.name)
        for variant in ('original', 'remapped'):
            cache = work / f'cache-{root.name}-{variant}'
            flags = [] if variant == 'original' else [f'-ffile-prefix-map={root}=.']
            obj = root / (variant + '.o')
            compile_in(root, cache, '-O2', '-g', *flags, '-c', SOURCE.name, '-o', obj.name)
            compile_in(root, cache, obj.name, '-o', variant)
        for stage in stages:
            shutil.copyfile(root / 'remapped.o', stage / 'quote.o')
            compile_in(stage, work / ('cache-' + stage.name), 'quote.o', '-o', 'quote')
            shutil.copy(stage / 'quote', root / stage.name)
        for variant in ('original', 'remapped', *(stage.name for stage in stages)):
            obj = root / ('original.o' if variant == 'original' else 'remapped.o')
            binary = root / variant
            binaries.append(binary)
            records.append({'source': root.name, 'variant': variant, **inspect(binary, obj, sources, stages, sdk)})
    check(records)
    subprocess.run(['bash', FIXTURE / 'tests/test-quote.sh', *binaries], capture_output=True, check=True, timeout=60)
    return records


if __name__ == '__main__':
    if (platform.system(), platform.machine()) != ('Linux', 'x86_64'):
        raise SystemExit('requires Linux x86-64')
    import elftools

    compiler = json.loads(subprocess.check_output([compiler_path(), 'env'], timeout=10))
    if compiler['version'] != '0.14.1':
        raise SystemExit('use the pinned Zig version for this regression')
    with TemporaryDirectory() as temp:
        builds = replay(Path(temp).resolve(), Path(compiler['lib_dir']).resolve())
    print(json.dumps({'measurement': 'MEASURED', 'source_sha256': digest(SOURCE.read_bytes()),
                      'zig': compiler['version'], 'pyelftools': elftools.__version__,
                      'quote_tests_and_equivalence': 'passed', 'builds': builds}, indent=2))
