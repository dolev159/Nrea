"""Replay the npm shipping gate using only generated first-party packages."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory


IDENTITY = {'name': 'nrea-publish-demo', 'version': '1.0.0'}
POLICY = {**IDENTITY, 'files': ['index.js', 'package.json']}


def gate(archive, policy, expected_exit):
    policy_path = archive.parent / 'policy.json'
    policy_path.write_text(json.dumps(policy), encoding='utf-8')
    result = subprocess.run([sys.executable, Path(__file__).with_name('check_pack.py'), archive, policy_path],
                            timeout=15, capture_output=True)
    if result.returncode != expected_exit:
        raise RuntimeError('unexpected gate result')
    return json.loads(result.stdout)


def replay(temp, npm):
    source = temp / 'source'
    (source / 'src').mkdir(parents=True)
    (source / 'src' / 'rule.ts').write_bytes(b'export const band = 3;\n')
    (source / 'index.js.map').write_bytes(b'{"version":3,"sources":["src/rule.ts"]}\n')
    (source / 'index.js').write_bytes(b'module.exports = 3;\n')
    records = {}
    for variant in ('default', 'allowlist', 'hook', 'changed'):
        manifest = {**IDENTITY, 'main': 'index.js'}
        if variant != 'default':
            manifest['files'] = ['index.js']
        if variant == 'hook':
            manifest['scripts'] = {'postinstall': 'node --version'}
        if variant == 'changed':
            (source / 'index.js').write_bytes(b'module.exports = 4;\n')
        (source / 'package.json').write_bytes(json.dumps(manifest).encode())
        destination = temp / variant
        destination.mkdir()
        output = subprocess.check_output([npm, 'pack', '--json', '--offline', '--ignore-scripts',
                                          '--pack-destination', destination], cwd=source, timeout=30)
        packed, = json.loads(output)
        archive = destination / 'nrea-publish-demo-1.0.0.tgz'
        report = gate(archive, POLICY, int(variant in ('default', 'hook')))
        if report['integrity'] != packed['integrity'] or report['files'] != packed['entryCount']:
            raise RuntimeError('npm and independent inspection disagree')
        checks = report['findings']
        if (checks['unexpected_files'], checks['map_files'], checks['install_hooks']) != (
                2 if variant == 'default' else 0, int(variant == 'default'), int(variant == 'hook')):
            raise RuntimeError('unexpected packaging findings')
        records[variant] = report
        if variant in ('allowlist', 'changed'):
            pinned = {**POLICY, 'integrity': records['allowlist']['integrity']}
            result = gate(archive, pinned, 2 if variant == 'changed' else 0)
            if variant == 'changed' and result.get('reason') != 'pin_mismatch':
                raise RuntimeError('expected a pin mismatch')
            records[f'{variant}_pinned'] = result
    return records


if __name__ == '__main__':
    npm_path = shutil.which('npm')
    if not npm_path:
        raise SystemExit('npm is required')
    with TemporaryDirectory() as directory:
        rows = replay(Path(directory), npm_path)
    print(json.dumps({'measurement': 'MEASURED', 'npm': subprocess.check_output(
        [npm_path, '--version'], text=True, timeout=10).strip(), 'results': rows}, indent=2))
