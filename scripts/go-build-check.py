"""Rebuild the local NREA Go fixture under unrelated roots; emit only aggregate evidence."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / 'fixtures/go-build-demo'
CASES = [('0', None), ('1', '750'), ('24', '18000'), ('25', '16875'), ('26', '17550'),
         ('500', '337500'), ('501', None), ('-1', None), ('invalid', None)]
VARIANTS = {'default': [], 'stripped': ['-ldflags=-s -w'], 'trimmed': ['-trimpath'],
            'trimmed-stripped': ['-trimpath', '-ldflags=-s -w']}


def command(args, directory, env, expected=0):
    result = subprocess.run(args, cwd=directory, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, timeout=180)
    if result.returncode != expected:
        raise RuntimeError(f'unexpected exit {result.returncode}, wanted {expected}')
    return result.stdout


def replay(temp, scanner, env, target, host, flags):
    trimmed = '-trimpath' in flags
    runs = []
    for label in ('checkout-a', 'different-location-b'):
        directory = temp / label
        binary = temp / 'demo'
        build = dict(env, GOOS=target.split('/')[0], GOARCH=target.split('/')[1])
        command(['go', 'build', '-buildvcs=false', *flags, '-o', binary, '.'], directory, build)
        metadata = json.loads(command([scanner, binary], temp, env, 0 if trimmed else 1))
        data = binary.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        marker = directory.as_posix().encode() + b'/main.go'
        found = marker in data
        if (found == trimmed or metadata['trimpath_recorded'] != trimmed
                or metadata['findings'] != ([] if trimmed else ['trimpath_not_recorded'])
                or metadata['sha256'] != digest or metadata['bytes'] != len(data)
                or metadata['vcs_stamp_recorded']):
            raise RuntimeError(f'unexpected metadata on {target}')
        if target == host:
            for value, expected in CASES:
                output = command([binary, value], temp, env, 2 if expected is None else 0)
                if output != (b'' if expected is None else (expected + '\n').encode()):
                    raise RuntimeError('functional mismatch')
        runs.append({'bytes': len(data), 'sha256': digest, 'source_path_present': found,
                     'module_marker_present': b'example.invalid/nrea/go-build-demo' in data,
                     'build_arguments_recorded': metadata['build_arguments_recorded'],
                     'checks_passed': len(CASES) if target == host else None})
    identical = runs[0]['sha256'] == runs[1]['sha256']
    if trimmed and not identical:
        raise RuntimeError(f'non-reproducible trimpath build for {target}')
    return {'flags': flags, 'identical': identical, 'builds': runs}


def main():
    env = dict(os.environ, GOENV='off', GOFLAGS='', GOEXPERIMENT='', GOTOOLCHAIN='local',
               GOWORK='off', GOPROXY='off', CGO_ENABLED='0')
    env.pop('GOARCH', None)
    env.pop('GOOS', None)
    with tempfile.TemporaryDirectory(prefix='nrea-go-') as work:
        temp = Path(work).resolve()
        host = '/'.join(command(['go', 'env', 'GOHOSTOS', 'GOHOSTARCH'], temp, env).decode().split())
        if host != 'linux/amd64':
            raise RuntimeError('this replay requires Linux amd64')
        for label in ('checkout-a', 'different-location-b'):
            directory = temp / label
            directory.mkdir()
            for name in ('go.mod', 'main.go'):
                shutil.copyfile(FIXTURE / name, directory / name)
        scanner = temp / 'check-go'
        command(['go', 'build', '-buildvcs=false', '-o', scanner, '.'], ROOT / 'integrations/go-build', env)
        evidence = {
            'measurement': 'MEASURED: first-party builds; null checks = runtime NOT MEASURED',
            'go': command(['go', 'version'], temp, env).decode().strip(),
            'source_sha256': hashlib.sha256((FIXTURE / 'main.go').read_bytes()).hexdigest(),
            'common': ['CGO_ENABLED=0', '-buildvcs=false'],
            'targets': {target: {name: replay(temp, scanner, env, target, host, flags)
                                 for name, flags in VARIANTS.items()}
                        for target in (host, 'windows/amd64', 'darwin/arm64')}
        }
        print(json.dumps(evidence, indent=2))


if __name__ == '__main__':
    main()
