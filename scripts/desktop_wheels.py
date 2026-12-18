"""Check a trusted local wheelhouse against NREA desktop pins without installing wheels."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile


sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_intel_pins


PINS = Path(__file__).with_name('signed-desktop-requirements.txt')
INTEL = 'macosx_15_0_x86_64'
TARGETS = ('win_amd64', INTEL, 'macosx_11_0_arm64')
COMMON = {'cffi', 'cryptography', 'pycparser'}
PIN = re.compile(r"([a-z0-9]+)==([0-9.]+)( ; sys_platform == 'win32')?((?: --hash=sha256:[a-f0-9]{64})+)")


def requirements(text, target):
    selected = {}
    seen = set()
    for line in text.splitlines():
        match = PIN.fullmatch(line)
        if not match:
            raise ValueError('unexpected desktop pin syntax')
        name, version, marker, hashes = match.groups()
        if name in seen or bool(marker) != (name == 'pywin32'):
            raise ValueError('duplicate or incorrectly scoped desktop pin')
        seen.add(name)
        if not marker or target == 'win_amd64':
            selected[name] = f'{name}=={version}{hashes}'
    if seen != COMMON | {'pywin32'}:
        raise ValueError('unexpected desktop dependency set')
    return selected


def check(wheelhouse, target, *, intel_lock=None, approved_sha256=None):
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        pins = root / 'requirements.txt'
        if intel_lock is not None or approved_sha256 is not None:
            if target != INTEL or intel_lock is None or not approved_sha256:
                raise ValueError('require both Intel lock and digest for the Intel target')
            check_intel_pins.check(intel_lock, approved_sha256, pins)
            selected = {line.split('==', 1)[0]: line for line in pins.read_text(encoding='ascii').splitlines()}
        else:
            selected = requirements(PINS.read_text(encoding='ascii'), target)
            pins.write_text('\n'.join(selected.values()) + '\n', encoding='ascii')
        output = root / 'selected'
        command = [sys.executable, '-I', '-m', 'pip', '--isolated', '--disable-pip-version-check',
                   'download', '--no-index', '--no-cache-dir', '--find-links', str(wheelhouse),
                   '--no-deps', '--only-binary=:all:', '--require-hashes', '--implementation', 'cp',
                   '--python-version', '313', '--platform', target, '-r', str(pins), '-d', str(output)]
        result = subprocess.run(command, capture_output=True, timeout=90)
        if result.returncode:
            raise ValueError('offline pip selection failed; check wheel availability and hashes')
        files = {}
        for wheel in sorted(output.glob('*.whl')):
            name = wheel.name.split('-', 1)[0]
            with wheel.open('rb') as stream:
                digest = hashlib.file_digest(stream, 'sha256').hexdigest()
            if name not in selected or name in files or f'--hash=sha256:{digest}' not in selected[name]:
                raise ValueError('unexpected, duplicate or unpinned wheel')
            files[name] = {'wheel': wheel.name, 'sha256': digest}
        if files.keys() != selected.keys():
            raise ValueError('incomplete wheel selection')
        return files


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('wheelhouse', type=Path)
    parser.add_argument('targets', nargs='+', choices=TARGETS)
    parser.add_argument('--intel-lock', type=Path, action='append', help='reviewed Intel requirements file')
    parser.add_argument('--approved-sha256', action='append', help='independently approved Intel lock SHA-256')
    args = parser.parse_args()
    intel = {}
    if args.intel_lock or args.approved_sha256:
        if INTEL not in args.targets or len(args.intel_lock or []) != 1 or len(args.approved_sha256 or []) != 1:
            parser.error('select the Intel target and supply one --intel-lock and one --approved-sha256')
        intel = {'intel_lock': args.intel_lock[0], 'approved_sha256': args.approved_sha256[0]}
    root = args.wheelhouse.resolve()
    if not root.is_dir():
        parser.error('expected a local wheel directory')
    results = {}
    for target in dict.fromkeys(args.targets):
        try:
            options = intel if target == INTEL else {}
            results[target] = {'ok': True, 'files': check(root, target, **options)}
            if options:
                results[target]['lock_sha256'] = options['approved_sha256']
        except (OSError, subprocess.TimeoutExpired, ValueError) as error:
            message = str(error) if isinstance(error, ValueError) else 'local wheel check could not finish'
            results[target] = {'ok': False, 'error': message}
    print(json.dumps({'python': 'cp313', 'selection_only': True, 'targets': results}, sort_keys=True))
    return int(not all(item['ok'] for item in results.values()))


if __name__ == '__main__':
    sys.exit(main())
