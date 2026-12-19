"""Check an independently approved Intel Mac requirements file before native testing."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import receipt_options
import release_metadata as metadata


DESKTOP = Path(__file__).with_name('signed-desktop-requirements.txt')
COMMON = {'cffi', 'cryptography', 'pycparser'}
MAX_LOCK = 8192
PIN = re.compile(r'([a-z0-9]+)==([0-9]+(?:\.[0-9]+)*)(?: --hash=sha256:[0-9a-f]{64})+')


def requirements(raw, *, baseline=False):
    if not 0 < len(raw) <= MAX_LOCK:
        raise ValueError('invalid requirements size')
    lines = raw.decode('ascii').replace('\r\n', '\n').removesuffix('\n').split('\n')
    versions = {}
    for line in lines:
        if baseline and line.startswith('pywin32=='):
            if " ; sys_platform == 'win32'" not in line:
                raise ValueError('review Windows marker in desktop baseline')
            line = line.replace(" ; sys_platform == 'win32'", '', 1)
        match = PIN.fullmatch(line)
        if not match or match[1] in versions:
            raise ValueError('require exact, unique package versions and SHA-256 pins only')
        versions[match[1]] = match[2]
    if baseline:
        if 'pywin32' not in versions:
            raise ValueError('review the changed desktop baseline')
        versions.pop('pywin32')
    if versions.keys() != COMMON:
        raise ValueError('expected only cffi, cryptography and pycparser')
    return versions


def desktop_versions(path):
    before = metadata.regular_file_info(path, 'desktop requirements')
    if not 0 < before.st_size <= MAX_LOCK:
        raise ValueError('invalid desktop requirements size')
    raw = metadata.read_checked_input(path, before, MAX_LOCK, 'desktop requirements')
    return requirements(raw, baseline=True)


def approved_bytes(candidate, approved):
    if not re.fullmatch('[a-f0-9]{64}', approved):
        raise ValueError('require the independently approved lowercase SHA-256')
    before = metadata.regular_file_info(candidate, 'requirements file')
    raw = metadata.read_checked_input(candidate, before, MAX_LOCK, 'requirements file')
    if len(raw) > MAX_LOCK or hashlib.sha256(raw).hexdigest() != approved:
        raise ValueError('requirements size or digest mismatch')
    return raw


def snapshot_windows(candidate, approved, output):
    raw = approved_bytes(candidate, approved)
    requirements(raw, baseline=True)
    metadata.write_exclusive(output, raw, mode=0o600)


def check(candidate, approved, output):
    raw = approved_bytes(candidate, approved)
    versions = requirements(raw)
    if versions != desktop_versions(DESKTOP):
        raise ValueError('Intel versions differ from the desktop baseline; review both sets together')
    metadata.write_exclusive(output, raw, mode=0o600)
    return {'policy_checked': True, 'lock_sha256': approved, 'versions': versions,
            'wheels_checked': False, 'native_install_tested': False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--approved-sha256', action=receipt_options.Once, required=True)
    parser.add_argument('--out', action=receipt_options.Once, type=Path, required=True, help='new file in a private working directory')
    args = parser.parse_args(argv)
    try:
        result = check(args.candidate, args.approved_sha256, args.out)
    except (OSError, ValueError) as error:
        message = str(error) if type(error) is ValueError else 'check local files and ASCII encoding'
        print(json.dumps({'policy_checked': False, 'error': message}))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
