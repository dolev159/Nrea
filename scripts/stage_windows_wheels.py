"""Stage only reviewed x64 Windows wheels for offline desktop capture, without pip."""
import argparse
from contextlib import suppress
import hashlib
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_metadata as metadata
import receipt_options


BASELINE = Path(__file__).with_name('signed-desktop-requirements.txt')
MAX_BYTES = 32 * 1024 * 1024
WINDOWS = {
    'cffi-2.1.1-cp313-cp313-win_amd64.whl': '1aa5645c30469b09530c4ebca77ebf8f17618293c58f8549cb1a543a50236e7d',
    'cryptography-51.0.1-cp311-abi3-win_amd64.whl': '4cff43c6fde29acf0466adca952a9be5832e08fc4486d2e2bc500578b15c4854',
    'pycparser-3.12-py3-none-any.whl': 'a076f3f489b39b43ed13563a1dafe42447445bec2e294154ec5c57fcdda4c85e',
    'pywin32-312-cp313-cp313-win_amd64.whl': 'c53e878d15a1c44788082bfe712a905433473aa38f86375b7cf8b45e3acbaaf9',
}


def validate_pins():
    pins = BASELINE.read_text(encoding='ascii').splitlines()
    if len(pins) != len(WINDOWS):
        raise ValueError('desktop requirements changed')
    for name, digest in WINDOWS.items():
        package, version, _ = name.split('-', 2)
        marker = " ; sys_platform == 'win32'" if package == 'pywin32' else ''
        prefix = f'{package}=={version}{marker} '
        if not any(line.startswith(prefix) and f'--hash=sha256:{digest}' in line.split() for line in pins):
            raise ValueError('review the Windows pins again')


def snapshot(path, digest):
    before = metadata.regular_file_info(path, 'wheel')
    if not 0 < before.st_size <= MAX_BYTES:
        raise ValueError('invalid wheel size')
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    with os.fdopen(os.open(path, flags), 'rb') as stream:
        if not os.path.samestat(before, os.fstat(stream.fileno())):
            raise ValueError('wheel replaced')
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) != before.st_size or hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError('wheel digest mismatch')
    return raw


def stage(source, output):
    validate_pins()
    metadata.real_directory(source)
    metadata.real_directory(output.parent)
    wheels = {name: snapshot(source / name, digest) for name, digest in WINDOWS.items()}
    output.mkdir(mode=0o700)
    directory = output.lstat()
    written = {}
    try:
        for name, raw in wheels.items():
            path = output / name
            metadata.write_exclusive(path, raw, mode=0o600)
            written[path] = path.lstat()
    except BaseException:
        with suppress(OSError):
            if os.path.samestat(directory, output.lstat()):
                for path, identity in written.items():
                    with suppress(OSError):
                        if os.path.samestat(identity, path.lstat()):
                            path.unlink()
                output.rmdir()
        raise


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('source', type=Path)
    parser.add_argument('--out', action=receipt_options.Once, required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        stage(args.source, args.out)
    except (OSError, ValueError):
        print('Check Windows inputs, desktop pins and fresh output directory. Discard partial output.', file=sys.stderr)
        return 1
    print(json.dumps({'staged': sorted(WINDOWS), 'installed': False, 'receipt_created': False}))
    return 0


if __name__ == '__main__':
    sys.exit(main())
