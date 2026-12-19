"""Stage the reviewed cryptography source archive without invoking its build backend."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import receipt_options
import release_metadata as metadata


BASELINE = Path(__file__).with_name('signed-desktop-requirements.txt')
VERSION = '51.0.1'
NAME = f'cryptography-{VERSION}.tar.gz'
SIZE = 909613
SHA256 = '1f763c5bcb70bd3edcf94ba085ea576de3e1f8ca77703b7c06838a67762d7483'


def stage(source, directory):
    pins = [line.split(' ', 1)[0] for line in BASELINE.read_text(encoding='ascii').splitlines()
            if line.lower().startswith('cryptography')]
    if pins != [f'cryptography=={VERSION}']:
        raise ValueError('desktop version changed; review the source pin again')
    before = metadata.regular_file_info(source, 'source archive')
    if before.st_size != SIZE:
        raise ValueError('source length mismatch')
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    with os.fdopen(os.open(source, flags), 'rb') as stream:
        if not os.path.samestat(before, os.fstat(stream.fileno())):
            raise ValueError('source changed before open')
        raw = stream.read(SIZE + 1)
    if len(raw) != SIZE or hashlib.sha256(raw).hexdigest() != SHA256:
        raise ValueError('source digest mismatch')
    metadata.write_exclusive(directory / NAME, raw, mode=0o600)
    return {'source': NAME, 'sha256': SHA256, 'bytes': SIZE, 'wheel_built': False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('source', type=Path)
    parser.add_argument('--out-dir', action=receipt_options.Once, type=Path, required=True, help='existing private directory')
    args = parser.parse_args(argv)
    try:
        result = stage(args.source, args.out_dir)
    except (OSError, ValueError):
        print('Check the desktop version, source archive and fresh output path.', file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
