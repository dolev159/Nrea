"""Compare a stable checkout's tracked bytes directly with an approved Git commit."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_metadata as metadata


CHECK_EXECUTABLE_BITS = os.name == 'posix'


def check_blob(path, size, expected, mode):
    before = metadata.regular_file_info(path, 'tracked file')
    if CHECK_EXECUTABLE_BITS and bool(before.st_mode & stat.S_IXUSR) != (mode == '100755'):
        raise ValueError('tracked executable bit mismatch')
    if before.st_size != size:
        raise ValueError('tracked size mismatch')
    digest = hashlib.sha1(f'blob {size}\0'.encode('ascii'), usedforsecurity=False)
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    with os.fdopen(os.open(path, flags), 'rb') as stream:
        if not os.path.samestat(before, os.fstat(stream.fileno())):
            raise ValueError('tracked file changed before open')
        remaining = size
        while remaining:
            chunk = stream.read(min(remaining, 1024 * 1024))
            if not chunk:
                raise ValueError('short read')
            digest.update(chunk)
            remaining -= len(chunk)
        if stream.read(1) or digest.hexdigest() != expected or not os.path.samestat(before, path.lstat()):
            raise ValueError('tracked bytes changed')


def compare(root, commit):
    if not re.fullmatch('[0-9a-f]{40}', commit):
        raise ValueError('expected full commit')
    metadata.real_directory(root)

    def git(*args):
        return subprocess.check_output(['git', '--no-replace-objects', '--no-optional-locks', *args],
                                       cwd=root, stderr=subprocess.DEVNULL, timeout=60)

    def clean():
        if (git('rev-parse', '--show-prefix').strip() or git('rev-parse', 'HEAD').strip() != commit.encode()
                or git('status', '--porcelain', '--ignored', '--untracked-files=all')):
            raise ValueError('expected pristine approved root')

    clean()
    listing = git('ls-tree', '-rlz', '--full-tree', commit)
    if not listing or not listing.endswith(b'\0'):
        raise ValueError('incomplete tree')
    count = 0
    total = 0
    for entry in listing[:-1].split(b'\0'):
        fields, raw = entry.split(b'\t', 1)
        mode, kind, blob, length = fields.decode('ascii').split()
        name = os.fsdecode(raw)
        parts = name.split('/')
        if (mode not in ('100644', '100755') or kind != 'blob' or ':' in name or '\\' in name
                or any(part in ('', '.', '..') for part in parts)):
            raise ValueError('unsupported tree entry')
        parent = root
        for part in parts[:-1]:
            parent = parent / part
            metadata.real_directory(parent)
        size = int(length)
        check_blob(parent / parts[-1], size, blob, mode)
        count += 1
        total += size
    clean()
    return {'commit': commit, 'tracked_files': count, 'tracked_bytes': total,
            'executable_bits_checked': CHECK_EXECUTABLE_BITS, 'receipt_created': False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('checkout', type=Path)
    parser.add_argument('--commit', required=True)
    args = parser.parse_args(argv)
    try:
        result = compare(args.checkout, args.commit)
    except (OSError, ValueError, subprocess.SubprocessError):
        print('Check the approved commit, pristine root exact tracked bytes and POSIX owner execute bits.',
              file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
