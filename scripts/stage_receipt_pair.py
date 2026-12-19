"""Stage the original host JSON bytes from two independently pinned Actions artifacts."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import sys
import zipfile
import zlib

import release_metadata as metadata
import receipt_options


HOSTS = ('windows', 'macos')
MAX_ARCHIVE = 64 * 1024
MAX_RECEIPT = 4096


def checked_archive(path, expected):
    if not re.fullmatch(r'(?:sha256:)?[A-Fa-f0-9]{64}', expected):
        raise ValueError('expected an artifact SHA-256')
    before = metadata.regular_file_info(path, 'artifact')
    if not 0 < before.st_size <= MAX_ARCHIVE:
        raise ValueError('invalid artifact size')
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    with os.fdopen(os.open(path, flags), 'rb') as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(before, opened):
            raise ValueError('artifact changed before open')
        raw = stream.read(MAX_ARCHIVE + 1)
        final = os.fstat(stream.fileno())
    for current in (final, metadata.regular_file_info(path, 'artifact')):
        if (not os.path.samestat(before, current) or current.st_size != before.st_size
                or current.st_mtime_ns != before.st_mtime_ns):
            raise ValueError('artifact changed during read')
    if len(raw) != before.st_size or hashlib.sha256(raw).hexdigest() != expected.removeprefix('sha256:').lower():
        raise ValueError('artifact digest or size mismatch')
    return raw


def receipt_bytes(archive, host):
    name = host + '.json'
    with zipfile.ZipFile(io.BytesIO(archive)) as package:
        entries = package.infolist()
        if len(entries) != 1 or entries[0].orig_filename != name:
            raise ValueError(f'expected only {name}')
        entry = entries[0]
        if (entry.flag_bits & 1 or entry.external_attr & 0x10
                or stat.S_IFMT(entry.external_attr >> 16) not in (0, stat.S_IFREG)
                or entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                or not 0 < entry.file_size <= MAX_RECEIPT):
            raise ValueError(f'invalid archive entry for {host}')
        with package.open(entry) as stream:
            data = stream.read(MAX_RECEIPT + 1)
    if len(data) != entry.file_size or metadata.decode_json_object(data, MAX_RECEIPT, name).get('host') != host:
        raise ValueError(f'inconsistent {host} receipt')
    return data


def stage(inputs, output):
    archives = {host: checked_archive(*inputs[host]) for host in HOSTS}
    records = {host: receipt_bytes(archives[host], host) for host in HOSTS}
    metadata.real_directory(output.parent, 'output parent')
    output.mkdir(mode=0o700)
    written = []
    try:
        for host, data in records.items():
            path = output / (host + '.json')
            metadata.write_exclusive(path, data, mode=0o600)
            written.append(path)
    except BaseException:
        for path in written:
            path.unlink(missing_ok=True)
        output.rmdir()
        raise
    return {host: hashlib.sha256(data).hexdigest() for host, data in records.items()}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for host in HOSTS:
        parser.add_argument('--' + host, type=Path, action=receipt_options.Once, required=True, metavar='ZIP')
        parser.add_argument('--' + host + '-sha256', action=receipt_options.Once, required=True, metavar='ARTIFACT_DIGEST')
    parser.add_argument('--out', action=receipt_options.Once, required=True, type=Path, help='new directory under a private parent')
    args = parser.parse_args(argv)
    inputs = {host: (getattr(args, host), getattr(args, host + '_sha256')) for host in HOSTS}
    try:
        digests = stage(inputs, args.out)
    except (OSError, ValueError, RuntimeError, zipfile.BadZipFile, EOFError, zlib.error):
        print('Staging failed: check original artifact hashes, single-host ZIPs and a fresh output path.',
              file=sys.stderr)
        return 1
    print(json.dumps({'staged': True, 'receipt_sha256': digests, 'receipts_authenticated': False,
                      'release_verified': False}, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
