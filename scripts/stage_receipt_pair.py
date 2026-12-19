"""Stage the original host JSON bytes from two independently pinned Actions artifacts."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
import zipfile
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import private_stage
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


def check_member_extent(archive, entry, data):
    """ZipExtFile can return just a CRC-valid prefix at the declared size."""
    header = archive[entry.header_offset:entry.header_offset + 30]
    if len(header) != 30:
        raise ValueError('truncated receipt header')
    flags, method = struct.unpack_from('<HH', header, 6)
    name_size, extra_size = struct.unpack_from('<HH', header, 26)
    if method != entry.compress_type or flags != entry.flag_bits:
        raise ValueError('conflicting receipt headers')
    if method == zipfile.ZIP_STORED:
        if entry.compress_size != len(data):
            raise ValueError('inconsistent stored receipt length')
        return
    start = entry.header_offset + len(header) + name_size + extra_size
    compressed = archive[start:start + entry.compress_size]
    decoder = zlib.decompressobj(-zlib.MAX_WBITS)
    actual = decoder.decompress(compressed, MAX_RECEIPT + 1)
    if (len(compressed) != entry.compress_size or not decoder.eof or decoder.unused_data
            or decoder.unconsumed_tail or actual != data):
        raise ValueError('inconsistent compressed receipt extent')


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
        check_member_extent(archive, entry, data)
    if len(data) != entry.file_size or metadata.decode_json_object(data, MAX_RECEIPT, name).get('host') != host:
        raise ValueError(f'inconsistent {host} receipt')
    return data


def stage(inputs, output):
    archives = {host: checked_archive(*inputs[host]) for host in HOSTS}
    records = {host: receipt_bytes(archives[host], host) for host in HOSTS}
    private_stage.write_set(output, {host + '.json': data for host, data in records.items()})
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
