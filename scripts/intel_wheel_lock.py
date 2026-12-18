"""Prepare a candidate lock from a separately reviewed, thin Intel cryptography rebuild."""
import argparse
from email.parser import BytesHeaderParser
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
import receipt_options
import release_metadata as metadata


BASELINE = Path(__file__).with_name('signed-desktop-requirements.txt')
CFFI = 'cffi==2.1.1 --hash=sha256:9d2055050ea716bd38b7f7f1579c275386646b4894c155a3e2f3cd62ed41b7c6'
PARSER = 'pycparser==3.12 --hash=sha256:a076f3f489b39b43ed13563a1dafe42447445bec2e294154ec5c57fcdda4c85e'
CRYPTO = 'cryptography==51.0.1'
MAX_WHEEL = 32 * 1024 * 1024
INTEL = re.compile(r'cryptography-51\.0\.1-cp(?:39|31[0-3])-abi3-macosx_(?:10_(?:9|1[0-5])|1[1-5]_0)_x86_64\.whl')


def check_wheel(archive, filename):
    dist = 'cryptography-51.0.1.dist-info/'
    seen = set()
    extensions = []
    for entry in archive.infolist():
        name = entry.orig_filename
        parts = name.removesuffix('/').split('/')
        identity = name.rstrip('/').casefold()
        if (name != entry.filename or '\\' in name or ':' in name or identity in seen
                or any(part in ('', '.', '..') for part in parts)
                or stat.S_IFMT(entry.external_attr >> 16) not in (0, stat.S_IFREG, stat.S_IFDIR)
                or entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                or entry.flag_bits & 1 or (parts[0].lower().endswith('.dist-info') and parts[0] + '/' != dist)):
            raise ValueError('unexpected wheel member')
        seen.add(identity)
        if name.lower().endswith('.so'):
            extensions.append(name)
    if extensions != ['cryptography/hazmat/bindings/_rust.abi3.so']:
        raise ValueError('expected the single reviewed Rust extension')

    def headers(member, expected):
        try:
            info = archive.getinfo(dist + member)
        except KeyError as error:
            raise ValueError('missing wheel metadata') from error
        if not 0 < info.file_size <= 65536:
            raise ValueError('invalid wheel metadata size')
        parsed = BytesHeaderParser().parsebytes(archive.read(info))
        if parsed.defects or any(parsed.get_all(key) != [value] for key, value in expected.items()):
            raise ValueError('wheel metadata mismatch')

    headers('METADATA', {'Name': 'cryptography', 'Version': '51.0.1'})
    headers('WHEEL', {'Wheel-Version': '1.0', 'Root-Is-Purelib': 'false',
                      'Tag': filename.removesuffix('.whl').split('-', 2)[2]})
    info = archive.getinfo(extensions[0])
    if not 32 <= info.file_size <= MAX_WHEEL:
        raise ValueError('invalid Mach-O size')
    with archive.open(info) as extension:
        header = extension.read(32)
        if len(header) != 32 or header[:8] != bytes.fromhex('cffaedfe07000001'):
            raise ValueError('expected a thin x86_64 Mach-O extension')
        kind, commands, length = struct.unpack_from('<III', header, 12)
        if (kind not in (6, 8) or not commands or not commands * 8 <= length <= info.file_size - 32
                or length % 8):
            raise ValueError('invalid dynamic library or bundle header')
        remaining = info.file_size - 32
        while remaining:
            chunk = extension.read(min(remaining, 65536))
            if not chunk:
                raise ValueError('truncated extension')
            remaining -= len(chunk)


def candidate(wheel, approved):
    if not INTEL.fullmatch(wheel.name) or not re.fullmatch('[0-9a-f]{64}', approved):
        raise ValueError('require a reviewed Intel wheel and independent lowercase SHA-256')
    pins = [line.split(' ', 1)[0] for line in BASELINE.read_text(encoding='ascii').splitlines()
            if not line.startswith('pywin32==')]
    if sorted(pins) != [CFFI.split()[0], CRYPTO, PARSER.split()[0]]:
        raise ValueError('desktop versions changed; review the Intel build and pins again')
    before = metadata.regular_file_info(wheel, 'wheel')
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    with os.fdopen(os.open(wheel, flags), 'rb') as stream:
        if not os.path.samestat(before, os.fstat(stream.fileno())):
            raise ValueError('wheel changed before open')
        raw = stream.read(MAX_WHEEL + 1)
    if len(raw) > MAX_WHEEL or hashlib.sha256(raw).hexdigest() != approved:
        raise ValueError('wheel size or digest mismatch')
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        check_wheel(archive, wheel.name)
    return f'{CFFI}\n{CRYPTO} --hash=sha256:{approved}\n{PARSER}\n'.encode('ascii')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('wheel', type=Path)
    parser.add_argument('--approved-sha256', action=receipt_options.Once, required=True)
    parser.add_argument('--out', action=receipt_options.Once, type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        lock = candidate(args.wheel, args.approved_sha256)
        metadata.write_exclusive(args.out, lock, mode=0o600)
    except (ValueError, OSError, RuntimeError, zipfile.BadZipFile, EOFError, zlib.error):
        print(json.dumps({'candidate': False, 'error': 'check pins, approved Intel wheel, digest and fresh output'}))
        return 1
    print(json.dumps({'candidate': True, 'lock_sha256': hashlib.sha256(lock).hexdigest(),
                      'resolved': False, 'native_install_tested': False}))
    return 0


if __name__ == '__main__':
    sys.exit(main())
