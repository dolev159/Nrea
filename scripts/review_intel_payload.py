"""Check the Intel rebuild's RECORD and macOS deployment target before human review."""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import sys
import zipfile
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'integrations/python'))
import verify_wheel as wheel

sys.path.insert(0, str(Path(__file__).resolve().parent))
import receipt_options


NAME = re.compile(r'cryptography-51\.0\.1-cp(?:39|31[0-3])-abi3-macosx_(10|1[1-5])_(\d{1,2})_x86_64\.whl')
EXTENSION = 'cryptography/hazmat/bindings/_rust.abi3.so'
LC_VERSION_MIN_MACOSX = 0x24
LC_BUILD_VERSION = 0x32


def deployment(data):
    if len(data) < 32 or data[:8] != bytes.fromhex('cffaedfe07000001'):
        raise ValueError('not thin Intel')
    subtype, kind, count, length = struct.unpack_from('<4I', data, 8)
    if (subtype & 0xffffff != 3 or kind not in (6, 8) or not 0 < count <= 4096
            or length > len(data) - 32):
        raise ValueError('invalid extension header')
    offset = 32
    end = offset + length
    minimum = None
    for _ in range(count):
        if end - offset < 8:
            raise ValueError('missing command')
        command, size = struct.unpack_from('<II', data, offset)
        if size < 8 or size % 8 or size > end - offset:
            raise ValueError('invalid command size')
        if command in (0x25, 0x2f, 0x30):
            raise ValueError('unexpected mobile target')
        if command in (LC_BUILD_VERSION, LC_VERSION_MIN_MACOSX):
            if minimum is not None:
                raise ValueError('ambiguous deployment target')
            if command == LC_BUILD_VERSION:
                if size < 24:
                    raise ValueError('missing build fields')
                platform, minimum, _, tools = struct.unpack_from('<4I', data, offset + 8)
                if platform != 1 or size != 24 + 8 * tools:
                    raise ValueError('invalid macOS build command')
            else:
                if size != 16:
                    raise ValueError('invalid legacy version')
                minimum, = struct.unpack_from('<I', data, offset + 8)
        offset += size
    if offset != end or minimum is None or minimum < 10 << 16:
        raise ValueError('missing or invalid deployment information')
    return minimum


def review(path, expected):
    match = NAME.fullmatch(path.name)
    if not match or not re.fullmatch('[0-9a-f]{64}', expected):
        raise ValueError('unexpected input')
    major, minor = map(int, match.groups())
    if match[2] != str(minor) or not (9 <= minor <= 15 if major == 10 else minor == 0):
        raise ValueError('invalid platform tag')
    raw = wheel.read_snapshot(path)
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError('pin mismatch')
    count = wheel.check_directory(raw)
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        members = wheel.member_index(archive, count)
        records = wheel.inventory(archive, members)
        if ([name for name in records if name.lower().endswith(('.so', '.dylib'))] != [EXTENSION]
                or 'cryptography-51.0.1.dist-info/METADATA' not in records):
            raise ValueError('unexpected wheel layout')
        wheel.check_payload(archive, records)
        minimum = deployment(archive.read(EXTENSION))
    if minimum > (major << 16) + (minor << 8):
        raise ValueError('tag overstates compatibility')
    return {'files_verified': len(records), 'wheel_sha256': expected,
            'minimum_macos': f'{minimum >> 16}.{minimum >> 8 & 255}.{minimum & 255}'}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('wheel', type=Path)
    parser.add_argument('--expected-sha256', action=receipt_options.Once, required=True)
    args = parser.parse_args(argv)
    try:
        result = review(args.wheel, args.expected_sha256)
    except (OSError, ValueError, RuntimeError, csv.Error, zipfile.BadZipFile, EOFError, zlib.error, struct.error):
        print(json.dumps({'payload_checked': False, 'approved': False}))
        return 1
    print(json.dumps(dict(result, payload_checked=True, approved=False)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
