"""Check a dedicated Hermes release directory against first-party build canaries."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct


MAX_ENTRIES = 2048
MAX_DEPTH = 12
MAX_FILE = 32 << 20
MAX_TOTAL = 128 << 20
MAGIC = bytes.fromhex('c61fbc03c103191f')
HBC_VERSION = 98


class Incomplete(ValueError):
    pass


def require(condition, code):
    if not condition:
        raise Incomplete(code)


def regular_info(path):
    info = path.lstat()
    require(not stat.S_ISLNK(info.st_mode) and not getattr(info, 'st_reparse_tag', 0), 'linked_input')
    return info


def files(root):
    require(stat.S_ISDIR(regular_info(root).st_mode), 'expected_directory')
    todo = [(root, 0)]
    count = total = 0
    while todo:
        directory, depth = todo.pop()
        require(depth <= MAX_DEPTH, 'depth_limit')
        with os.scandir(directory) as entries:
            for entry in entries:
                count += 1
                require(count <= MAX_ENTRIES, 'entry_limit')
                path = Path(entry.path)
                info = regular_info(path)
                if stat.S_ISDIR(info.st_mode):
                    todo.append((path, depth + 1))
                    continue
                require(stat.S_ISREG(info.st_mode), 'special_input')
                total += info.st_size
                require(info.st_size <= MAX_FILE and total <= MAX_TOTAL, 'size_limit')
                with path.open('rb') as stream:
                    data = stream.read(info.st_size + 1)
                require(len(data) == info.st_size, 'input_changed')
                yield path.suffix.lower(), data


def validate_envelope(data):
    require(len(data) >= 148 and data.startswith(MAGIC), 'not_hermes_bytecode')
    require(struct.unpack_from('<I', data, 8)[0] == HBC_VERSION, 'unsupported_version')
    require(struct.unpack_from('<I', data, 32)[0] == len(data), 'length_mismatch')
    checksum = hashlib.sha1(memoryview(data)[:-20], usedforsecurity=False).digest()
    require(data[-20:] == checksum, 'footer_mismatch')


def contains(data, marker):
    return marker.encode('ascii') in data or marker.encode('utf-16le') in data


def check(root, control, forbidden):
    markers = [control, *forbidden]
    require(1 <= len(forbidden) <= 16 and len(set(markers)) == len(markers)
            and all(re.fullmatch('[A-Za-z0-9_-]{8,128}', item) for item in markers), 'invalid_canaries')
    require(not any(left in right for left in markers for right in markers if left != right),
            'overlapping_canaries')
    bundles = maps = total = count = 0
    hits = [{'bundle_files': 0, 'other_files': 0} for marker in forbidden]
    for suffix, data in files(root):
        count += 1
        total += len(data)
        is_bundle = suffix in {'.bundle', '.jsbundle', '.hbc'} or data.startswith(MAGIC)
        if is_bundle:
            validate_envelope(data)
            require(contains(data, control), 'missing_control')
            bundles += 1
        if suffix == '.map':
            maps += 1
        for marker, record in zip(forbidden, hits):
            if contains(data, marker):
                record['bundle_files' if is_bundle else 'other_files'] += 1
    require(bundles, 'no_bundle')
    exposed = maps > 0 or any(sum(record.values()) for record in hits)
    return {'status': 'findings' if exposed else 'pass', 'hbc_version': HBC_VERSION,
            'files': count, 'bytes': total, 'bundles': bundles, 'map_files': maps, 'hits': hits}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--control', required=True, help='public build canary required in every bundle')
    parser.add_argument('--forbid', action='append', required=True, help='synthetic marker, repeatable')
    args = parser.parse_args()
    try:
        result = check(args.directory, args.control, args.forbid)
    except Incomplete as error:
        result = {'status': 'incomplete', 'reason': str(error)}
    except OSError:
        result = {'status': 'incomplete', 'reason': 'io_error'}
    print(json.dumps(result, sort_keys=True))
    return {'pass': 0, 'findings': 1, 'incomplete': 2}[result['status']]


if __name__ == '__main__':
    raise SystemExit(main())
