"""Verify packed ASAR contents offline without extracting or launching the app."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import struct


MAX_HEADER = 4 << 20
MAX_PAYLOAD = 1 << 30
BLOCK = 4 << 20
MAX_ENTRIES = 20_000
MAX_DEPTH = 32


class Rejected(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise Rejected(reason)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate_key')
        result[key] = value
    return result


def read_header(stream):
    prefix = stream.read(16)
    require(len(prefix) == 16, 'short_prefix')
    width, total, payload, length = struct.unpack('<4I', prefix)
    padding = -length % 4
    require(width == 4 and total == payload + 4 and payload == length + padding + 4
            and 0 < length <= MAX_HEADER, 'invalid_framing')
    raw = stream.read(length)
    require(len(raw) == length and stream.read(padding) == bytes(padding), 'invalid_padding')
    return raw


def inventory(root):
    pending = [(root, 0)]
    files = []
    entries = 0
    while pending:
        directory, depth = pending.pop()
        require(depth <= MAX_DEPTH and isinstance(directory, dict) and set(directory) == {'files'}
                and isinstance(directory['files'], dict), 'unsupported_directory')
        names = set()
        for name, node in directory['files'].items():
            entries += 1
            require(entries <= MAX_ENTRIES, 'entry_limit')
            require(0 < len(name.encode('utf-8')) <= 255 and not name.endswith((' ', '.'))
                    and not re.search(r'[/\\:\x00-\x1f\x7f]', name)
                    and name.casefold() not in names, 'invalid_name')
            names.add(name.casefold())
            require(isinstance(node, dict), 'invalid_entry')
            if 'files' in node:
                pending.append((node, depth + 1))
                continue
            require(set(node) in ({'offset', 'size', 'integrity'},
                                  {'offset', 'size', 'integrity', 'executable'})
                    and type(node.get('executable', False)) is bool, 'unsupported_entry')
            size, offset = node['size'], node['offset']
            require(type(size) is int and 0 <= size <= MAX_PAYLOAD
                    and isinstance(offset, str) and re.fullmatch(r'0|[1-9][0-9]{0,9}', offset),
                    'invalid_extent')
            files.append((int(offset), size, node['integrity']))
    require(files, 'no_files')
    files.sort(key=lambda record: record[:2])
    return files


def check_file(stream, size, metadata):
    require(isinstance(metadata, dict) and set(metadata) == {'algorithm', 'hash', 'blockSize', 'blocks'}
            and metadata['algorithm'] == 'SHA256' and type(metadata['blockSize']) is int
            and metadata['blockSize'] == BLOCK, 'unsupported_integrity')
    blocks = metadata['blocks']
    require(isinstance(blocks, list) and len(blocks) == max(1, (size + BLOCK - 1) // BLOCK),
            'block_count')
    digest = hashlib.sha256()
    remaining = size
    for expected in blocks:
        length = min(remaining, BLOCK)
        data = stream.read(length)
        require(len(data) == length, 'truncated_payload')
        require(hashlib.sha256(data).hexdigest() == expected, 'block_hash')
        digest.update(data)
        remaining -= length
    require(digest.hexdigest() == metadata['hash'], 'file_hash')
    return len(blocks)


def verify(path, header_pin=None):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and not getattr(info, 'st_reparse_tag', 0), 'not_regular')
    with path.open('rb') as stream:
        raw = read_header(stream)
        digest = hashlib.sha256(raw).hexdigest()
        if header_pin is not None:
            require(header_pin == digest, 'header_pin')
        root = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_object)
        files = inventory(root)
        position = blocks = 0
        for offset, size, metadata in files:
            require(position == offset and position + size <= MAX_PAYLOAD, 'extent_coverage')
            blocks += check_file(stream, size, metadata)
            position += size
        require(not stream.read(1), 'unexpected_tail')
    return {'status': 'pin_matched' if header_pin is not None else 'self_consistent',
            'header_sha256': digest, 'files': len(files), 'blocks': blocks, 'payload_bytes': position}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('archive', type=Path)
    parser.add_argument('--header-sha256', help='independently trusted lowercase digest of raw JSON')
    args = parser.parse_args()
    try:
        result = verify(args.archive, args.header_sha256)
    except Rejected as error:
        result = {'status': 'rejected', 'reason': str(error)}
    except (ValueError, RecursionError, OSError):
        result = {'status': 'rejected', 'reason': 'invalid_or_unreadable'}
    print(json.dumps(result, sort_keys=True))
    return int(result['status'] == 'rejected')


if __name__ == '__main__':
    raise SystemExit(main())
