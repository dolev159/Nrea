"""Check a small, packed npm release against an independently reviewed file list."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import stat
import tarfile
import zlib


MAX_PACK = 16 << 20
MAX_TAR = 64 << 20
MAX_FILES = 4096
MAX_JSON = 256 << 10
HOOKS = {'preinstall', 'install', 'postinstall'}


class Invalid(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise Invalid(reason)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate_json_key')
        result[key] = value
    return result


def invalid_number(_value):
    raise Invalid('invalid_json_number')


def load_json(data):
    require(0 < len(data) <= MAX_JSON, 'metadata_size')
    result = json.loads(data.decode('utf-8'), object_pairs_hook=unique, parse_constant=invalid_number)
    require(isinstance(result, dict), 'metadata_type')
    for key in ('name', 'version'):
        require(isinstance(result.get(key), str) and result[key].strip(), 'package_identity')
    return result


def read_regular(path, limit):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and not getattr(info, 'st_reparse_tag', 0), 'not_regular')
    require(0 < info.st_size <= limit, 'input_size')
    with path.open('rb') as stream:
        data = stream.read(info.st_size + 1)
    require(len(data) == info.st_size, 'input_changed')
    return data


def inventory(paths):
    require(isinstance(paths, list) and 0 < len(paths) <= MAX_FILES, 'file_count')
    seen = set()
    for name in paths:
        require(isinstance(name, str) and 0 < len(name) <= 255, 'path_length')
        parts = name.split('/')
        require(all(re.fullmatch(r'[A-Za-z0-9_@.+-]+', part) and not part.endswith('.')
                    for part in parts), 'unsupported_path')
        lower = name.lower()
        require(lower not in seen, 'duplicate_path')
        seen.add(lower)
    for name in seen:
        parts = name.split('/')
        require(not any('/'.join(parts[:end]) in seen for end in range(1, len(parts))), 'path_collision')
    require('package.json' in paths, 'missing_package_json')
    return set(paths)


def unpack_metadata(compressed):
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    raw = decoder.decompress(compressed, MAX_TAR + 1)
    require(len(raw) <= MAX_TAR and decoder.eof and not decoder.unused_data, 'gzip_boundary')
    require(len(raw) % 512 == 0, 'tar_alignment')
    names = []
    manifest = None
    cursor = 0
    while cursor < len(raw):
        header = raw[cursor:cursor + 512]
        if not any(header):
            break
        require(len(names) < MAX_FILES and header[257:265] == b'ustar\x0000'
                and header[156:157] == b'0' and not any(header[157:257]), 'unsupported_member')
        for field in (header[:100], header[345:500], header[124:136]):
            require(not any(field.partition(b'\0')[2]), 'ambiguous_field')
        require(re.fullmatch(rb'[0-7]+[ \x00]*', header[124:136]), 'invalid_size')
        member = tarfile.TarInfo.frombuf(header, 'utf-8', 'strict')
        require(member.name.startswith('package/'), 'wrong_root')
        name = member.name[len('package/'):]
        start = cursor + 512
        end = start + member.size
        cursor = end + (-member.size % 512)
        require(cursor <= len(raw) and not any(raw[end:cursor]), 'member_boundary')
        names.append(name)
        if name == 'package.json':
            require(manifest is None and member.size <= MAX_JSON, 'package_metadata')
            manifest = load_json(raw[start:end])
    require(len(raw) - cursor >= 1024 and not any(memoryview(raw)[cursor:]), 'tar_boundary')
    return inventory(names), manifest


def check(archive, policy):
    expected = load_json(read_regular(policy, MAX_JSON))
    require(set(expected) in ({'name', 'version', 'files'}, {'name', 'version', 'files', 'integrity'}),
            'policy_fields')
    approved = inventory(expected['files'])
    packed = read_regular(archive, MAX_PACK)
    integrity = 'sha512-' + base64.b64encode(hashlib.sha512(packed).digest()).decode('ascii')
    pinned = 'integrity' in expected
    if pinned:
        require(expected['integrity'] == integrity, 'pin_mismatch')
    actual, package = unpack_metadata(packed)
    scripts = package.get('scripts', {})
    require(isinstance(scripts, dict) and all(isinstance(value, str) for value in scripts.values()),
            'invalid_scripts')
    findings = {
        'identity_mismatch': any(package[key] != expected[key] for key in ('name', 'version')),
        'private_package': package.get('private', False) is not False,
        'unexpected_files': len(actual - approved),
        'missing_files': len(approved - actual),
        'install_hooks': len(HOOKS.intersection(scripts)),
        'binding_gyp': 'binding.gyp' in actual,
        'map_files': sum(name.lower().endswith('.map') for name in actual),
    }
    return {'status': 'findings' if any(findings.values()) else 'pass', 'files': len(actual),
            'integrity': integrity, 'pin_matched': pinned, 'findings': findings}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('archive', type=Path)
    parser.add_argument('policy', type=Path)
    args = parser.parse_args()
    try:
        report = check(args.archive, args.policy)
    except Invalid as error:
        report = {'status': 'rejected', 'reason': str(error)}
    except (OSError, ValueError, RecursionError, tarfile.TarError, zlib.error):
        report = {'status': 'rejected', 'reason': 'invalid_or_unreadable'}
    print(json.dumps(report, sort_keys=True))
    return {'pass': 0, 'findings': 1, 'rejected': 2}[report['status']]


if __name__ == '__main__':
    raise SystemExit(main())
