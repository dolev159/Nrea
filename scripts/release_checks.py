"""Offline checks for verify-release.sh. Never execute release contents."""
import hashlib
import json
import re
import sys
from pathlib import Path


LINUX = 'nrea-linux-x86_64'
BINARIES = ('nrea-windows-x86_64.exe', LINUX, 'nrea-macos-x86_64')
ASSETS = tuple(name + suffix for name in BINARIES for suffix in ('', '.sha256'))
MAX_JSON = 4 * 1024 * 1024
MAX_BINARY = 128 * 1024 * 1024


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON key')
        result[key] = value
    return result


def load_object(path):
    with path.open('rb') as stream:
        raw = stream.read(MAX_JSON + 1)
    if len(raw) > MAX_JSON:
        raise ValueError('JSON exceeds size limit')
    data = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_object)
    if not isinstance(data, dict):
        raise ValueError('expected a JSON object')
    return data


def release_metadata(path, requested):
    data = load_object(path)
    tag = data.get('tag_name')
    if not isinstance(tag, str) or not re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]+)?', tag):
        raise ValueError('invalid release tag')
    if requested != 'latest' and requested != tag:
        raise ValueError('release tag mismatch')
    if data.get('draft') is not False or not isinstance(data.get('assets'), list):
        raise ValueError('expected a non-draft release with assets')
    assets = {}
    for item in data['assets']:
        if not isinstance(item, dict) or not isinstance(item.get('name'), str):
            raise ValueError('invalid asset entry')
        name = item['name']
        if name not in ASSETS:
            continue
        if name in assets:
            raise ValueError(f'duplicate asset: {name}')
        limit = 256 if name.endswith('.sha256') else MAX_BINARY
        size = item.get('size')
        if type(size) is not int or not 0 < size <= limit:
            raise ValueError(f'invalid asset size: {name}')
        digest = item.get('digest')
        if digest is not None and not (isinstance(digest, str) and re.fullmatch(r'sha256:[0-9a-fA-F]{64}', digest)):
            raise ValueError(f'invalid API digest: {name}')
        assets[name] = item
    for name in ASSETS:
        if name not in assets:
            raise ValueError(f'missing asset: {name}')
    return tag, assets, len(data['assets']) - len(assets)


def verify_assets(directory, assets, pin):
    hashes = {}
    for name in ASSETS:
        path = directory / name
        size = assets[name]['size']
        if path.stat().st_size != size:
            raise ValueError(f'size mismatch: {name}')
        hasher = hashlib.sha256()
        with path.open('rb') as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b''):
                hasher.update(chunk)
        hashes[name] = hasher.hexdigest()
        digest = assets[name].get('digest')
        if digest is not None and digest.lower() != 'sha256:' + hashes[name]:
            raise ValueError(f'API digest mismatch: {name}')
    for name in BINARIES:
        line = (directory / (name + '.sha256')).read_bytes()
        match = re.fullmatch(rb'([a-fA-F0-9]{64})  ' + re.escape(name.encode()) + rb'(?:\r?\n)?', line)
        if not match or match[1].decode().lower() != hashes[name]:
            raise ValueError(f'invalid or mismatched checksum: {name}')
    if pin and pin.lower() != hashes[LINUX]:
        raise ValueError('trusted Linux SHA-256 pin mismatch')
    print('Asset                          Bytes  SHA-256')
    for name in ASSETS:
        print(f"{name:30} {assets[name]['size']:8}  MATCH  {hashes[name]}")


def verify_report(path, version, excluded_paths):
    report = load_object(path)
    tool = report.get('tool')
    if not isinstance(tool, dict) or tool.get('name') != 'nrea' or tool.get('version') != version:
        raise ValueError('unexpected tool identity or version')
    if excluded_paths:
        if report.get('schema_version') != '1.0':
            raise ValueError('unexpected scan schema')
        count = report.get('files_scanned')
        findings = report.get('findings')
        if type(count) is not int or count < 1 or not isinstance(findings, list) or not findings:
            raise ValueError('expected files and findings on the generic fixture')
        if any(root in json.dumps(report, ensure_ascii=False) for root in excluded_paths):
            raise ValueError('local path in scan report')
        print(f'Scan: {count} files, {len(findings)} findings')


def main(mode, filename, version, *options):
    if mode == 'smoke':
        verify_report(Path(filename), version, options)
        return
    tag, assets, extras = release_metadata(Path(filename), version)
    if mode == 'plan':
        if extras:
            print(f'WARNING: ignoring {extras} unexpected asset(s)', file=sys.stderr)
        print(tag)
        for name in ASSETS:
            print(name, assets[name]['size'])
    elif mode == 'verify':
        directory, pin = options
        verify_assets(Path(directory), assets, pin)
    else:
        raise ValueError('unknown release check')


if __name__ == '__main__':
    try:
        main(*sys.argv[1:])
    except (OSError, ValueError, RecursionError) as exc:
        sys.exit(f'Release check failed: {exc}')
