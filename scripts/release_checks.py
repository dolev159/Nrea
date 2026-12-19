"""Offline checks for verify-release.sh. Never execute release contents."""
import hashlib
import json
import math
import os
import re
import stat
import sys
from pathlib import Path


LINUX = 'nrea-linux-x86_64'
LINUX_ARM = 'nrea-linux-aarch64'
WINDOWS = 'nrea-windows-x86_64.exe'
MACOS = 'nrea-macos-x86_64'
MACOS_ARM = 'nrea-macos-aarch64'
BINARIES = (WINDOWS, LINUX, LINUX_ARM, MACOS, MACOS_ARM)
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


def finite_number(token):
    value = float(token)
    if not math.isfinite(value):
        raise ValueError('non-finite JSON number is not allowed')
    return value


def decode_json(text, label):
    try:
        return json.loads(text, object_pairs_hook=unique_object, parse_float=finite_number,
                          parse_constant=finite_number)
    except RecursionError as exc:
        raise ValueError(f'{label} nesting is too deep') from exc


def load_object(path):
    raw = read_policy_file(path, MAX_JSON, 'JSON')
    data = decode_json(raw.decode('utf-8'), 'JSON')
    if not isinstance(data, dict):
        raise ValueError('expected a JSON object')
    return data


def release_metadata(path, requested):
    data = load_object(path)
    tag = data.get('tag_name')
    if not isinstance(tag, str) or not re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]+)?', tag):
        raise ValueError('invalid release tag')
    if requested == 'latest':
        if data.get('prerelease') is not False:
            raise ValueError('latest requires an explicit non-prerelease response')
        stable_version(tag)
    elif requested != tag:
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


def stable_version(tag):
    component = r'(?:0|[1-9][0-9]{0,8})'
    if not re.fullmatch(rf'v{component}\.{component}\.{component}', tag):
        raise ValueError('signed releases require canonical stable vMAJOR.MINOR.PATCH tags')
    return tuple(map(int, tag[1:].split('.')))


def binary_digest(path, size):
    def open_asset(name, flags):
        return os.open(name, flags | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))

    before = path.lstat()
    if not regular_input(before) or before.st_size != size:
        raise ValueError(f'invalid file or size mismatch: {path.name}')

    def check_identity(info):
        if (not regular_input(info) or not os.path.samestat(before, info) or info.st_size != size
                or info.st_mtime_ns != before.st_mtime_ns):
            raise ValueError(f'asset changed during verification: {path.name}')

    hasher = hashlib.sha256()
    with open(path, 'rb', opener=open_asset) as stream:
        check_identity(os.fstat(stream.fileno()))
        remaining = size
        while remaining:
            chunk = stream.read(min(remaining, 1024 * 1024))
            if not chunk:
                raise ValueError(f'short read: {path.name}')
            hasher.update(chunk)
            remaining -= len(chunk)
        if stream.read(1):
            raise ValueError(f'file grew: {path.name}')
        check_identity(os.fstat(stream.fileno()))
        check_identity(path.lstat())
    return hasher.hexdigest()


def statement(tag, hashes):
    stable_version(tag)
    lines = ['nrea-release-v1', 'dolev159/Nrea', tag]
    lines.extend(f'{hashes[name]}  {name}' for name in sorted(BINARIES))
    return ('\n'.join(lines) + '\n').encode('ascii')


def publisher_statement(directory, tag):
    hashes = {}
    for name in BINARIES:
        path = directory / name
        size = path.stat().st_size
        if not 0 < size <= MAX_BINARY:
            raise ValueError(f'invalid binary size: {name}')
        hashes[name] = binary_digest(path, size)
    return statement(tag, hashes)


def regular_input(info):
    return stat.S_ISREG(info.st_mode) and not (
        getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def read_checked_input(path, before, limit, label):
    def check(info, phase):
        if (not regular_input(info) or not os.path.samestat(before, info)
                or info.st_size != before.st_size or info.st_mtime_ns != before.st_mtime_ns):
            raise ValueError(f'{label} changed {phase}')

    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    with os.fdopen(os.open(path, flags), 'rb') as stream:
        check(os.fstat(stream.fileno()), 'before open')
        raw = stream.read(limit + 1)
        check(os.fstat(stream.fileno()), 'during read')
        check(path.lstat(), 'during read')
        if len(raw) != min(before.st_size, limit + 1):
            raise ValueError(f'{label} changed during read')
    return raw


def read_policy_file(path, limit, label):
    path = Path(path)
    before = path.lstat()
    if not regular_input(before):
        raise ValueError(f'expected a regular {label}')
    if before.st_size > limit:
        raise ValueError(f'oversized {label}')
    raw = read_checked_input(path, before, limit, label)
    if len(raw) != before.st_size:
        raise ValueError(f'{label} changed during read')
    return raw


def authenticate(tag, hashes, public_key, signature, minimum):
    if stable_version(tag) < stable_version(minimum):
        raise ValueError('release below trusted minimum version')
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
    except ImportError as exc:
        raise ValueError('signed verification requires Python cryptography') from exc
    pem = read_policy_file(public_key, 4096, 'public key')
    key = load_pem_public_key(pem)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError('expected an Ed25519 public key')
    raw = read_policy_file(signature, 64, 'signature file')
    if len(raw) != 64:
        raise ValueError('invalid signature length')
    try:
        key.verify(raw, statement(tag, hashes))
    except InvalidSignature as exc:
        raise ValueError('release signature mismatch') from exc
    print(f'Authenticated {tag} with the pinned Ed25519 key (minimum {minimum})')


def verify_assets(directory, assets, pin):
    hashes = {}
    for name in ASSETS:
        path = directory / name
        size = assets[name]['size']
        hashes[name] = binary_digest(path, size)
        digest = assets[name].get('digest')
        if digest is not None and digest.lower() != 'sha256:' + hashes[name]:
            raise ValueError(f'API digest mismatch: {name}')
    verify_sidecars(directory, hashes)
    if pin and pin.lower() != hashes[LINUX]:
        raise ValueError('trusted Linux SHA-256 pin mismatch')
    return hashes


def verify_sidecars(directory, hashes):
    for name in BINARIES:
        sidecar = name + '.sha256'
        line = read_policy_file(directory / sidecar, 256, 'checksum')
        if hashlib.sha256(line).hexdigest() != hashes[sidecar]:
            raise ValueError(f'changed checksum: {name}')
        match = re.fullmatch(rb'([a-fA-F0-9]{64})  ' + re.escape(name.encode()) + rb'(?:\r?\n)?', line)
        if not match or match[1].decode().lower() != hashes[name]:
            raise ValueError(f'invalid or mismatched checksum: {name}')


def display(assets, hashes):
    print('Asset                          Bytes  SHA-256')
    for name in ASSETS:
        print(f"{name:30} {assets[name]['size']:8}  MATCH  {hashes[name]}")


def verify_fixture_findings(findings, summary):
    counts = dict(critical=0, high=0, medium=0, low=0, info=0, total=len(findings))
    required = {('NREA-MAP-001', 'app.js.map'), ('NREA-SRC-001', 'src/main.c'),
                ('NREA-CFG-001', 'config/settings.Development.json')}
    for finding in findings:
        if not isinstance(finding, dict) or not all(
                isinstance(finding.get(field), str) and finding[field].strip() for field in ('rule_id', 'path')):
            raise ValueError('invalid fixture finding')
        if finding.get('severity') not in ('high', 'medium', 'low', 'info'):
            raise ValueError('unexpected severity for a successful fixture scan')
        counts[finding['severity']] += 1
        if finding['severity'] == 'high':
            required.discard((finding['rule_id'], finding['path']))
    if required:
        raise ValueError('missing expected high-severity fixture detections')
    if not isinstance(summary, dict) or any(
            type(summary.get(field)) is not int or summary[field] != count
            for field, count in counts.items()):
        raise ValueError('fixture summary does not match findings')


def verify_report(path, version, excluded_paths):
    report = load_object(path)
    tool = report.get('tool')
    if not isinstance(tool, dict) or tool.get('name') != 'nrea' or tool.get('version') != version:
        raise ValueError('unexpected tool identity or version')
    if excluded_paths:
        if report.get('schema_version') != '1.0':
            raise ValueError('unexpected scan schema')
        coverage = report.get('completeness')
        if not isinstance(coverage, dict) or coverage.get('complete') is not True or coverage.get('skipped') != []:
            raise ValueError('expected a complete fixture scan with no skipped items')
        count = report.get('files_scanned')
        findings = report.get('findings')
        if type(count) is not int or count < 11 or not isinstance(findings, list) or not findings:
            raise ValueError('expected at least 11 files and findings on the generic fixture')
        verify_fixture_findings(findings, report.get('summary'))
        serialized = json.dumps(report, ensure_ascii=False)
        if any(json.dumps(root, ensure_ascii=False)[1:-1] in serialized for root in excluded_paths):
            raise ValueError('local path in scan report')
        print(f'Scan: {count} files, {len(findings)} findings')
    else:
        if report.get('schema_version') != '1.0':
            raise ValueError('unexpected doctor schema')
        if report.get('os') != 'linux' or report.get('arch') not in ('x86_64', 'aarch64'):
            raise ValueError('expected a Linux x86_64 or aarch64 doctor report')


def main(mode, filename, version, *options):
    if mode == 'statement':
        sys.stdout.buffer.write(publisher_statement(Path(filename), version))
        return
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
        directory, pin, *policy = options
        hashes = verify_assets(Path(directory), assets, pin)
        if policy:
            if len(policy) != 3:
                raise ValueError('incomplete signed release policy')
            authenticate(tag, hashes, *policy)
        display(assets, hashes)
    else:
        raise ValueError('unknown release check')


if __name__ == '__main__':
    try:
        main(*sys.argv[1:])
    except (OSError, ValueError, RecursionError) as exc:
        sys.exit(f'Release check failed: {exc}')
