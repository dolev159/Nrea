"""Offline signed release metadata primitive (nrea-release-metadata-v1).

Signs and verifies a small JSON document binding repository, stable release
tag, signer key ID, validity window and per-asset size/SHA-256. The Ed25519
signature is embedded as lowercase hex. This script never uses the network,
never executes assets. The release workflow has an optional owner-key-gated signing step
(scripts/release_workflow_sign.py); without owner secrets releases remain unsigned.
"""
import argparse
import codecs
import hashlib
import json
import os
import re
import stat
import sys
from datetime import datetime, timezone
from functools import partial
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_checks as release


SCHEMA = 'nrea-release-metadata-v1'
REPO = 'dolev159/Nrea'
DOMAIN = b'nrea-release-metadata-v1\n'
MAX_METADATA = release.MAX_JSON
REVOCATION_SCHEMA = 'nrea-revocation-list-v1'
REVOCATION_SCHEMA_V2 = 'nrea-revocation-list-v2'
REVOCATION_DOMAIN = b'nrea-revocation-list-v2\n'
FLOOR_SCHEMA = 'nrea-metadata-floor-v1'
MAX_REVOCATION = 1024 * 1024
MAX_FLOOR = 4096
MAX_ASSET = release.MAX_BINARY
MAX_ASSETS = 64
MAX_KEY_FILE = 16 * 1024

KEY_ID_RE = re.compile(r'^[0-9a-f]{16}$')
SHA256_RE = re.compile(r'^[0-9a-f]{64}$')
SIGNATURE_RE = re.compile(r'^[0-9a-f]{128}$')
UTC_RE = re.compile(r'^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$')
ASSET_NAME_RE = re.compile(
    r'^(?!.*\.$)'
    r'(?!(?:[Cc][Oo][Nn]|[Pp][Rr][Nn]|[Aa][Uu][Xx]|[Nn][Uu][Ll]|'
    r'[Cc][Oo][Mm][1-9]|[Ll][Pp][Tt][1-9])(?:\.|$))'
    r'[A-Za-z0-9][A-Za-z0-9._-]{0,254}$'
)
RESERVED_NAMES = frozenset(
    ['CON', 'PRN', 'AUX', 'NUL']
    + [f'COM{index}' for index in range(1, 10)]
    + [f'LPT{index}' for index in range(1, 10)]
)

METADATA_KEYS = frozenset(
    ['schema', 'repo', 'tag', 'version', 'key_id', 'issued_utc', 'expires_utc', 'assets', 'signature']
)
REQUIRED_METADATA_KEYS = METADATA_KEYS - {'expires_utc'}
PRIVATE_KEY_SCHEMA = 'nrea-ed25519-private-key-v1'
PUBLIC_KEY_SCHEMA = 'nrea-ed25519-public-key-v1'
KEYRING_SCHEMA = 'nrea-release-keyring-v1'
MAX_KEYRING = 64 * 1024
MAX_KEYRING_KEYS = 32


def is_reparse(info):
    flag = getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0)
    return bool(getattr(info, 'st_file_attributes', 0) & flag)


def regular_file_info(path, label='file'):
    info = path.lstat()
    if is_reparse(info) or not stat.S_ISREG(info.st_mode):
        raise ValueError(f'expected a regular {label}: {path.name}')
    return info


def real_directory(path, label='directory'):
    info = path.lstat()
    if is_reparse(info) or not stat.S_ISDIR(info.st_mode):
        raise ValueError(f'expected a real {label}: {path.name}')
    return info


def parse_utc(value, label='timestamp'):
    if not isinstance(value, str) or not UTC_RE.fullmatch(value):
        raise ValueError(f'invalid {label}: expected YYYY-MM-DDTHH:MM:SSZ')
    try:
        parsed = datetime.strptime(value, '%Y-%m-%dT%H:%M:%SZ')
    except ValueError as exc:
        raise ValueError(f'invalid {label}: not a calendar date/time') from exc
    return parsed.replace(tzinfo=timezone.utc)


def format_utc(value):
    return value.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _reject_constant(token):
    raise ValueError(f'non-finite JSON number is not allowed: {token}')


def decode_json_object(raw, max_bytes, label='JSON'):
    if len(raw) > max_bytes:
        raise ValueError(f'{label} exceeds size limit ({max_bytes} bytes)')
    for bom in (codecs.BOM_UTF8, codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE,
                codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE):
        if raw.startswith(bom):
            raise ValueError(f'{label} UTF BOM is not allowed')
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise ValueError(f'{label} is not valid UTF-8') from exc
    if text.startswith('\ufeff'):
        raise ValueError(f'{label} UTF BOM is not allowed')
    try:
        data = json.loads(text, object_pairs_hook=release.unique_object, parse_constant=_reject_constant)
    except RecursionError as exc:
        raise ValueError(f'{label} nesting is too deep') from exc
    if not isinstance(data, dict):
        raise ValueError(f'{label} must be a JSON object')
    return data


def read_json_bytes(path, max_bytes, label):
    path = Path(path)
    before = regular_file_info(path, label)
    raw = read_checked_input(path, before, max_bytes, label)
    if len(raw) > max_bytes:
        raise ValueError(f'{label} exceeds size limit ({max_bytes} bytes)')
    return raw


def load_json_object(path, max_bytes=MAX_METADATA, label='JSON'):
    return decode_json_object(read_json_bytes(path, max_bytes, label), max_bytes, label)


def validate_asset_name(name):
    if not isinstance(name, str) or not ASSET_NAME_RE.fullmatch(name):
        raise ValueError(f'unsafe or invalid asset name: {name!r}')
    if name.split('.', 1)[0].upper() in RESERVED_NAMES:
        raise ValueError(f'unsafe or invalid asset name: {name!r}')
    return name


def key_id_for(public_key):
    try:
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    except ImportError as exc:
        raise ValueError('release metadata verification requires Python cryptography') from exc
    raw = public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


def read_checked_input(path, before, limit, label):
    def open_input(name, flags):
        return os.open(name, flags | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))

    with open(path, 'rb', opener=open_input) as stream:
        opened = os.fstat(stream.fileno())
        if is_reparse(opened) or not stat.S_ISREG(opened.st_mode) or not os.path.samestat(before, opened):
            raise ValueError(f'{label} changed before open')
        return stream.read(limit + 1)


def read_key_bytes(path):
    path = Path(path)
    info = regular_file_info(path, 'key file')
    raw = read_checked_input(path, info, MAX_KEY_FILE, 'key file')
    if len(raw) > MAX_KEY_FILE:
        raise ValueError(f'key file exceeds size limit ({MAX_KEY_FILE} bytes)')
    if not raw:
        raise ValueError('empty key file')
    return raw


def load_public_key(path):
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
    except ImportError as exc:
        raise ValueError('release metadata verification requires Python cryptography') from exc

    raw = read_key_bytes(path)
    declared_key_id = None
    if raw.lstrip().startswith(b'-----BEGIN'):
        try:
            key = load_pem_public_key(raw)
        except Exception as exc:  # noqa: BLE001 - fail closed on any parse error
            raise ValueError('invalid Ed25519 public key PEM') from exc
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError('expected an Ed25519 public key')
    else:
        data = decode_json_object(raw, MAX_KEY_FILE, 'public key JSON')
        expected = {'schema', 'algorithm', 'key_id', 'public_key'}
        if set(data) != expected:
            raise ValueError('public key JSON must contain exactly schema, algorithm, key_id and public_key')
        if data['schema'] != PUBLIC_KEY_SCHEMA or data['algorithm'] != 'ed25519':
            raise ValueError('unsupported public key JSON schema or algorithm')
        if not isinstance(data['key_id'], str) or not KEY_ID_RE.fullmatch(data['key_id']):
            raise ValueError('invalid public key key_id')
        if not isinstance(data['public_key'], str) or not SHA256_RE.fullmatch(data['public_key']):
            raise ValueError('invalid raw Ed25519 public key encoding')
        try:
            key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(data['public_key']))
        except Exception as exc:  # noqa: BLE001 - fail closed on invalid key bytes
            raise ValueError('invalid Ed25519 public key bytes') from exc
        declared_key_id = data['key_id']
    fingerprint = key_id_for(key)
    if declared_key_id is not None and declared_key_id != fingerprint:
        raise ValueError('public key key_id mismatch')
    return key, fingerprint


def load_keyring(path):
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:
        raise ValueError('release metadata verification requires Python cryptography') from exc
    data = load_json_object(path, MAX_KEYRING, 'keyring JSON')
    if set(data) != {'schema', 'keys'}:
        raise ValueError('keyring JSON must contain exactly schema and keys')
    if data['schema'] != KEYRING_SCHEMA:
        raise ValueError('unsupported keyring schema')
    entries = data['keys']
    if not isinstance(entries, list) or not entries:
        raise ValueError('keyring keys must be a non-empty array')
    if len(entries) > MAX_KEYRING_KEYS:
        raise ValueError(f'keyring has too many keys (maximum {MAX_KEYRING_KEYS})')
    keys = {}
    previous = None
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {'key_id', 'public_key'}:
            raise ValueError('keyring entry must contain exactly key_id and public_key')
        key_id = entry['key_id']
        raw_hex = entry['public_key']
        if not isinstance(key_id, str) or not KEY_ID_RE.fullmatch(key_id):
            raise ValueError('invalid keyring key_id')
        if not isinstance(raw_hex, str) or not SHA256_RE.fullmatch(raw_hex):
            raise ValueError('invalid keyring public_key encoding')
        if previous is not None and key_id <= previous:
            raise ValueError('keyring keys must be strictly sorted by key_id without duplicates')
        previous = key_id
        try:
            key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(raw_hex))
        except Exception as exc:  # noqa: BLE001 - fail closed on invalid key bytes
            raise ValueError('invalid keyring Ed25519 public key bytes') from exc
        if key_id_for(key) != key_id:
            raise ValueError('keyring key_id mismatch')
        keys[key_id] = key
    return keys


def load_private_key(path):
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
    except ImportError as exc:
        raise ValueError('release metadata signing requires Python cryptography') from exc

    raw = read_key_bytes(path)
    if raw.lstrip().startswith(b'-----BEGIN'):
        try:
            key = load_pem_private_key(raw, password=None)
        except TypeError as exc:
            raise ValueError('encrypted or unsupported private key is not accepted') from exc
        except Exception as exc:  # noqa: BLE001 - fail closed on any parse error
            raise ValueError('invalid Ed25519 private key PEM') from exc
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError('expected an Ed25519 private key')
        return key

    data = decode_json_object(raw, MAX_KEY_FILE, 'private key JSON')
    expected = {'schema', 'algorithm', 'key_id', 'private_key', 'public_key'}
    if set(data) != expected:
        raise ValueError('private key JSON must contain exactly schema, algorithm, key_id, private_key and public_key')
    if data['schema'] != PRIVATE_KEY_SCHEMA or data['algorithm'] != 'ed25519':
        raise ValueError('unsupported private key JSON schema or algorithm')
    if not isinstance(data['key_id'], str) or not KEY_ID_RE.fullmatch(data['key_id']):
        raise ValueError('invalid private key key_id')
    if not isinstance(data['private_key'], str) or not SHA256_RE.fullmatch(data['private_key']):
        raise ValueError('invalid raw Ed25519 private key encoding')
    if not isinstance(data['public_key'], str) or not SHA256_RE.fullmatch(data['public_key']):
        raise ValueError('invalid raw Ed25519 public key encoding')
    try:
        key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(data['private_key']))
    except Exception as exc:  # noqa: BLE001 - fail closed on invalid key bytes
        raise ValueError('invalid Ed25519 private key bytes') from exc
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    derived_public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    if derived_public.hex() != data['public_key']:
        raise ValueError('private key public_key mismatch')
    if key_id_for(key.public_key()) != data['key_id']:
        raise ValueError('private key key_id mismatch')
    return key


def scan_assets(directory):
    directory = Path(directory)
    real_directory(directory, 'assets directory')
    entries = []
    for entry in directory.iterdir():
        validate_asset_name(entry.name)
        info = entry.lstat()
        if is_reparse(info) or not stat.S_ISREG(info.st_mode):
            raise ValueError(f'unsafe asset entry: {entry.name}')
        size = info.st_size
        if not 0 < size <= MAX_ASSET:
            raise ValueError(f'invalid asset size: {entry.name}')
        entries.append((entry.name, entry, size))
        if len(entries) > MAX_ASSETS:
            raise ValueError(f'too many assets (maximum {MAX_ASSETS})')
    if not entries:
        raise ValueError('assets directory contains no assets')
    entries.sort(key=lambda item: item[0])
    assets = []
    for name, path, size in entries:
        try:
            digest = release.binary_digest(path, size)
        except ValueError as exc:
            raise ValueError(f'invalid asset {name}: {exc}') from exc
        assets.append({'name': name, 'size': size, 'sha256': digest})
    return assets


def unsigned_payload(data):
    payload = {
        'schema': data['schema'],
        'repo': data['repo'],
        'tag': data['tag'],
        'version': data['version'],
        'key_id': data['key_id'],
        'issued_utc': data['issued_utc'],
    }
    if 'expires_utc' in data:
        payload['expires_utc'] = data['expires_utc']
    payload['assets'] = [
        {'name': item['name'], 'size': item['size'], 'sha256': item['sha256']}
        for item in data['assets']
    ]
    return payload


def canonical_bytes(data):
    payload = unsigned_payload(data)
    body = json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')
    return DOMAIN + body


def validate_metadata(data):
    if not isinstance(data, dict):
        raise ValueError('expected a metadata JSON object')
    if any(key not in METADATA_KEYS for key in data):
        raise ValueError('unexpected metadata field(s)')
    missing = sorted(REQUIRED_METADATA_KEYS - set(data))
    if missing:
        raise ValueError(f'missing metadata field(s): {", ".join(missing)}')
    if data['schema'] != SCHEMA:
        raise ValueError('unsupported metadata schema')
    if data['repo'] != REPO:
        raise ValueError('unexpected repository')
    tag = data['tag']
    if not isinstance(tag, str):
        raise ValueError('invalid release tag')
    try:
        release.stable_version(tag)
    except ValueError as exc:
        raise ValueError(f'invalid release tag: {tag!r}') from exc
    if not isinstance(data['version'], str) or data['version'] != tag[1:]:
        raise ValueError('metadata version does not match tag')
    if not isinstance(data['key_id'], str) or not KEY_ID_RE.fullmatch(data['key_id']):
        raise ValueError('invalid key_id')
    issued = parse_utc(data['issued_utc'], 'issued_utc')
    if 'expires_utc' in data:
        expires = parse_utc(data['expires_utc'], 'expires_utc')
        if expires <= issued:
            raise ValueError('expires_utc must be later than issued_utc')
    assets = data['assets']
    if not isinstance(assets, list) or not 1 <= len(assets) <= MAX_ASSETS:
        raise ValueError(f'assets must be a list of 1..{MAX_ASSETS} entries')
    previous = None
    for item in assets:
        if not isinstance(item, dict):
            raise ValueError('invalid asset entry')
        if set(item) != {'name', 'size', 'sha256'}:
            raise ValueError('asset entry must contain exactly name, size and sha256')
        name = validate_asset_name(item['name'])
        if previous is not None and name <= previous:
            raise ValueError('assets must be sorted by name without duplicates')
        previous = name
        size = item['size']
        if type(size) is not int or not 0 < size <= MAX_ASSET:
            raise ValueError(f'invalid asset size: {name}')
        digest = item['sha256']
        if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest):
            raise ValueError(f'invalid asset sha256: {name}')
    if not isinstance(data['signature'], str) or not SIGNATURE_RE.fullmatch(data['signature']):
        raise ValueError('invalid Ed25519 signature encoding')
    return data


def build_metadata(assets, tag, private_key, issued_utc=None, expires_utc=None):
    try:
        release.stable_version(tag)
    except ValueError as exc:
        raise ValueError('invalid release tag: expected canonical stable vMAJOR.MINOR.PATCH') from exc
    issued = format_utc(datetime.now(timezone.utc)) if issued_utc is None else issued_utc
    issued_dt = parse_utc(issued, 'issued_utc')
    metadata = {
        'schema': SCHEMA,
        'repo': REPO,
        'tag': tag,
        'version': tag[1:],
        'key_id': key_id_for(private_key.public_key()),
        'issued_utc': issued,
        'assets': [dict(item) for item in assets],
    }
    if expires_utc is not None:
        expires_dt = parse_utc(expires_utc, 'expires_utc')
        if expires_dt <= issued_dt:
            raise ValueError('expires_utc must be later than issued_utc')
        metadata['expires_utc'] = expires_utc
    metadata['signature'] = private_key.sign(canonical_bytes(metadata)).hex()
    validate_metadata(metadata)
    return metadata


def serialize_metadata(metadata):
    return (json.dumps(metadata, sort_keys=True, indent=2, ensure_ascii=True) + '\n').encode('ascii')


def _verify_signature(public_key, data):
    from cryptography.exceptions import InvalidSignature
    try:
        public_key.verify(bytes.fromhex(data['signature']), canonical_bytes(data))
    except InvalidSignature as exc:
        raise ValueError('release metadata signature mismatch') from exc


def compare_assets(expected, actual):
    expected_map = {item['name']: item for item in expected}
    actual_map = {item['name']: item for item in actual}
    missing = sorted(set(expected_map) - set(actual_map))
    if missing:
        raise ValueError(f'missing asset: {missing[0]}')
    extra = sorted(set(actual_map) - set(expected_map))
    if extra:
        raise ValueError(f'extra asset: {extra[0]}')
    for name in sorted(expected_map):
        want = expected_map[name]
        got = actual_map[name]
        if got['size'] != want['size']:
            raise ValueError(f'asset size mismatch: {name}')
        if got['sha256'] != want['sha256']:
            raise ValueError(f'asset sha256 mismatch: {name}')


def validate_revocation_entries(data, *, require_sorted=False):
    key_ids = data.get('revoked_key_ids', [])
    tags = data.get('revoked_tags', [])
    if not isinstance(key_ids, list) or not isinstance(tags, list):
        raise ValueError('revocation list entries must be arrays')
    if len(key_ids) > 10000 or len(tags) > 10000:
        raise ValueError('revocation list exceeds entry limit')
    checked_ids = set()
    for value in key_ids:
        if not isinstance(value, str) or len(value) != 16 or any(c not in '0123456789abcdef' for c in value):
            raise ValueError('invalid revoked key_id')
        if value in checked_ids:
            raise ValueError('duplicate revoked key_id')
        checked_ids.add(value)
    checked_tags = set()
    for value in tags:
        if not isinstance(value, str):
            raise ValueError('invalid revoked tag')
        release.stable_version(value)
        if value in checked_tags:
            raise ValueError('duplicate revoked tag')
        checked_tags.add(value)
    if require_sorted:
        if key_ids != sorted(key_ids):
            raise ValueError('revoked_key_ids must be sorted ascending')
        if tags != sorted(tags):
            raise ValueError('revoked_tags must be sorted ascending')
    return checked_ids, checked_tags


def canonical_revocation_bytes(data):
    payload = {
        'schema': data['schema'],
        'repo': data['repo'],
        'key_id': data['key_id'],
        'issued_utc': data['issued_utc'],
        'revoked_key_ids': data['revoked_key_ids'],
        'revoked_tags': data['revoked_tags'],
    }
    if 'expires_utc' in data:
        payload['expires_utc'] = data['expires_utc']
    body = json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')
    return REVOCATION_DOMAIN + body


def load_revocation_list(path, public_key_path=None, now=None, keyring_path=None):
    data = load_json_object(path, MAX_REVOCATION, 'revocation list')
    return validate_revocation_document(data, public_key_path, now, keyring_path)


def validate_revocation_document(data, public_key_path=None, now=None, keyring_path=None):
    if not isinstance(data, dict):
        raise ValueError('revocation list must be a JSON object')
    schema = data.get('schema')
    if schema == REVOCATION_SCHEMA:
        if public_key_path is not None or keyring_path is not None:
            raise ValueError('unsigned revocation list v1 cannot satisfy a revocation trust requirement; use nrea-revocation-list-v2')
        allowed = {'schema', 'revoked_key_ids', 'revoked_tags'}
        if any(key not in allowed for key in data):
            raise ValueError('revocation list has unknown field(s)')
        checked_ids, checked_tags = validate_revocation_entries(data)
        return {'revoked_key_ids': checked_ids, 'revoked_tags': checked_tags,
                'signed': False, 'key_id': None, 'issued_utc': None, 'expires_utc': None}
    if schema != REVOCATION_SCHEMA_V2:
        raise ValueError('unsupported revocation list schema')
    allowed = {'schema', 'repo', 'key_id', 'issued_utc', 'expires_utc',
               'revoked_key_ids', 'revoked_tags', 'signature'}
    required = allowed - {'expires_utc'}
    if any(key not in allowed for key in data):
        raise ValueError('revocation list has unknown field(s)')
    missing = sorted(required - set(data))
    if missing:
        raise ValueError('revocation list is missing field(s): ' + ', '.join(missing))
    if data['repo'] != REPO:
        raise ValueError('unexpected repository')
    if not isinstance(data['key_id'], str) or not KEY_ID_RE.fullmatch(data['key_id']):
        raise ValueError('invalid revocation key_id')
    issued_dt = parse_utc(data['issued_utc'], 'revocation issued_utc')
    expires_dt = None
    if 'expires_utc' in data:
        expires_dt = parse_utc(data['expires_utc'], 'revocation expires_utc')
        if expires_dt <= issued_dt:
            raise ValueError('revocation expires_utc must be later than issued_utc')
    if not isinstance(data['signature'], str) or not SIGNATURE_RE.fullmatch(data['signature']):
        raise ValueError('invalid revocation list signature encoding')
    checked_ids, checked_tags = validate_revocation_entries(data, require_sorted=True)
    if public_key_path is not None and keyring_path is not None:
        raise ValueError('use either a revocation public key or a keyring, not both')
    if public_key_path is None and keyring_path is None:
        raise ValueError('signed revocation list requires a trusted revocation public key or keyring')
    if keyring_path is not None:
        keys = load_keyring(keyring_path)
        public_key = keys.get(data['key_id'])
        if public_key is None:
            raise ValueError('revocation list key_id is not trusted by the keyring')
    else:
        public_key, fingerprint = load_public_key(public_key_path)
        if data['key_id'] != fingerprint:
            raise ValueError('revocation list key_id does not match the trusted public key')
    now_dt = parse_utc(now, 'now') if now is not None else datetime.now(timezone.utc).replace(microsecond=0)
    if now_dt < issued_dt:
        raise ValueError('revocation list is not yet valid (issued_utc is in the future)')
    if expires_dt is not None and now_dt >= expires_dt:
        raise ValueError('revocation list has expired')
    from cryptography.exceptions import InvalidSignature
    try:
        public_key.verify(bytes.fromhex(data['signature']), canonical_revocation_bytes(data))
    except InvalidSignature as exc:
        raise ValueError('revocation list signature mismatch') from exc
    return {'revoked_key_ids': checked_ids, 'revoked_tags': checked_tags,
            'signed': True, 'key_id': data['key_id'], 'issued_utc': data['issued_utc'],
            'expires_utc': data.get('expires_utc')}


def build_signed_revocation_list(revoked_key_ids, revoked_tags, private_key,
                                 issued_utc=None, expires_utc=None):
    key_ids = sorted(set(revoked_key_ids))
    tags = sorted(set(revoked_tags))
    validate_revocation_entries({'revoked_key_ids': key_ids, 'revoked_tags': tags}, require_sorted=True)
    issued = format_utc(datetime.now(timezone.utc)) if issued_utc is None else issued_utc
    issued_dt = parse_utc(issued, 'revocation issued_utc')
    data = {
        'schema': REVOCATION_SCHEMA_V2,
        'repo': REPO,
        'key_id': key_id_for(private_key.public_key()),
        'issued_utc': issued,
        'revoked_key_ids': key_ids,
        'revoked_tags': tags,
    }
    if expires_utc is not None:
        expires_dt = parse_utc(expires_utc, 'revocation expires_utc')
        if expires_dt <= issued_dt:
            raise ValueError('revocation expires_utc must be later than issued_utc')
        data['expires_utc'] = expires_utc
    data['signature'] = private_key.sign(canonical_revocation_bytes(data)).hex()
    return data


def check_metadata_floor(floor_path, data, require_exists=True):
    floor_path = Path(floor_path)
    try:
        info = floor_path.lstat()
    except FileNotFoundError as exc:
        if require_exists:
            raise ValueError('freshness floor file is missing') from exc
        return None
    if is_reparse(info) or not stat.S_ISREG(info.st_mode):
        raise ValueError('freshness floor must be a regular file')
    raw = read_checked_input(floor_path, info, MAX_FLOOR, 'freshness floor')
    floor = decode_json_object(raw, MAX_FLOOR, 'freshness floor')
    allowed = {'schema', 'repo', 'tag', 'issued_utc', 'key_id'}
    if set(floor) != allowed:
        raise ValueError('freshness floor must contain exactly schema, repo, tag, issued_utc and key_id')
    if floor['schema'] != FLOOR_SCHEMA:
        raise ValueError('unsupported freshness floor schema')
    if floor['repo'] != REPO:
        raise ValueError('unexpected freshness floor repository')
    if not isinstance(floor['tag'], str):
        raise ValueError('invalid freshness floor tag')
    try:
        release.stable_version(floor['tag'])
    except ValueError as exc:
        raise ValueError('invalid freshness floor tag') from exc
    floor_issued = parse_utc(floor['issued_utc'], 'freshness floor issued_utc')
    if not isinstance(floor['key_id'], str) or not KEY_ID_RE.fullmatch(floor['key_id']):
        raise ValueError('invalid freshness floor key_id')
    data_issued = parse_utc(data['issued_utc'], 'issued_utc')
    if release.stable_version(data['tag']) < release.stable_version(floor['tag']):
        raise ValueError('metadata tag is below the persisted freshness floor')
    if data_issued < floor_issued:
        raise ValueError('metadata issued_utc is older than the persisted freshness floor')
    if data['tag'] == floor['tag'] and data['issued_utc'] == floor['issued_utc'] and data['key_id'] != floor['key_id']:
        raise ValueError('metadata key_id differs from the persisted freshness floor')
    return floor


def record_metadata_floor(floor_path, data):
    floor_path = Path(floor_path)
    real_directory(floor_path.parent, 'freshness floor directory')
    lock = floor_path.with_name(f'.{floor_path.name}.update-lock')
    try:
        lock.mkdir(mode=0o700)
    except FileExistsError as exc:
        raise ValueError('freshness floor writer lock exists; check active writers and persisted state') from exc
    try:
        check_metadata_floor(floor_path, data, require_exists=False)
        return _publish_floor(floor_path, data)
    finally:
        lock.rmdir()


def _publish_floor(floor_path, data):
    parent = floor_path.parent
    try:
        existing = floor_path.lstat()
    except FileNotFoundError:
        existing = None
    if existing is not None and (is_reparse(existing) or not stat.S_ISREG(existing.st_mode)):
        raise ValueError('freshness floor must be a regular file')
    floor = {
        'schema': FLOOR_SCHEMA,
        'repo': REPO,
        'tag': data['tag'],
        'issued_utc': data['issued_utc'],
        'key_id': data['key_id'],
    }
    payload = (json.dumps(floor, sort_keys=True, indent=2, ensure_ascii=True) + '\n').encode('ascii')
    temp = parent / f'.{floor_path.name}.tmp-{os.getpid()}-{os.urandom(8).hex()}'
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0)
    fd = os.open(temp, flags, 0o600)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, floor_path)
    except BaseException:
        try:
            temp.unlink()
        except OSError:
            pass
        raise
    return floor


def verify_metadata_file(metadata_path, assets_dir, public_key_path, now=None, min_tag=None, revocation_list=None, revocation_public_key=None, floor_file=None, floor_require_exists=True, require_tag=None, keyring_path=None, revocation_keyring_path=None):
    document, _ = verify_metadata_snapshot(
        metadata_path, assets_dir, public_key_path, now=now, min_tag=min_tag,
        revocation_list=revocation_list, revocation_public_key=revocation_public_key,
        floor_file=floor_file, floor_require_exists=floor_require_exists, require_tag=require_tag,
        keyring_path=keyring_path, revocation_keyring_path=revocation_keyring_path)
    return document


def verify_metadata_snapshot(metadata_path, assets_dir, public_key_path, *, now=None, min_tag=None,
                             revocation_list=None, revocation_public_key=None, floor_file=None,
                             floor_require_exists=True, require_tag=None, keyring_path=None,
                             revocation_keyring_path=None):
    """Return the verified document and the digest of the exact bytes decoded."""
    if revocation_public_key is not None and revocation_list is None:
        raise ValueError('revocation public key requires a revocation list')
    if revocation_keyring_path is not None and revocation_list is None:
        raise ValueError('revocation keyring requires a revocation list')
    if revocation_public_key is not None and revocation_keyring_path is not None:
        raise ValueError('use either a revocation public key or a keyring, not both')
    if public_key_path is not None and keyring_path is not None:
        raise ValueError('use either a trusted public key or a keyring, not both')
    if public_key_path is None and keyring_path is None:
        raise ValueError('trusted public key or keyring is required')
    raw = read_json_bytes(metadata_path, MAX_METADATA, 'metadata JSON')
    data = validate_metadata(decode_json_object(raw, MAX_METADATA, 'metadata JSON'))
    if keyring_path is not None:
        keyring = load_keyring(keyring_path)
        fingerprint = data['key_id']
        if fingerprint not in keyring:
            raise ValueError('metadata key_id is not trusted by the keyring')
        public_key = keyring[fingerprint]
    else:
        public_key, fingerprint = load_public_key(public_key_path)
        if data['key_id'] != fingerprint:
            raise ValueError('metadata key_id does not match the trusted public key')
    now_dt = parse_utc(now, 'now') if now is not None else datetime.now(timezone.utc).replace(microsecond=0)
    issued_dt = parse_utc(data['issued_utc'], 'issued_utc')
    if now_dt < issued_dt:
        raise ValueError('metadata is not yet valid (issued_utc is in the future)')
    if 'expires_utc' in data:
        expires_dt = parse_utc(data['expires_utc'], 'expires_utc')
        if now_dt >= expires_dt:
            raise ValueError('metadata has expired')
    if min_tag is not None:
        if not isinstance(min_tag, str):
            raise ValueError('invalid minimum tag')
        try:
            release.stable_version(min_tag)
        except ValueError as exc:
            raise ValueError('invalid minimum tag: expected canonical stable vMAJOR.MINOR.PATCH') from exc
        if release.stable_version(data['tag']) < release.stable_version(min_tag):
            raise ValueError('release below trusted minimum version')
    if require_tag is not None:
        if not isinstance(require_tag, str):
            raise ValueError('invalid required tag')
        try:
            release.stable_version(require_tag)
        except ValueError as exc:
            raise ValueError('invalid required tag: expected canonical stable vMAJOR.MINOR.PATCH') from exc
        if data['tag'] != require_tag:
            raise ValueError('metadata tag does not match the required release tag')
    _verify_signature(public_key, data)
    if revocation_list is not None:
        revoked = load_revocation_list(
            revocation_list, revocation_public_key, format_utc(now_dt), keyring_path=revocation_keyring_path
        )
        if data['key_id'] in revoked['revoked_key_ids']:
            raise ValueError('metadata signing key_id is revoked')
        if data['tag'] in revoked['revoked_tags']:
            raise ValueError('release tag is revoked')
    if floor_file is not None:
        check_metadata_floor(floor_file, data, require_exists=floor_require_exists)
    compare_assets(data['assets'], scan_assets(assets_dir))
    return data, hashlib.sha256(raw).hexdigest()


def verify_report(data, now=None, min_tag=None, revocation_checked=False, revocation_signed=False, floor_checked=False, floor_updated=False):
    report = {
        'valid': True,
        'revocation_checked': bool(revocation_checked),
        'revocation_signed': bool(revocation_signed),
        'floor_checked': bool(floor_checked),
        'floor_updated': bool(floor_updated),
        'schema': data['schema'],
        'repo': data['repo'],
        'tag': data['tag'],
        'version': data['version'],
        'key_id': data['key_id'],
        'issued_utc': data['issued_utc'],
        'assets': data['assets'],
        'min_tag': min_tag,
        'checked_utc': now if now is not None else format_utc(datetime.now(timezone.utc)),
    }
    if 'expires_utc' in data:
        report['expires_utc'] = data['expires_utc']
    return report


def check_created_output(path, identity):
    parent, opened = identity
    if not os.path.samestat(parent, real_directory(path.parent, 'output directory')):
        raise ValueError('output changed: parent replaced')
    current = regular_file_info(path, 'output file')
    if (not os.path.samestat(opened, current) or current.st_nlink != 1
            or current.st_size != opened.st_size
            or (os.name == 'posix' and current.st_ctime_ns != opened.st_ctime_ns)):
        raise ValueError('output changed after creation')
    return parent, current


def remove_created_output(path, identity):
    try:
        check_created_output(path, identity)
        path.unlink()
    except (OSError, ValueError):
        pass


def write_exclusive(path, data, mode=0o644):
    path = Path(path)
    if path.exists() or path.is_symlink():
        raise ValueError(f'refusing to overwrite existing file: {path.name}')
    parent = real_directory(path.parent, 'output directory')
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0)
    if hasattr(os, 'O_NOFOLLOW'):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, mode)
    identity = None
    try:
        with os.fdopen(fd, 'wb') as stream:
            try:
                stream.write(data)
                stream.flush()
            finally:
                identity = parent, os.fstat(stream.fileno())
            os.fsync(stream.fileno())
        return check_created_output(path, identity)
    except BaseException:
        if identity is not None:
            remove_created_output(path, identity)
        raise


def ensure_outside_assets(out_path, assets_dir):
    assets = Path(assets_dir).resolve()
    out = Path(out_path).resolve()
    if out == assets or assets in out.parents:
        raise ValueError('metadata output must be outside the assets directory')


def run_sign(args):
    try:
        release.stable_version(args.tag)
    except ValueError as exc:
        raise ValueError('invalid release tag: expected canonical stable vMAJOR.MINOR.PATCH') from exc
    ensure_outside_assets(args.bundle_dir if args.bundle_dir is not None else args.out, args.assets_dir)
    assets_root = Path(args.assets_dir).resolve()
    key_path = Path(args.key).resolve()
    if key_path == assets_root or assets_root in key_path.parents:
        raise ValueError('private key must be outside the assets directory')
    assets = scan_assets(args.assets_dir)
    if args.bundle_dir is not None:
        hashes = {item['name']: item['sha256'] for item in assets}
        if set(hashes) != set(release.ASSETS):
            raise ValueError('bundle signing requires exactly the release binaries and their checksum files')
        release.verify_sidecars(args.assets_dir, hashes)
        statement = release.statement(args.tag, hashes)
    private_key = load_private_key(args.key)
    metadata = build_metadata(assets, args.tag, private_key, args.issued_utc, args.expires_utc)
    if args.bundle_dir is not None:
        outputs = [('nrea-release-metadata.json', serialize_metadata(metadata), 0o644),
                   ('release.sig', private_key.sign(statement), 0o644)]
        write_outputs(prepare_out_dir(args.bundle_dir), outputs)
        print('Wrote nrea-release-metadata.json and release.sig')
    else:
        write_exclusive(args.out, serialize_metadata(metadata))
    print(f'Signed release metadata for {metadata["tag"]} '
          f'({len(metadata["assets"])} assets, key_id {metadata["key_id"]})')


def validity_days(value):
    if not re.fullmatch(r'[1-9][0-9]{0,6}', value):
        raise argparse.ArgumentTypeError('expected a positive whole number of days (up to seven digits)')
    return int(value)


def check_validity_window(data, max_days):
    if 'expires_utc' not in data:
        raise ValueError('--max-validity-days requires signed metadata with expires_utc')
    lifetime = parse_utc(data['expires_utc']) - parse_utc(data['issued_utc'])
    if lifetime.total_seconds() > max_days * 86400:
        raise ValueError('metadata lifetime exceeds --max-validity-days')


def run_verify(args):
    try:
        if args.update_floor and args.floor_file is None:
            raise ValueError('--update-floor requires --floor-file')
        checked_utc = args.now if args.now is not None else format_utc(datetime.now(timezone.utc))
        data = verify_metadata_file(
            args.metadata, args.assets_dir, args.public_key, checked_utc, args.min_tag,
            args.revocation_list, args.revocation_public_key, args.floor_file,
            floor_require_exists=not args.update_floor, require_tag=args.require_tag,
            keyring_path=args.keyring, revocation_keyring_path=args.revocation_keyring,
        )
        if args.max_validity_days is not None:
            check_validity_window(data, args.max_validity_days)
        revocation_signed = False
        if args.revocation_list is not None:
            revocation_signed = args.revocation_public_key is not None or args.revocation_keyring is not None
        floor_updated = False
        if args.floor_file is not None and args.update_floor:
            record_metadata_floor(args.floor_file, data)
            floor_updated = True
    except (ValueError, OSError, RecursionError) as exc:
        if args.json:
            print(json.dumps({'valid': False, 'error': str(exc)}, sort_keys=True))
            return 1
        raise
    report = verify_report(data, checked_utc, args.min_tag,
                           revocation_checked=args.revocation_list is not None,
                           revocation_signed=revocation_signed,
                           floor_checked=args.floor_file is not None,
                           floor_updated=floor_updated)
    if args.max_validity_days is not None:
        report['max_validity_days'] = args.max_validity_days
    if args.json:
        print(json.dumps(report, sort_keys=True))
    else:
        print(f'Verified {data["tag"]} release metadata with key_id {data["key_id"]} '
              f'({len(data["assets"])} assets)')
    return 0


def run_sign_revocations(args):
    data = load_json_object(args.revocations, MAX_REVOCATION, 'revocation list')
    if data.get('schema') != REVOCATION_SCHEMA:
        raise ValueError('sign-revocations input must be an nrea-revocation-list-v1 JSON object')
    allowed = {'schema', 'revoked_key_ids', 'revoked_tags'}
    if any(key not in allowed for key in data):
        raise ValueError('revocation list has unknown field(s)')
    key_ids, tags = validate_revocation_entries(data)
    private_key = load_private_key(args.key)
    signed = build_signed_revocation_list(key_ids, tags, private_key, args.issued_utc, args.expires_utc)
    payload = (json.dumps(signed, sort_keys=True, indent=2, ensure_ascii=True) + '\n').encode('ascii')
    write_exclusive(args.out, payload)
    print(f'Signed revocation list with key_id {signed["key_id"]} '
          f'({len(signed["revoked_key_ids"])} key id(s), {len(signed["revoked_tags"])} tag(s))')


def prepare_out_dir(out_dir):
    out_dir = Path(out_dir)
    try:
        info = out_dir.lstat()
    except FileNotFoundError:
        out_dir.mkdir(parents=True, exist_ok=False)
        info = out_dir.lstat()
    if is_reparse(info) or not stat.S_ISDIR(info.st_mode):
        raise ValueError('output directory must be a real directory')
    if any(out_dir.iterdir()):
        raise ValueError('output directory must be empty')
    return out_dir


def run_keyring(args):
    if len(args.key) > MAX_KEYRING_KEYS:
        raise ValueError(f'too many keys (maximum {MAX_KEYRING_KEYS})')
    entries = {}
    for path in args.key:
        public_key, key_id = load_public_key(path)
        if key_id in entries:
            raise ValueError(f'duplicate public key key_id: {key_id}')
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        entries[key_id] = public_key.public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    data = {
        'schema': KEYRING_SCHEMA,
        'keys': [{'key_id': key_id, 'public_key': entries[key_id]} for key_id in sorted(entries)],
    }
    payload = (json.dumps(data, sort_keys=True, indent=2, ensure_ascii=True) + '\n').encode('ascii')
    write_exclusive(args.out, payload)
    print(f'Wrote keyring with {len(entries)} key(s) to {args.out}')


def run_keygen(args):
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError as exc:
        raise ValueError('release metadata keygen requires Python cryptography') from exc

    out_dir = prepare_out_dir(args.out_dir)
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    key_id = key_id_for(public_key)
    private_raw = private_key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    public_raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    public_pem = public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    private_json = {
        'schema': PRIVATE_KEY_SCHEMA,
        'algorithm': 'ed25519',
        'key_id': key_id,
        'private_key': private_raw.hex(),
        'public_key': public_raw.hex(),
    }
    public_json = {
        'schema': PUBLIC_KEY_SCHEMA,
        'algorithm': 'ed25519',
        'key_id': key_id,
        'public_key': public_raw.hex(),
    }
    files = [
        ('private.pem', private_pem, 0o600),
        ('private.json', (json.dumps(private_json, sort_keys=True, indent=2) + '\n').encode('ascii'), 0o600),
        ('public.pem', public_pem, 0o644),
        ('public.json', (json.dumps(public_json, sort_keys=True, indent=2) + '\n').encode('ascii'), 0o644),
    ]
    written = write_outputs(out_dir, files)
    print(json.dumps({'key_id': key_id, 'files': sorted(written)}, sort_keys=True))


def write_outputs(out_dir, files):
    written = {}
    try:
        for name, data, mode in files:
            path = out_dir / name
            written[path] = write_exclusive(path, data, mode)
        for path, identity in written.items():
            check_created_output(path, identity)
    except BaseException:
        for path, identity in written.items():
            remove_created_output(path, identity)
        raise
    return [path.name for path in written]


class SingleValue(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            namespace.repeated_option = option_string
        else:
            setattr(namespace, self.dest, values)


def build_parser():
    parser = argparse.ArgumentParser(prog='release_metadata.py', description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest='command', required=True)

    sign = commands.add_parser('sign', help='sign release asset metadata', allow_abbrev=False)
    sign_option = partial(sign.add_argument, action=SingleValue)
    sign_option('--assets-dir', required=True, type=Path)
    sign_option('--tag', required=True)
    sign_option('--key', required=True, type=Path)
    sign_option('--issued-utc')
    sign_option('--expires-utc')
    output = sign.add_mutually_exclusive_group(required=True)
    output.add_argument('--out', action=SingleValue, type=Path)
    output.add_argument('--bundle-dir', action=SingleValue, type=Path, help='empty output directory for metadata and release.sig')

    verify = commands.add_parser('verify', help='verify release asset metadata offline', allow_abbrev=False)
    verify_option = partial(verify.add_argument, action=SingleValue)
    verify_option('--metadata', required=True, type=Path)
    verify_option('--assets-dir', required=True, type=Path)
    verify_option('--public-key', type=Path)
    verify_option('--keyring', type=Path, help='trusted nrea-release-keyring-v1 JSON with one or more metadata public keys')
    verify_option('--now')
    verify_option('--max-validity-days', type=validity_days, metavar='DAYS',
                        help='require expiry and cap the signed metadata lifetime in whole days')
    verify_option('--min-tag')
    verify_option('--require-tag')
    verify_option('--revocation-list', type=Path)
    verify_option('--revocation-public-key', type=Path)
    verify_option('--revocation-keyring', type=Path, help='trusted nrea-release-keyring-v1 JSON for signed revocation list signer rotation')
    verify_option('--floor-file', type=Path)
    verify.add_argument('--update-floor', action='store_true')
    verify.add_argument('--json', action='store_true')

    sign_rev = commands.add_parser('sign-revocations', help='sign a revocation list (nrea-revocation-list-v2)', allow_abbrev=False)
    sign_rev_option = partial(sign_rev.add_argument, action=SingleValue)
    sign_rev_option('--revocations', required=True, type=Path)
    sign_rev_option('--key', required=True, type=Path)
    sign_rev_option('--issued-utc')
    sign_rev_option('--expires-utc')
    sign_rev_option('--out', required=True, type=Path)

    keyring = commands.add_parser('keyring', help='build a canonical nrea-release-keyring-v1 JSON from public keys', allow_abbrev=False)
    keyring.add_argument('--key', action='append', required=True, type=Path)
    keyring.add_argument('--out', action=SingleValue, required=True, type=Path)

    keygen = commands.add_parser('keygen', help='generate a synthetic Ed25519 test key pair', allow_abbrev=False)
    keygen.add_argument('--out-dir', action=SingleValue, required=True, type=Path)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if hasattr(args, 'repeated_option'):
            raise ValueError(f'provide exactly one value for {args.repeated_option}')
        if args.command == 'sign':
            run_sign(args)
            return 0
        if args.command == 'verify':
            return run_verify(args)
        if args.command == 'sign-revocations':
            run_sign_revocations(args)
            return 0
        if args.command == 'keyring':
            run_keyring(args)
            return 0
        if args.command == 'keygen':
            run_keygen(args)
            return 0
        raise ValueError('unknown command')
    except (ValueError, OSError, RecursionError) as exc:
        if args.command == 'verify' and getattr(args, 'json', False):
            print(json.dumps({'valid': False, 'error': str(exc)}, sort_keys=True))
            return 1
        print(f'Release metadata check failed: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
