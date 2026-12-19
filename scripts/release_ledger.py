"""Local signed append-only transparency ledger for release metadata and revocations.

Each JSONL entry binds the previous entry hash, a monotonic sequence number,
recorded UTC time, artifact SHA-256, subject key/tag/freshness fields and an
Ed25519 signature from a trusted ledger key. This is a local auditable ledger,
not a public transparency log or network service.
"""
import argparse
from functools import partial
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
from datetime import datetime, timezone

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_metadata as rm
import release_checks as release


SCHEMA = 'nrea-transparency-ledger-entry-v1'
DOMAIN = b'nrea-transparency-ledger-entry-v1\n'
MAX_LEDGER = 16 * 1024 * 1024
MAX_ENTRY = 8192
MAX_ENTRIES = 100000
ZERO_HASH = '0' * 64
KINDS = ('release-metadata',)
REQUIRED = frozenset([
    'schema', 'sequence', 'prev_hash', 'recorded_utc', 'kind', 'signer_key_id',
    'subject_key_id', 'artifact_sha256', 'signature', 'entry_hash',
])
OPTIONAL = frozenset(['tag', 'issued_utc', 'expires_utc', 'revocation_list_sha256'])
ALLOWED = REQUIRED | OPTIONAL


def canonical_payload(entry):
    payload = {key: value for key, value in entry.items() if key not in ('signature', 'entry_hash')}
    return DOMAIN + json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def entry_hash_for(entry):
    full = {key: value for key, value in entry.items() if key != 'entry_hash'}
    body = json.dumps(full, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')
    return hashlib.sha256(body).hexdigest()


def read_artifact(path, max_bytes, label):
    path = Path(path)
    rm.regular_file_info(path, label)
    with path.open('rb') as stream:
        raw = stream.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(f'{label} exceeds size limit ({max_bytes} bytes)')
    return raw


def metadata_snapshot(path):
    raw = read_artifact(path, rm.MAX_METADATA, 'metadata JSON')
    data = rm.validate_metadata(rm.decode_json_object(raw, rm.MAX_METADATA, 'metadata JSON'))
    return data, hashlib.sha256(raw).hexdigest()


def validate_entry(entry, *, expected_sequence=None, prev_hash=None):
    if not isinstance(entry, dict):
        raise ValueError('ledger entry must be a JSON object')
    if any(key not in ALLOWED for key in entry):
        raise ValueError('ledger entry has unknown field(s)')
    missing = sorted(REQUIRED - set(entry))
    if missing:
        raise ValueError('ledger entry is missing field(s): ' + ', '.join(missing))
    if entry['schema'] != SCHEMA:
        raise ValueError('unsupported ledger entry schema')
    seq = entry['sequence']
    if type(seq) is not int or seq < 1 or seq > MAX_ENTRIES:
        raise ValueError('invalid ledger sequence')
    if expected_sequence is not None and seq != expected_sequence:
        raise ValueError('ledger sequence is not contiguous')
    if not isinstance(entry['prev_hash'], str) or not rm.SHA256_RE.fullmatch(entry['prev_hash']):
        raise ValueError('invalid ledger prev_hash')
    if prev_hash is not None and entry['prev_hash'] != prev_hash:
        raise ValueError('ledger prev_hash does not match previous entry')
    recorded = rm.parse_utc(entry['recorded_utc'], 'ledger recorded_utc')
    kind = entry['kind']
    if kind not in KINDS:
        raise ValueError('unsupported ledger entry kind')
    if not isinstance(entry['signer_key_id'], str) or not rm.KEY_ID_RE.fullmatch(entry['signer_key_id']):
        raise ValueError('invalid ledger signer_key_id')
    if entry['subject_key_id'] is not None:
        if not isinstance(entry['subject_key_id'], str) or not rm.KEY_ID_RE.fullmatch(entry['subject_key_id']):
            raise ValueError('invalid ledger subject_key_id')
    if not isinstance(entry['artifact_sha256'], str) or not rm.SHA256_RE.fullmatch(entry['artifact_sha256']):
        raise ValueError('invalid ledger artifact_sha256')
    if kind == 'release-metadata':
        if entry['subject_key_id'] is None:
            raise ValueError('release-metadata ledger entry requires subject_key_id')
        if not isinstance(entry.get('tag'), str):
            raise ValueError('release-metadata ledger entry requires tag')
        try:
            release.stable_version(entry['tag'])
        except ValueError as exc:
            raise ValueError('invalid ledger tag') from exc
        issued = rm.parse_utc(entry.get('issued_utc'), 'ledger issued_utc')
        if 'expires_utc' in entry:
            expires = rm.parse_utc(entry['expires_utc'], 'ledger expires_utc')
            if expires <= issued:
                raise ValueError('ledger expires_utc must be later than issued_utc')
        if 'revocation_list_sha256' in entry:
            if not isinstance(entry['revocation_list_sha256'], str) or not rm.SHA256_RE.fullmatch(entry['revocation_list_sha256']):
                raise ValueError('invalid ledger revocation_list_sha256')
    if not isinstance(entry['signature'], str) or not rm.SIGNATURE_RE.fullmatch(entry['signature']):
        raise ValueError('invalid ledger signature encoding')
    if not isinstance(entry['entry_hash'], str) or not rm.SHA256_RE.fullmatch(entry['entry_hash']):
        raise ValueError('invalid ledger entry_hash')
    if entry_hash_for(entry) != entry['entry_hash']:
        raise ValueError('ledger entry_hash mismatch')
    return recorded


def load_trusted_keys(public_key_path=None, keyring_path=None, label='ledger'):
    if public_key_path is not None and keyring_path is not None:
        raise ValueError(f'use either a trusted {label} public key or a keyring, not both')
    if public_key_path is None and keyring_path is None:
        raise ValueError(f'trusted {label} public key or keyring is required')
    if keyring_path is not None:
        return rm.load_keyring(keyring_path)
    public_key, key_id = rm.load_public_key(public_key_path)
    return {key_id: public_key}


def verify_ledger_bytes(raw, keys, *, max_entries=MAX_ENTRIES):
    if not keys:
        raise ValueError('at least one trusted ledger key is required')
    if len(raw) > MAX_LEDGER:
        raise ValueError(f'ledger exceeds size limit ({MAX_LEDGER} bytes)')
    for bom in (b'\xef\xbb\xbf', b'\xff\xfe', b'\xfe\xff'):
        if raw.startswith(bom):
            raise ValueError('ledger UTF BOM is not allowed')
    if not raw:
        raise ValueError('ledger is empty')
    if not raw.endswith(b'\n'):
        raise ValueError('ledger must end with a newline')
    count = raw.count(b'\n')
    if count > max_entries:
        raise ValueError('ledger exceeds entry limit')
    from cryptography.exceptions import InvalidSignature
    previous_hash = ZERO_HASH
    previous_recorded = None
    entries = []
    start = 0
    for index in range(1, count + 1):
        end = raw.find(b'\n', start, start + MAX_ENTRY + 1)
        if end < 0:
            raise ValueError(f'ledger entry exceeds size limit ({MAX_ENTRY} bytes)')
        line = raw[start:end]
        start = end + 1
        if not line or line.strip() != line:
            raise ValueError('ledger contains an empty or padded line')
        entry = rm.decode_json_object(line, MAX_ENTRY, 'ledger entry')
        recorded = validate_entry(entry, expected_sequence=index, prev_hash=previous_hash)
        if previous_recorded is not None and recorded < previous_recorded:
            raise ValueError('ledger recorded_utc went backwards')
        public_key = keys.get(entry['signer_key_id'])
        if public_key is None:
            raise ValueError('ledger signer_key_id is not trusted by the provided key or keyring')
        try:
            public_key.verify(bytes.fromhex(entry['signature']), canonical_payload(entry))
        except InvalidSignature as exc:
            raise ValueError('ledger signature mismatch') from exc
        previous_recorded = recorded
        previous_hash = entry['entry_hash']
        entries.append(entry)
    return entries, previous_hash


def validate_checkpoint(expected_head):
    if expected_head is not None and (not isinstance(expected_head, str) or not rm.SHA256_RE.fullmatch(expected_head)):
        raise ValueError('--expected-head must be a lowercase SHA-256 digest')


def verify_ledger_file(ledger_path, public_key_path=None, *, keyring_path=None, metadata=None,
                       revocations=None, require_latest=False, expected_head=None):
    if require_latest and metadata is None:
        raise ValueError('--require-latest requires --metadata')
    validate_checkpoint(expected_head)
    keys = load_trusted_keys(public_key_path, keyring_path)
    ledger_path = Path(ledger_path)
    rm.regular_file_info(ledger_path, 'ledger file')
    with ledger_path.open('rb') as stream:
        raw = stream.read(MAX_LEDGER + 1)
    if len(raw) > MAX_LEDGER:
        raise ValueError(f'ledger exceeds size limit ({MAX_LEDGER} bytes)')
    entries, head_hash = verify_ledger_bytes(raw, keys)
    if expected_head is not None and head_hash != expected_head:
        raise ValueError('ledger head does not match the trusted checkpoint')
    report = {
        'valid': True,
        'schema': 'nrea-transparency-ledger-report-v1',
        'entries': len(entries),
        'head_sequence': entries[-1]['sequence'],
        'head_hash': head_hash,
        'ledger_signer_key_id': entries[-1]['signer_key_id'],
        'ledger_signer_key_ids': sorted({entry['signer_key_id'] for entry in entries}),
        'metadata_recorded': False,
        'revocations_recorded': False,
        'latest_match': False,
    }
    if metadata is not None:
        metadata_path = Path(metadata)
        data, metadata_hash = metadata_snapshot(metadata_path)
        matches = [entry for entry in entries
                   if entry['kind'] == 'release-metadata'
                   and entry['artifact_sha256'] == metadata_hash
                   and entry['subject_key_id'] == data['key_id']
                   and entry.get('tag') == data['tag']
                   and entry.get('issued_utc') == data['issued_utc']
                   and entry.get('expires_utc') == data.get('expires_utc')]
        if not matches:
            raise ValueError('metadata artifact is not recorded in the ledger')
        report['metadata_recorded'] = True
        if require_latest:
            if matches[-1] is not entries[-1]:
                raise ValueError('metadata artifact is not the latest ledger entry')
            matches = [entries[-1]]
            report['latest_match'] = True
        if revocations is not None:
            revocations_path = Path(revocations)
            raw_list = read_artifact(revocations_path, rm.MAX_REVOCATION, 'revocation list')
            revocation_hash = hashlib.sha256(raw_list).hexdigest()
            if not any(entry.get('revocation_list_sha256') == revocation_hash for entry in matches):
                raise ValueError('revocation list is not recorded with this metadata in the ledger')
            report['revocations_recorded'] = True
    elif revocations is not None:
        raise ValueError('revocation membership verification requires metadata')
    return report


def build_entry(*, sequence, prev_hash, recorded_utc, kind, signer_key_id,
                subject_key_id, artifact_sha256, private_key, tag=None, issued_utc=None,
                expires_utc=None, revocation_list_sha256=None):
    entry = {
        'schema': SCHEMA,
        'sequence': sequence,
        'prev_hash': prev_hash,
        'recorded_utc': recorded_utc,
        'kind': kind,
        'signer_key_id': signer_key_id,
        'subject_key_id': subject_key_id,
        'artifact_sha256': artifact_sha256,
    }
    if tag is not None:
        entry['tag'] = tag
    if issued_utc is not None:
        entry['issued_utc'] = issued_utc
    if expires_utc is not None:
        entry['expires_utc'] = expires_utc
    if revocation_list_sha256 is not None:
        entry['revocation_list_sha256'] = revocation_list_sha256
    entry['signature'] = private_key.sign(canonical_payload(entry)).hex()
    entry['entry_hash'] = entry_hash_for(entry)
    validate_entry(entry, expected_sequence=sequence, prev_hash=prev_hash)
    return entry


def append_entry(ledger_path, metadata_path, private_key, *, revocations=None,
                 revocations_public_key=None, recorded_utc=None, create=False,
                 previous_public_key_path=None, previous_keyring_path=None, expected_head=None):
    validate_checkpoint(expected_head)
    if expected_head is not None and create:
        raise ValueError('--expected-head requires an existing ledger, not --create')
    if revocations_public_key is not None and revocations is None:
        raise ValueError('revocation public key requires a revocation list')
    if previous_public_key_path is not None and previous_keyring_path is not None:
        raise ValueError('use either a previous public key or a previous keyring, not both')
    ledger_path = Path(ledger_path)
    rm.real_directory(ledger_path.parent, 'ledger directory')
    lock = ledger_path.with_name(f'.{ledger_path.name}.append-lock')
    try:
        lock.mkdir(mode=0o700)
    except FileExistsError as exc:
        raise ValueError('ledger writer lock exists; check active writers and verify the head before retrying') from exc
    try:
        return _append_locked(ledger_path, metadata_path, private_key, revocations=revocations,
                              revocations_public_key=revocations_public_key, recorded_utc=recorded_utc,
                              create=create, previous_public_key_path=previous_public_key_path,
                              previous_keyring_path=previous_keyring_path, expected_head=expected_head)
    finally:
        lock.rmdir()


def _append_locked(ledger_path, metadata_path, private_key, *, revocations, revocations_public_key,
                   recorded_utc, create, previous_public_key_path, previous_keyring_path, expected_head):
    parent = ledger_path.parent
    key_id = rm.key_id_for(private_key.public_key())
    public_key = private_key.public_key()
    recorded = rm.format_utc(datetime.now(timezone.utc)) if recorded_utc is None else recorded_utc
    recorded_dt = rm.parse_utc(recorded, 'recorded_utc')
    try:
        info = ledger_path.lstat()
    except FileNotFoundError:
        info = None
    if info is not None:
        if create:
            raise ValueError('ledger already exists; omit --create to append')
        if rm.is_reparse(info) or not stat.S_ISREG(info.st_mode):
            raise ValueError('ledger must be a regular file')
        with ledger_path.open('rb') as stream:
            old_raw = stream.read(MAX_LEDGER + 1)
        if len(old_raw) > MAX_LEDGER:
            raise ValueError(f'ledger exceeds size limit ({MAX_LEDGER} bytes)')
        if previous_public_key_path is not None or previous_keyring_path is not None:
            previous_keys = load_trusted_keys(previous_public_key_path, previous_keyring_path)
        else:
            previous_keys = {key_id: public_key}
        entries, prev_hash = verify_ledger_bytes(old_raw, previous_keys)
        if expected_head is not None and prev_hash != expected_head:
            raise ValueError('ledger head does not match the trusted checkpoint')
        previous_recorded = rm.parse_utc(entries[-1]['recorded_utc'], 'ledger recorded_utc')
        if recorded_dt < previous_recorded:
            raise ValueError('recorded_utc is older than the last ledger entry')
        sequence = len(entries) + 1
    else:
        if previous_public_key_path is not None or previous_keyring_path is not None:
            raise ValueError('previous signer trust requires an existing ledger')
        if not create:
            raise ValueError('ledger does not exist; pass --create to create it')
        old_raw = b''
        prev_hash = ZERO_HASH
        sequence = 1
    if sequence > MAX_ENTRIES:
        raise ValueError('ledger exceeds entry limit')

    metadata_path = Path(metadata_path)
    data, metadata_hash = metadata_snapshot(metadata_path)
    revocation_hash = None
    if revocations is not None:
        revocations_path = Path(revocations)
        raw_list = read_artifact(revocations_path, rm.MAX_REVOCATION, 'revocation list')
        document = rm.decode_json_object(raw_list, rm.MAX_REVOCATION, 'revocation list')
        rm.validate_revocation_document(document, revocations_public_key, recorded)
        revocation_hash = hashlib.sha256(raw_list).hexdigest()
    entry = build_entry(
        sequence=sequence, prev_hash=prev_hash, recorded_utc=recorded,
        kind='release-metadata', signer_key_id=key_id, subject_key_id=data['key_id'],
        artifact_sha256=metadata_hash, private_key=private_key, tag=data['tag'],
        issued_utc=data['issued_utc'], expires_utc=data.get('expires_utc'),
        revocation_list_sha256=revocation_hash,
    )
    line = (json.dumps(entry, sort_keys=True, separators=(',', ':'), ensure_ascii=True) + '\n').encode('ascii')
    new_raw = old_raw + line
    if len(new_raw) > MAX_LEDGER:
        raise ValueError('ledger would exceed size limit')
    temp = parent / f'.{ledger_path.name}.tmp-{os.getpid()}-{os.urandom(8).hex()}'
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0)
    fd = os.open(temp, flags, 0o600)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(new_raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, ledger_path)
    except BaseException:
        try:
            temp.unlink()
        except OSError:
            pass
        raise
    return entry


def build_parser():
    parser = argparse.ArgumentParser(prog='release_ledger.py', description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest='command', required=True)
    append = commands.add_parser('append', help='append a signed metadata/revocation entry to a local ledger', allow_abbrev=False)
    append_value = partial(append.add_argument, action='append')
    append_value('--ledger', required=True, type=Path)
    append_value('--metadata', required=True, type=Path)
    append_value('--revocations', type=Path)
    append_value('--revocations-public-key', type=Path)
    append_value('--key', required=True, type=Path)
    append_value('--recorded-utc')
    append.add_argument('--create', action='store_true')
    append_value('--expected-head', metavar='SHA256',
                 help='extend only the exact independently approved existing head')
    append_value('--previous-public-key', type=Path, help='previous trusted Ed25519 public key when rotating the ledger signer')
    append_value('--previous-keyring', type=Path, help='trusted nrea-release-keyring-v1 JSON of previous ledger signer keys')

    verify = commands.add_parser('verify', help='verify ledger hash chain, signatures and artifact membership', allow_abbrev=False)
    verify_value = partial(verify.add_argument, action='append')
    verify_value('--ledger', required=True, type=Path)
    verify_value('--public-key', type=Path)
    verify_value('--keyring', type=Path, help='trusted nrea-release-keyring-v1 JSON for ledger signer rotation')
    verify_value('--metadata', type=Path)
    verify_value('--revocations', type=Path)
    verify.add_argument('--require-latest', action='store_true', help='require all supplied artifacts at the head')
    verify_value('--expected-head', help='require an exact, independently trusted head hash')
    verify.add_argument('--json', action='store_true')
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        for name, values in vars(args).items():
            if isinstance(values, list):
                if len(values) != 1:
                    raise ValueError(f"supply --{name.replace('_', '-')} only once")
                setattr(args, name, values[0])
        if args.command == 'append':
            private_key = rm.load_private_key(args.key)
            entry = append_entry(
                args.ledger, args.metadata, private_key, revocations=args.revocations,
                revocations_public_key=args.revocations_public_key,
                recorded_utc=args.recorded_utc, create=args.create,
                previous_public_key_path=args.previous_public_key,
                previous_keyring_path=args.previous_keyring,
                expected_head=args.expected_head,
            )
            print(f'Appended ledger entry {entry["sequence"]} ({entry["kind"]}, '
                  f'hash {entry["entry_hash"][:16]}...)')
            return 0
        if args.command == 'verify':
            report = verify_ledger_file(
                args.ledger, args.public_key, keyring_path=args.keyring, metadata=args.metadata,
                revocations=args.revocations, require_latest=args.require_latest,
                expected_head=args.expected_head,
            )
            if args.json:
                print(json.dumps(report, sort_keys=True))
            else:
                print(f'Verified ledger: {report["entries"]} entries, head {report["head_sequence"]} '
                      f'{report["head_hash"]}, signer {report["ledger_signer_key_id"]}')
            return 0
        raise ValueError('unknown command')
    except (ValueError, OSError, RecursionError) as exc:
        if getattr(args, 'json', False):
            print(json.dumps({'valid': False, 'error': str(exc)}, sort_keys=True))
            return 1
        print(f'Release ledger check failed: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
