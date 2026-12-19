#!/usr/bin/env python3
"""Offline signed release provenance primitive (nrea-release-provenance-v1).

Binds repository, stable release tag, commit SHA, workflow run id, metadata signer key_id
and raw release-metadata SHA-256 to an Ed25519 signature. This is a local signed provenance
statement, not an OIDC/SLSA build-platform attestation or a transparency log.
"""
import argparse
import json
import re
import sys
import tempfile
from datetime import datetime, timezone
from functools import partial
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_checks as release
import release_metadata as rm

SCHEMA = 'nrea-release-provenance-v1'
DOMAIN = b'nrea-release-provenance-v1\n'
REPO = 'dolev159/Nrea'
MAX_PROVENANCE = 4096
COMMIT_RE = re.compile(r'^[0-9a-f]{40}$')
RUN_ID_RE = re.compile(r'[1-9][0-9]{0,31}')
FIELDS = frozenset([
    'schema', 'repo', 'tag', 'commit', 'run_id', 'metadata_sha256', 'key_id',
    'issued_utc', 'signature',
])


def validate_tag(tag):
    if not isinstance(tag, str):
        raise ValueError('invalid tag')
    try:
        release.stable_version(tag)
    except ValueError as exc:
        raise ValueError('invalid tag: expected canonical stable vMAJOR.MINOR.PATCH') from exc
    return tag


def validate_commit(commit):
    if not isinstance(commit, str) or not COMMIT_RE.fullmatch(commit):
        raise ValueError('invalid commit: expected 40 lowercase hex characters')
    return commit


def validate_run_id(run_id):
    if not isinstance(run_id, str) or not RUN_ID_RE.fullmatch(run_id):
        raise ValueError('invalid run_id: expected 1-32 decimal digits without a leading zero')
    return run_id


def canonical_payload(data):
    payload = {key: value for key, value in data.items() if key != 'signature'}
    return DOMAIN + json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def validate_provenance(data):
    if not isinstance(data, dict):
        raise ValueError('provenance must be a JSON object')
    if any(key not in FIELDS for key in data):
        raise ValueError('provenance has unknown field(s)')
    missing = sorted(FIELDS - set(data))
    if missing:
        raise ValueError('provenance is missing field(s): ' + ', '.join(missing))
    if data['schema'] != SCHEMA:
        raise ValueError('unsupported provenance schema')
    if data['repo'] != REPO:
        raise ValueError('unexpected repository')
    validate_tag(data['tag'])
    validate_commit(data['commit'])
    validate_run_id(data['run_id'])
    if not isinstance(data['metadata_sha256'], str) or not rm.SHA256_RE.fullmatch(data['metadata_sha256']):
        raise ValueError('invalid provenance metadata_sha256')
    if not isinstance(data['key_id'], str) or not rm.KEY_ID_RE.fullmatch(data['key_id']):
        raise ValueError('invalid provenance key_id')
    rm.parse_utc(data['issued_utc'], 'provenance issued_utc')
    if not isinstance(data['signature'], str) or not rm.SIGNATURE_RE.fullmatch(data['signature']):
        raise ValueError('invalid provenance signature encoding')
    return data


def build_provenance(tag, commit, run_id, metadata_sha256, private_key, issued_utc=None):
    validate_tag(tag)
    validate_commit(commit)
    validate_run_id(run_id)
    if not isinstance(metadata_sha256, str) or not rm.SHA256_RE.fullmatch(metadata_sha256):
        raise ValueError('invalid metadata_sha256')
    issued = rm.format_utc(datetime.now(timezone.utc).replace(microsecond=0)) if issued_utc is None else issued_utc
    rm.parse_utc(issued, 'issued_utc')
    data = {
        'schema': SCHEMA,
        'repo': REPO,
        'tag': tag,
        'commit': commit,
        'run_id': run_id,
        'metadata_sha256': metadata_sha256,
        'key_id': rm.key_id_for(private_key.public_key()),
        'issued_utc': issued,
    }
    data['signature'] = private_key.sign(canonical_payload(data)).hex()
    validate_provenance(data)
    return data


def serialize_provenance(data):
    validate_provenance(data)
    return (json.dumps(data, sort_keys=True, indent=2, ensure_ascii=True) + '\n').encode('ascii')


def load_trusted_key(public_key_path=None, keyring_path=None, key_id=None):
    if public_key_path is not None and keyring_path is not None:
        raise ValueError('use either a trusted public key or a keyring, not both')
    if public_key_path is None and keyring_path is None:
        raise ValueError('trusted public key or keyring is required')
    if keyring_path is not None:
        keys = rm.load_keyring(keyring_path)
        public_key = keys.get(key_id)
        if public_key is None:
            raise ValueError('provenance key_id is not trusted by the keyring')
        return public_key
    public_key, fingerprint = rm.load_public_key(public_key_path)
    if key_id != fingerprint:
        raise ValueError('provenance key_id does not match the trusted public key')
    return public_key


def verify_provenance_file(provenance_path, metadata_path, assets_dir, public_key_path=None,
                           keyring_path=None, require_tag=None, require_commit=None, now=None, *,
                           require_run_id=None, revocation_list=None, revocation_public_key=None,
                           revocation_keyring=None):
    report, _ = verify_provenance_bundle(
        provenance_path, metadata_path, assets_dir, public_key_path, keyring_path=keyring_path,
        require_tag=require_tag, require_commit=require_commit, now=now, require_run_id=require_run_id,
        revocation_list=revocation_list, revocation_public_key=revocation_public_key,
        revocation_keyring=revocation_keyring)
    return report


def verify_provenance_bundle(provenance_path, metadata_path, assets_dir, public_key_path=None, *,
                             keyring_path=None, require_tag=None, require_commit=None, require_run_id=None,
                             now=None, revocation_list=None, revocation_public_key=None, revocation_keyring=None):
    """Return a provenance report and its verified metadata from one asset scan."""
    anchors = (revocation_public_key is not None) + (revocation_keyring is not None)
    if anchors != int(revocation_list is not None):
        raise ValueError('require a revocation list and exactly one trusted revocation key or keyring')
    data = validate_provenance(rm.load_json_object(provenance_path, MAX_PROVENANCE, 'provenance JSON'))
    public_key = load_trusted_key(public_key_path, keyring_path, data['key_id'])
    from cryptography.exceptions import InvalidSignature
    try:
        public_key.verify(bytes.fromhex(data['signature']), canonical_payload(data))
    except InvalidSignature as exc:
        raise ValueError('provenance signature mismatch') from exc
    if now is None:
        now = rm.format_utc(datetime.now(timezone.utc).replace(microsecond=0))
    if rm.parse_utc(data['issued_utc'], 'provenance issued_utc') > rm.parse_utc(now, 'now'):
        raise ValueError('provenance is not yet valid (issued_utc is in the future)')
    if require_tag is not None:
        validate_tag(require_tag)
        if data['tag'] != require_tag:
            raise ValueError('provenance tag does not match the required release tag')
    if require_commit is not None:
        validate_commit(require_commit)
        if data['commit'] != require_commit:
            raise ValueError('provenance commit does not match the required commit')
    if require_run_id is not None:
        validate_run_id(require_run_id)
        if data['run_id'] != require_run_id:
            raise ValueError('provenance run_id does not match the required release run')
    metadata, metadata_hash = rm.verify_metadata_snapshot(
        metadata_path, assets_dir, None if keyring_path is not None else public_key_path,
        now=now, require_tag=data['tag'], keyring_path=keyring_path,
        revocation_list=revocation_list, revocation_public_key=revocation_public_key,
        revocation_keyring_path=revocation_keyring,
    )
    if metadata['key_id'] != data['key_id']:
        raise ValueError('provenance key_id does not match metadata key_id')
    if metadata_hash != data['metadata_sha256']:
        raise ValueError('provenance metadata_sha256 does not match metadata file')
    return {
        'valid': True,
        'signed_revocations_checked': revocation_list is not None,
        'schema': SCHEMA,
        'repo': data['repo'],
        'tag': data['tag'],
        'commit': data['commit'],
        'run_id': data['run_id'],
        'key_id': data['key_id'],
        'metadata_sha256': data['metadata_sha256'],
        'issued_utc': data['issued_utc'],
        'checked_utc': now,
    }, metadata


def run_sign(args):
    validate_tag(args.tag)
    validate_commit(args.commit)
    validate_run_id(args.run_id)
    rm.ensure_outside_assets(args.out, args.assets_dir)
    if Path(args.out).exists() or Path(args.out).is_symlink():
        raise ValueError('provenance output path already exists')
    private_key = rm.load_private_key(args.key)
    from cryptography.hazmat.primitives import serialization
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    with tempfile.TemporaryDirectory(prefix='nrea-release-provenance-') as temp:
        public_path = Path(temp) / 'public.pem'
        public_path.write_bytes(public_pem)
        _, metadata_hash = rm.verify_metadata_snapshot(
            args.metadata, args.assets_dir, public_path, now=None, require_tag=args.tag)
    data = build_provenance(args.tag, args.commit, args.run_id, metadata_hash, private_key, args.issued_utc)
    rm.write_exclusive(args.out, serialize_provenance(data))
    print(f'Signed release provenance for {data["tag"]} commit {data["commit"][:12]} '
          f'(run {data["run_id"]}, key_id {data["key_id"]})')


def run_verify(args):
    report = verify_provenance_file(
        args.provenance, args.metadata, args.assets_dir, args.public_key,
        keyring_path=args.keyring, require_tag=args.require_tag,
        require_commit=args.require_commit, now=args.now,
        require_run_id=args.require_run_id,
        revocation_list=args.revocation_list, revocation_public_key=args.revocation_public_key,
        revocation_keyring=args.revocation_keyring,
    )
    if args.json:
        print(json.dumps(report, sort_keys=True))
    else:
        print(f'Verified release provenance for {report["tag"]} commit {report["commit"][:12]} '
              f'(run {report["run_id"]}, key_id {report["key_id"]})')


class SingleValue(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            namespace.repeated_option = option_string
        else:
            setattr(namespace, self.dest, values)


def build_parser():
    parser = argparse.ArgumentParser(prog='release_provenance.py', description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest='command', required=True)
    sign = commands.add_parser('sign', help='sign release provenance for verified metadata and assets', allow_abbrev=False)
    sign_option = partial(sign.add_argument, action=SingleValue)
    sign_option('--assets-dir', required=True, type=Path)
    sign_option('--tag', required=True)
    sign_option('--commit', required=True)
    sign_option('--run-id', required=True)
    sign_option('--metadata', required=True, type=Path)
    sign_option('--key', required=True, type=Path)
    sign_option('--out', required=True, type=Path)
    sign_option('--issued-utc')
    verify = commands.add_parser('verify', help='verify release provenance, metadata and assets offline', allow_abbrev=False)
    verify_option = partial(verify.add_argument, action=SingleValue)
    verify_option('--provenance', required=True, type=Path)
    verify_option('--metadata', required=True, type=Path)
    verify_option('--assets-dir', required=True, type=Path)
    verify_option('--public-key', type=Path)
    verify_option('--keyring', type=Path)
    verify_option('--revocation-list', type=Path, help='signed revocations for release keys and tags')
    verify_option('--revocation-public-key', type=Path, help='independently trusted revocation signer')
    verify_option('--revocation-keyring', type=Path, help='trusted revocation signer keyring')
    verify_option('--require-tag')
    verify_option('--require-commit')
    verify_option('--require-run-id', metavar='ID',
                  help='require the exact independently approved release workflow run ID')
    verify_option('--now')
    verify.add_argument('--json', action='store_true')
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
            run_verify(args)
            return 0
        raise ValueError('unknown command')
    except (ValueError, OSError, RecursionError) as exc:
        if args.command == 'verify' and getattr(args, 'json', False):
            print(json.dumps({'valid': False, 'error': str(exc)}, sort_keys=True))
            return 1
        print(f'Release provenance check failed: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
