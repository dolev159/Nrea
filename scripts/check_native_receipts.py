"""Match local checkout receipts to signed release assets without executing them."""
import argparse
from contextlib import redirect_stdout
import hashlib
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from prepare_release_assets import parse_sha_file
import receipt_options
import release_checks as release
import release_metadata as metadata
import release_provenance as provenance


HOSTS = {'linux': release.LINUX, 'macos': release.MACOS, 'windows': release.WINDOWS}
FIELDS = {'host', 'arch', 'version', 'checkout_sha256', 'verified', 'modified_rejected', 'installer'}


class ReceiptError(ValueError):
    pass


def check_receipt(path, host, version, digest, require_publisher_control, receipt_pin=None):
    before = metadata.regular_file_info(path, 'native receipt')
    raw = metadata.read_checked_input(path, before, 4096, 'native receipt')
    if receipt_pin is not None and hashlib.sha256(raw).hexdigest() != receipt_pin:
        raise ValueError('receipt digest mismatch')
    receipt = metadata.decode_json_object(raw, 4096, 'native receipt')
    if set(receipt) not in (FIELDS, FIELDS | {'wrong_publisher_rejected'}):
        raise ValueError('unexpected receipt fields')
    if (receipt['host'], receipt['arch'], receipt['version']) != (host, 'x86_64', version):
        raise ValueError('wrong platform or version')
    if receipt['checkout_sha256'] != digest:
        raise ValueError('binary digest differs from signed metadata')
    if type(receipt['verified']) is not int or receipt['verified'] <= 0 or receipt['modified_rejected'] is not True:
        raise ValueError('missing inventory or modification control')
    signed = receipt['installer'] == 'test-signed'
    control = receipt.get('wrong_publisher_rejected')
    if signed:
        if 'wrong_publisher_rejected' in receipt and control is not True:
            raise ValueError('publisher control did not pass')
    elif host != 'macos' or receipt['installer'] != 'local-checksum' or control is not None:
        raise ValueError('inconsistent installation evidence')
    if require_publisher_control and control is not True:
        raise ValueError('publisher control required')
    return {'sha256': digest, 'verified': receipt['verified'], 'installer': receipt['installer'],
            'wrong_publisher_rejected': control}


def check(args):
    lists = args.revocation_list or []
    keys = args.revocation_public_key or []
    rings = args.revocation_keyring or []
    if (args.require_signed_revocations or lists or keys or rings) and not (
            len(lists) == 1 and len(keys) + len(rings) == 1):
        raise ReceiptError('require one signed revocation list and one trusted revocation key or keyring')
    listing = lists[0] if lists else None
    authority = keys[0] if keys else None
    ring = rings[0] if rings else None
    policy = (args.signature, args.publisher_key, args.minimum_tag)
    if args.signed_desktop_pair:
        if not all(policy):
            raise ReceiptError('desktop pair requires --signature, --publisher-key and --minimum-tag')
    elif any(value is not None for value in policy):
        raise ReceiptError('detached policy requires --signed-desktop-pair')
    supplied = {'windows': args.windows_receipt_sha256, 'macos': args.macos_receipt_sha256}
    receipt_pins = {}
    if args.require_receipt_pins or any(supplied.values()):
        if not args.signed_desktop_pair or not all(
                values and len(values) == 1 and re.fullmatch('[0-9a-f]{64}', values[0])
                for values in supplied.values()):
            raise ReceiptError('supply one lowercase receipt SHA-256 per host with --signed-desktop-pair')
        receipt_pins = {host: values[0] for host, values in supplied.items()}
    build_policy = (args.provenance, args.require_commit, args.require_run_id)
    build = None
    if args.require_release_build or any(value is not None for value in build_policy):
        if not args.signed_desktop_pair or not all(build_policy):
            raise ReceiptError('build pin requires --signed-desktop-pair, --provenance, --require-commit and --require-run-id')
        try:
            report, document = provenance.verify_provenance_bundle(
                args.provenance, args.metadata, args.assets_dir, args.public_key, require_tag=args.tag,
                require_commit=args.require_commit, require_run_id=args.require_run_id,
                revocation_list=listing, revocation_public_key=authority, revocation_keyring=ring)
        except (OSError, ValueError) as exc:
            raise ReceiptError('release provenance or signed metadata rejected') from exc
        build = {field: report[field] for field in ('commit', 'run_id', 'metadata_sha256')}
    else:
        document = metadata.verify_metadata_file(args.metadata, args.assets_dir, args.public_key,
                                                 require_tag=args.tag, revocation_list=listing,
                                                 revocation_public_key=authority, revocation_keyring_path=ring)
    hashes = {item['name']: item['sha256'] for item in document['assets']}
    if set(hashes) != set(release.ASSETS):
        raise ValueError('expected the full desktop asset set')
    hosts = ('windows', 'macos') if args.signed_desktop_pair else tuple(HOSTS)
    if args.signed_desktop_pair:
        with redirect_stdout(sys.stderr):
            release.authenticate(document['tag'], hashes, args.publisher_key, args.signature, args.minimum_tag)
        for name in release.BINARIES:
            sidecar = name + '.sha256'
            if parse_sha_file(args.assets_dir / sidecar, name, signed_sha256=hashes[sidecar]) != hashes[name]:
                raise ReceiptError('checksum differs from signed binary digest')
    metadata.real_directory(args.receipts_dir, 'receipts directory')
    if {path.name for path in args.receipts_dir.iterdir()} != {host + '.json' for host in hosts}:
        raise ReceiptError('expected only: ' + ', '.join(host + '.json' for host in hosts))
    results = {}
    for host in hosts:
        name = HOSTS[host]
        try:
            results[host] = check_receipt(args.receipts_dir / (host + '.json'), host, document['version'],
                                          hashes[name], args.signed_desktop_pair or args.require_publisher_control,
                                          receipt_pins.get(host))
        except (ValueError, OSError) as exc:
            raise ReceiptError(f'{host} receipt rejected') from exc
    return {'tag': document['tag'], 'key_id': document['key_id'], 'matched': True,
            'signed_revocations_checked': listing is not None,
            'detached_signature_verified': args.signed_desktop_pair,
            'receipts_authenticated': False, 'verified_receipt_sha256': receipt_pins or None,
            'hosts': results, 'verified_release_build': build}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--tag', action=receipt_options.Once, required=True)
    parser.add_argument('--metadata', action=receipt_options.Once, required=True, type=Path)
    parser.add_argument('--assets-dir', action=receipt_options.Once, required=True, type=Path)
    parser.add_argument('--public-key', action=receipt_options.Once, required=True, type=Path)
    parser.add_argument('--revocation-list', type=Path, action='append', help='signed release revocations')
    parser.add_argument('--revocation-public-key', type=Path, action='append', help='trusted revocation signer')
    parser.add_argument('--revocation-keyring', type=Path, action='append', help='trusted revocation signer keyring')
    parser.add_argument('--receipts-dir', action=receipt_options.Once, required=True, type=Path)
    parser.add_argument('--require-publisher-control', action='store_true')
    parser.add_argument('--require-signed-revocations', action='store_true',
                        help='fail without a signed revocation list and trusted authority')
    parser.add_argument('--require-receipt-pins', action='store_true',
                        help='require signed desktop pair mode and both retained receipt digests')
    parser.add_argument('--require-release-build', action='store_true',
                        help='require signed desktop pair mode, provenance, commit and release run ID')
    parser.add_argument('--signed-desktop-pair', action='store_true',
                        help='require only Windows and Intel macOS receipts, publisher controls and detached policy')
    for host in ('windows', 'macos'):
        parser.add_argument(f'--{host}-receipt-sha256', action='append', metavar='HEX',
                            help='retained digest of the original receipt JSON (both hosts required)')
    parser.add_argument('--signature', action=receipt_options.Once, type=Path)
    parser.add_argument('--publisher-key', action=receipt_options.Once, type=Path)
    parser.add_argument('--minimum-tag', action=receipt_options.Once)
    parser.add_argument('--provenance', action=receipt_options.Once, type=Path, help='signed release provenance for a pinned desktop pair')
    parser.add_argument('--require-commit', action=receipt_options.Once, help='independently approved full release commit SHA')
    parser.add_argument('--require-run-id', action=receipt_options.Once, help='independently approved release workflow run ID')
    args = parser.parse_args(argv)
    try:
        result = check(args)
    except (OSError, ValueError) as exc:
        reason = str(exc) if isinstance(exc, ReceiptError) else 'release inputs rejected'
        print(json.dumps({'matched': False, 'error': reason}))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
