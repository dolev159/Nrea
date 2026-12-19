"""Prepare or verify a detached reviewer signature for matching Intel rebuilds."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import tempfile
import zipfile
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import receipt_options
import check_intel_pins
import compare_intel_builds
import intel_build_input
import intel_wheel_lock
import release_metadata as metadata
import review_intel_payload


def statement(first, second, lock, commit):
    if not re.fullmatch('[0-9a-f]{40}', commit):
        raise ValueError('expected a full reviewed commit')
    wheel_digest = compare_intel_builds.compare(first, second)
    review_intel_payload.review(first, wheel_digest)
    expected = intel_wheel_lock.candidate(first, wheel_digest)
    lock_digest = hashlib.sha256(expected).hexdigest()
    with tempfile.TemporaryDirectory() as directory:
        check_intel_pins.check(lock, lock_digest, Path(directory).resolve() / 'checked.txt')
    return {'schema': 'nrea-intel-wheel-review-v1', 'repository': 'dolev159/Nrea',
            'commit': commit, 'source': intel_build_input.NAME, 'source_sha256': intel_build_input.SHA256,
            'wheel': first.name, 'wheel_sha256': wheel_digest, 'lock_sha256': lock_digest}


def verify(raw, signature, reviewer):
    from cryptography.exceptions import InvalidSignature
    key, fingerprint = metadata.load_public_key(reviewer)
    before = metadata.regular_file_info(signature, 'review signature')
    signed = metadata.read_checked_input(signature, before, 64, 'review signature')
    if len(signed) != 64:
        raise ValueError('expected a detached Ed25519 signature')
    try:
        key.verify(signed, raw)
    except InvalidSignature as error:
        raise ValueError('review signature mismatch') from error
    return fingerprint


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('first', type=Path)
    parser.add_argument('second', type=Path)
    parser.add_argument('--lock', action=receipt_options.Once, required=True, type=Path)
    parser.add_argument('--commit', action=receipt_options.Once, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--request', action=receipt_options.Once, type=Path, help='new unsigned request file')
    mode.add_argument('--signature', action=receipt_options.Once, type=Path, help='raw detached Ed25519 signature')
    parser.add_argument('--reviewer-key', action=receipt_options.Once, type=Path)
    args = parser.parse_args(argv)
    if bool(args.signature) != bool(args.reviewer_key):
        parser.error('verification requires both --signature and --reviewer-key')
    try:
        data = statement(args.first, args.second, args.lock, args.commit)
        raw = (json.dumps(data, sort_keys=True, separators=(',', ':')) + '\n').encode('ascii')
        if args.request:
            metadata.write_exclusive(args.request, raw, mode=0o600)
            result = {'signature_verified': False}
        else:
            reviewer = verify(raw, args.signature, args.reviewer_key)
            result = {'signature_verified': True, 'reviewer_key_id': reviewer,
                      'wheel_sha256': data['wheel_sha256'], 'lock_sha256': data['lock_sha256']}
    except (ImportError, ValueError, OSError, RuntimeError, csv.Error, struct.error, zipfile.BadZipFile, EOFError, zlib.error):
        print('Review failed. Check rebuilds, wheel payload, canonical lock, commit and detached review inputs.', file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
