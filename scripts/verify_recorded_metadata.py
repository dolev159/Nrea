"""Stage exact ledger-recorded metadata for the release verifiers' subsequent signature check."""
import argparse
import json
import os
from pathlib import Path
import stat
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_ledger
import release_metadata


def stage(source, destination, ledger, public_key, keyring, require_latest, expected_head=None):
    before = release_metadata.regular_file_info(source, 'metadata JSON')
    limit = release_metadata.MAX_METADATA
    if not 0 < before.st_size <= limit:
        raise ValueError('invalid metadata size')
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    with os.fdopen(os.open(source, flags), 'rb') as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(before, opened):
            raise ValueError('metadata changed before open')
        raw = stream.read(limit + 1)
    if len(raw) != before.st_size:
        raise ValueError('metadata size changed during staging')
    with tempfile.TemporaryDirectory() as temp:
        snapshot = Path(temp) / 'metadata.json'
        release_metadata.write_exclusive(snapshot, raw, mode=0o600)
        report = release_ledger.verify_ledger_file(ledger, public_key, keyring_path=keyring,
                                                   metadata=snapshot, require_latest=require_latest,
                                                   expected_head=expected_head)
    release_metadata.write_exclusive(destination, raw, mode=0o600)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--metadata', type=Path, required=True)
    parser.add_argument('--ledger', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--require-latest', action='store_true')
    parser.add_argument('--expected-head', action='append', metavar='SHA256')
    trust = parser.add_mutually_exclusive_group(required=True)
    trust.add_argument('--public-key', type=Path)
    trust.add_argument('--keyring', type=Path)
    args = parser.parse_args(argv)
    if args.expected_head and len(args.expected_head) != 1:
        parser.error('supply --expected-head only once')
    try:
        report = stage(args.metadata, args.out, args.ledger, args.public_key, args.keyring,
                       args.require_latest, args.expected_head[0] if args.expected_head else None)
    except (ValueError, OSError, RecursionError) as error:
        print(json.dumps({'valid': False, 'error': str(error)}, sort_keys=True))
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
