"""Keep the exact tested binary and original local receipt together for private review."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import release_checks as release
import release_metadata as metadata


HOSTS = {'windows': ('nrea.exe', release.WINDOWS), 'macos': ('nrea', release.MACOS)}


def snapshot(path, limit):
    before = metadata.regular_file_info(path)
    if not 0 < before.st_size <= limit:
        raise ValueError('invalid input size')
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NONBLOCK', 0)
    with os.fdopen(os.open(path, flags), 'rb') as stream:
        if not os.path.samestat(before, os.fstat(stream.fileno())):
            raise ValueError('input replaced')
        raw = stream.read(before.st_size + 1)
    if len(raw) != before.st_size or not os.path.samestat(before, path.lstat()):
        raise ValueError('input changed')
    return raw


def validate(record, host, version, digest):
    expected = {'host': host, 'arch': 'x86_64', 'version': version, 'checkout_sha256': digest,
                'modified_rejected': True, 'installer': 'test-signed', 'wrong_publisher_rejected': True}
    if (record.keys() != expected.keys() | {'verified'} or type(record['verified']) is not int
            or record['verified'] <= 0 or any(type(record[key]) is not type(value) or record[key] != value
                                             for key, value in expected.items())):
        raise ValueError('receipt does not match the tested build')


def preserve(args, work):
    import check_checkout_bytes
    import offline_desktop_capture

    metadata.real_directory(args.out.parent)
    metadata.ensure_outside_assets(args.out, ROOT)
    if args.out.exists() or args.out.is_symlink():
        raise ValueError('require a fresh output directory')
    destination = work / 'receipt'
    destination.mkdir(mode=0o700)
    capture = argparse.Namespace(**vars(args))
    capture.out = destination
    check_checkout_bytes.compare(ROOT, args.commit)
    offline_desktop_capture.collect(capture, work)
    name, asset = HOSTS[args.host]
    receipt = destination / (args.host + '.json')
    if list(destination.iterdir()) != [receipt]:
        raise ValueError('unexpected capture output')
    raw = snapshot(receipt, 4096)
    record = metadata.decode_json_object(raw, 4096)
    version = tomllib.loads((ROOT / 'Cargo.toml').read_text(encoding='utf-8'))['workspace']['package']['version']
    binary = snapshot(work / 'target' / 'release' / name, release.MAX_BINARY)
    digest = hashlib.sha256(binary).hexdigest()
    validate(record, args.host, version, digest)
    check_checkout_bytes.compare(ROOT, args.commit)
    args.out.mkdir(mode=0o700)
    directory = metadata.real_directory(args.out)
    exported = args.out / asset
    record_path = args.out / receipt.name
    metadata.write_exclusive(exported, binary, mode=0o600)
    metadata.write_exclusive(record_path, raw, mode=0o600)
    receipt_digest = hashlib.sha256(raw).hexdigest()
    if (not os.path.samestat(directory, metadata.real_directory(args.out))
            or release.binary_digest(exported, len(binary)) != digest
            or release.binary_digest(record_path, len(raw)) != receipt_digest
            or any(entry not in (exported, record_path) for entry in args.out.iterdir())
            or not os.path.samestat(directory, metadata.real_directory(args.out))):
        raise ValueError('preserved output changed during handoff')
    return {'asset': asset, 'sha256': digest, 'receipt_sha256': receipt_digest,
            'commit': args.commit, 'receipts_authenticated': False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('host', choices=HOSTS)
    parser.add_argument('--commit', required=True)
    parser.add_argument('--wheels', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--intel-lock', type=Path)
    parser.add_argument('--approved-sha256')
    args = parser.parse_args(argv)
    try:
        with tempfile.TemporaryDirectory() as directory:
            result = preserve(args, Path(directory).resolve())
    except (ImportError, OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError):
        print('Preservation failed. Check integrated capture prerequisites and native logs. '
              'Discard partial output.', file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
