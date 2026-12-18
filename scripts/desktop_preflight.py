"""Exercise installer permissions and download marks on disposable data, not release files."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import install_signed as installer
import native_checkout


def mark_fixture(path, windows):
    if windows:
        zone = Path(str(path) + ':Zone.Identifier')
        payload = b'[ZoneTransfer]\r\nZoneId=3\r\n'
        with zone.open('xb') as stream:
            stream.write(payload)
        with zone.open('rb') as stream:
            if stream.read(len(payload) + 1) != payload:
                raise RuntimeError('zone information readback failed')
    else:
        command = ['/usr/bin/xattr', '-w', 'com.apple.quarantine', '0081;00000000;NREA;']
        subprocess.run([*command, path], capture_output=True, check=True, timeout=10)
        check = subprocess.run(['/usr/bin/xattr', path], capture_output=True, check=True, timeout=10)
        if b'com.apple.quarantine' not in check.stdout.splitlines():
            raise RuntimeError('quarantine readback failed')


def probe(directory, windows):
    with installer.locked_directory(directory, windows) as descriptor:
        with tempfile.TemporaryDirectory(dir=directory) as temp:
            fixture = Path(temp) / 'inert fixture.txt'
            fixture.write_bytes(b'non-executable test data')
            if windows:
                installer.check_windows_acl(Path(temp))
                installer.check_windows_acl(fixture)
            elif descriptor is not None:
                os.fsync(descriptor)
            installer.check_download_mark(fixture)
            mark_fixture(fixture, windows)
            try:
                installer.check_download_mark(fixture)
            except installer.DownloadMarkedError:
                return
            raise RuntimeError('installer did not reject marked fixture')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('host', choices=('windows', 'macos'))
    args = parser.parse_args(argv)
    phase = 'host architecture'
    try:
        native_checkout.check_host(args.host)
        phase = 'Ed25519 dependency'
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
        try:
            key = Ed25519PrivateKey.generate()
            payload = b'NREA desktop preflight'
            key.public_key().verify(key.sign(payload), payload)
        except (InvalidSignature, UnsupportedAlgorithm) as exc:
            raise RuntimeError('Ed25519 self-check failed') from exc
        phase = 'temporary directory, permissions, lock or download marks'
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp).resolve() / 'private bin'
            directory.mkdir(mode=0o700)
            probe(directory, args.host == 'windows')
    except (ImportError, OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        print(f'Desktop preflight failed: check {phase}. No receipt created.', file=sys.stderr)
        return 1
    print(json.dumps({'preflight_passed': True, 'host': args.host, 'installation_tested': False,
                      'receipt_created': False}, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
