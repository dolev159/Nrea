"""CI only: install and exercise a trusted NREA checkout build, never a download."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import stat
import subprocess
import tempfile
import tomllib

import install_signed
import release_checks as release


ROOT = Path(__file__).resolve().parents[1]
HOSTS = {
    'windows': ('Windows', 'amd64', release.WINDOWS, 'nrea.exe'),
    'macos': ('Darwin', 'x86_64', release.MACOS, 'nrea'),
    'linux': ('Linux', 'x86_64', release.LINUX, 'nrea'),
}


def check_host(expected):
    system, machine, asset, name = HOSTS[expected]
    if (platform.system(), platform.machine().lower()) != (system, machine):
        raise RuntimeError(f'expected {system} {machine}, not a cross-build')
    return asset, name


def snapshot_build(source, root):
    before = source.lstat()
    if install_signed.is_reparse(before) or not stat.S_ISREG(before.st_mode):
        raise ValueError('expected a regular checkout binary')
    if not 0 < before.st_size <= release.MAX_BINARY:
        raise ValueError('invalid checkout binary size')
    install_signed.check_download_mark(source)

    def check(current):
        if (not os.path.samestat(before, current) or install_signed.is_reparse(current)
                or not stat.S_ISREG(current.st_mode) or current.st_size != before.st_size
                or current.st_mtime_ns != before.st_mtime_ns or current.st_ctime_ns != before.st_ctime_ns):
            raise ValueError('checkout binary changed during staging')

    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    digest = hashlib.sha256()
    directory = root / 'checkout snapshot'
    with os.fdopen(os.open(source, flags), 'rb') as stream:
        check(os.fstat(stream.fileno()))
        directory.mkdir(mode=0o700)
        snapshot = directory / source.name
        with snapshot.open('xb') as target:
            remaining = before.st_size
            while remaining:
                chunk = stream.read(min(remaining, 1024 * 1024))
                if not chunk:
                    raise ValueError('checkout binary shrank during staging')
                remaining -= len(chunk)
                target.write(chunk)
                digest.update(chunk)
            if stream.read(1):
                raise ValueError('checkout binary grew during staging')
        check(os.fstat(stream.fileno()))
        check(source.lstat())
    return snapshot, digest.hexdigest(), before.st_size


def install_build(source, root, asset, tag):
    snapshot, digest, size = snapshot_build(source, root)
    output = root / 'private bin'
    output.mkdir(mode=0o700)
    if asset == release.MACOS:
        checksum = root / 'local.sha256'
        checksum.write_text(f'{digest}  nrea\n', encoding='ascii')
        subprocess.run(['sh', ROOT / 'scripts/install.sh', '--local-binary', snapshot,
                        '--local-checksum', checksum, '--install-dir', output],
                       check=True, timeout=60, capture_output=True)
    else:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        assets = root / 'local set'
        assets.mkdir()
        for name in release.BINARIES:
            if name == asset:
                snapshot.replace(assets / name)
            else:
                (assets / name).write_bytes(b'inert fixture')
        key = Ed25519PrivateKey.generate()
        public = root / 'test-public'
        public.write_bytes(key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
        signature = root / 'test-signature'
        signature.write_bytes(key.sign(release.publisher_statement(assets, tag)))
        install_signed.install(assets, output, tag, tag, public, signature)
    installed = output / source.name
    if release.binary_digest(installed, size) != digest:
        raise RuntimeError('installed bytes differ from checkout build')
    return installed, digest


def exercise(binary, root, host, version):
    def run(command, *args, expected=0):
        report = root / f'{command}-{expected}.json'
        result = subprocess.run([binary, '--no-config', command, *args, '--json', report],
                                cwd=root, capture_output=True, timeout=90)
        if result.returncode != expected:
            raise RuntimeError(f'{command}: expected exit {expected}, got {result.returncode}')
        return release.load_object(report)

    doctor = run('doctor')
    if (doctor['os'], doctor['arch'], doctor['tool']['version']) != (host, 'x86_64', version):
        raise RuntimeError('unexpected doctor platform or version')
    stage = root / 'staged copy'
    private, public = root / 'private.json', root / 'public.json'
    subprocess.run([binary, '--no-config', 'keygen', '--out', private, '--public-out', public],
                   cwd=root, check=True, capture_output=True, timeout=30)
    run('protect', ROOT / 'fixtures/javascript-demo', '--output', stage, '--sign-key', private)
    options = [stage, '--public-key', public, '--require-signature']
    clean = run('verify', *options)
    if (clean['ok'] is not True or clean['signature_trusted'] is not True
            or not clean['files_expected'] or clean['files_verified'] != clean['files_expected']):
        raise RuntimeError('incomplete or untrusted staged inventory')
    with (stage / 'app.js').open('ab') as stream:
        stream.write(b'\n')
    changed = run('verify', *options, expected=1)
    if (changed['ok'] is not False or changed['files_modified'] != 1
            or not any(item['kind'] == 'modified' and item['path'] == 'app.js' for item in changed['issues'])):
        raise RuntimeError('expected exactly one changed app.js')
    return clean['files_verified']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('host', choices=HOSTS)
    parser.add_argument('release_dir', type=Path)
    args = parser.parse_args()
    asset, name = check_host(args.host)
    version = tomllib.loads((ROOT / 'Cargo.toml').read_text(encoding='utf-8'))['workspace']['package']['version']
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp).resolve()
        binary, digest = install_build(args.release_dir.resolve() / name, root, asset, 'v' + version)
        count = exercise(binary, root, args.host, version)
        print(json.dumps({'host': args.host, 'arch': 'x86_64', 'version': version,
                          'checkout_sha256': digest, 'verified': count, 'modified_rejected': True,
                          'installer': 'local-checksum' if args.host == 'macos' else 'test-signed'}))


if __name__ == '__main__':
    main()
