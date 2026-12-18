"""CI only: install and exercise a trusted NREA checkout build, never a download."""
import argparse
from contextlib import redirect_stdout
import json
import ctypes
import errno
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import tomllib

import install_signed
import release_checks as release
import release_metadata as metadata


ROOT = Path(__file__).resolve().parents[1]
HOSTS = {
    'windows': ('Windows', 'amd64', release.WINDOWS, 'nrea.exe'),
    'macos': ('Darwin', 'x86_64', release.MACOS, 'nrea'),
    'linux': ('Linux', 'x86_64', release.LINUX, 'nrea'),
}


def check_intel_process():
    probe = ctypes.CDLL(None, use_errno=True).sysctlbyname
    probe.argtypes = (ctypes.c_char_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t),
                      ctypes.c_void_p, ctypes.c_size_t)
    probe.restype = ctypes.c_int
    translated = ctypes.c_int(-1)
    size = ctypes.c_size_t(ctypes.sizeof(translated))
    if probe(b'sysctl.proc_translated', ctypes.byref(translated), ctypes.byref(size), None, 0):
        if ctypes.get_errno() == errno.ENOENT:
            return
        raise RuntimeError('could not determine macOS translation status')
    if size.value != ctypes.sizeof(translated) or translated.value != 0:
        raise RuntimeError('expected native Intel macOS, not a translated process')


def check_windows_process():
    probe = ctypes.WinDLL('kernel32').IsWow64Process2
    probe.argtypes = (ctypes.c_void_p, ctypes.POINTER(ctypes.c_ushort), ctypes.POINTER(ctypes.c_ushort))
    probe.restype = ctypes.c_int
    process = ctypes.c_ushort()
    native = ctypes.c_ushort()
    if not probe(ctypes.c_void_p(-1), ctypes.byref(process), ctypes.byref(native)):
        raise RuntimeError('could not determine native Windows architecture')
    image_file_machine_amd64 = 0x8664
    if process.value != 0 or native.value != image_file_machine_amd64:
        raise RuntimeError('expected native Windows x64, not an emulated process')


def check_host(expected):
    system, machine, asset, name = HOSTS[expected]
    if (platform.system(), platform.machine().lower()) != (system, machine):
        raise RuntimeError(f'expected {system} {machine}, not a cross-build')
    if expected == 'macos':
        check_intel_process()
    elif expected == 'windows':
        check_windows_process()
    return asset, name


def install_build(source, root, asset, tag, *, require_publisher=False):
    output = root / 'private bin'
    output.mkdir(mode=0o700)
    digest = release.binary_digest(source, source.stat().st_size)
    if asset == release.MACOS and not require_publisher:
        checksum = root / 'local.sha256'
        checksum.write_text(f'{digest}  nrea\n', encoding='ascii')
        subprocess.run(['sh', ROOT / 'scripts/install.sh', '--local-binary', source,
                        '--local-checksum', checksum, '--install-dir', output],
                       check=True, timeout=60, capture_output=True)
    else:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        assets = root / 'local set'
        assets.mkdir()
        for name in release.BINARIES:
            if name == asset:
                shutil.copyfile(source, assets / name)
            else:
                (assets / name).write_bytes(b'inert fixture')
        key = Ed25519PrivateKey.generate()
        public = root / 'test-public'
        public.write_bytes(key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
        signature = root / 'test-signature'
        statement = release.publisher_statement(assets, tag)
        signature.write_bytes(Ed25519PrivateKey.generate().sign(statement))
        try:
            install_signed.install(assets, output, tag, tag, public, signature)
        except ValueError as error:
            if str(error) != 'release signature mismatch':
                raise
        else:
            raise RuntimeError('installer accepted a different publisher')
        if any(output.iterdir()):
            raise RuntimeError('rejected publisher left installation state')
        signature.write_bytes(key.sign(statement))
        install_signed.install(assets, output, tag, tag, public, signature)
    installed = output / source.name
    if release.binary_digest(installed, source.stat().st_size) != digest:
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
    if (changed['ok'] is not False or changed['signature_trusted'] is not True
            or changed['files_expected'] != clean['files_expected']
            or changed['files_verified'] != clean['files_verified'] - 1
            or changed['files_modified'] != 1 or changed['files_missing'] != 0
            or changed['files_unexpected'] != 0 or len(changed['issues']) != 1
            or changed['issues'][0]['kind'] != 'modified' or changed['issues'][0]['path'] != 'app.js'):
        raise RuntimeError('expected exactly one changed app.js')
    return clean['files_verified']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('host', choices=HOSTS)
    parser.add_argument('release_dir', type=Path)
    parser.add_argument('--require-publisher', action='store_true',
                        help='require the signed installer even on Intel macOS; never fall back to checksums')
    parser.add_argument('--receipt-dir', type=Path,
                        help='require publisher controls and save a new HOST.json in an existing private directory')
    args = parser.parse_args()
    signed = args.receipt_dir is not None or args.require_publisher or args.host != 'macos'
    asset, name = check_host(args.host)
    version = tomllib.loads((ROOT / 'Cargo.toml').read_text(encoding='utf-8'))['workspace']['package']['version']
    source = args.release_dir.resolve() / name
    if args.receipt_dir is not None:
        metadata.real_directory(args.receipt_dir, 'receipt directory')
        destination = args.receipt_dir / (args.host + '.json')
        metadata.ensure_outside_assets(destination, args.release_dir)
        if destination.exists() or destination.is_symlink():
            parser.error('receipt already exists; use a fresh directory')
        size = metadata.regular_file_info(source, 'checkout binary').st_size
        if not 0 < size <= release.MAX_BINARY:
            parser.error('invalid checkout binary size')
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp).resolve()
        with redirect_stdout(sys.stderr):
            binary, digest = install_build(source, root, asset, 'v' + version, require_publisher=signed)
        count = exercise(binary, root, args.host, version)
        if args.receipt_dir is not None:
            if type(count) is not int or count <= 0:
                raise RuntimeError('invalid verified inventory count')
            for path in (source, binary):
                metadata.regular_file_info(path, 'tested binary')
                if release.binary_digest(path, size) != digest:
                    raise RuntimeError('tested bytes changed during checkout')
    record = json.dumps({'host': args.host, 'arch': 'x86_64', 'version': version,
                         'checkout_sha256': digest, 'verified': count, 'modified_rejected': True,
                         'installer': 'test-signed' if signed else 'local-checksum',
                         'wrong_publisher_rejected': True if signed else None})
    if args.receipt_dir is not None:
        metadata.write_exclusive(destination, (record + '\n').encode('ascii'), mode=0o600)
    print(record)


if __name__ == '__main__':
    main()
