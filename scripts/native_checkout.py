"""CI only: install and exercise a trusted NREA checkout build, never a download."""
import argparse
import json
import ctypes
import errno
from pathlib import Path
import platform
import shutil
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


def install_build(source, root, asset, tag):
    output = root / 'private bin'
    output.mkdir(mode=0o700)
    digest = release.binary_digest(source, source.stat().st_size)
    if asset == release.MACOS:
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
        signature.write_bytes(key.sign(release.publisher_statement(assets, tag)))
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
