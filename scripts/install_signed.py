"""Install a local signed NREA release into a dedicated, trusted Linux x86-64 directory."""
import argparse
import hashlib
import os
from pathlib import Path
import platform
import re
import stat
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_checks as release


STATE = '.nrea-accepted'


def stage_release(assets, staged):
    hashes = {}
    for name in release.BINARIES:
        path = assets / name
        if not stat.S_ISREG(path.lstat().st_mode):
            raise ValueError(f'expected regular file: {name}')
        size = path.stat().st_size
        if not 0 < size <= release.MAX_BINARY:
            raise ValueError(f'invalid binary size: {name}')
        if name == release.LINUX:
            with path.open('rb') as source, staged.open('xb') as target:
                remaining = size
                while remaining:
                    chunk = source.read(min(remaining, 1024 * 1024))
                    if not chunk:
                        raise ValueError('short read during staging')
                    target.write(chunk)
                    remaining -= len(chunk)
                if source.read(1):
                    raise ValueError('binary grew during staging')
                target.flush()
                os.fsync(target.fileno())
            path = staged
        hashes[name] = release.binary_digest(path, size)
    return hashes


def check_elf(staged):
    with staged.open('rb') as stream:
        header = stream.read(64)
    if (len(header) != 64 or header[:7] != b'\x7fELF\x02\x01\x01'
            or header[16:18] not in (b'\x02\0', b'\x03\0') or header[18:20] != b'\x3e\0'):
        raise ValueError('expected a little-endian x86-64 ELF executable or PIE header')


def check_floor(output, tag, fingerprint):
    binary = output / 'nrea'
    state = output / STATE
    if binary.is_symlink() or (binary.exists() and not binary.is_file()):
        raise ValueError('unsafe destination')
    if state.is_symlink() or (state.exists() and not state.is_file()):
        raise ValueError('unsafe version record')
    if not state.exists():
        if binary.exists():
            raise ValueError('refusing to replace an untracked installation')
        return
    with state.open('rb') as stream:
        record = stream.read(129)
    match = re.fullmatch(rb'(v[0-9.]{5,29}) ([0-9a-f]{64})\n', record)
    if not match:
        raise ValueError('invalid version record')
    previous = match[1].decode('ascii')
    if release.stable_version(tag) < release.stable_version(previous):
        raise ValueError('rollback below the accepted version')
    if previous == tag and fingerprint != match[2].decode('ascii'):
        raise ValueError('different release for an already accepted version')


def install(assets, output, tag, minimum, public_key, signature):
    if (platform.system(), platform.machine()) != ('Linux', 'x86_64'):
        raise ValueError('signed installer requires Linux x86-64')
    import fcntl

    release.stable_version(tag)
    release.stable_version(minimum)
    if output.is_symlink() or not output.is_dir():
        raise ValueError('create a dedicated installation directory first')
    info = output.stat()
    if info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError('expected a private directory owned by the installing user')
    directory = os.open(output, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with TemporaryDirectory(dir=output) as temp:
            staged = Path(temp) / 'nrea'
            hashes = stage_release(assets, staged)
            release.authenticate(tag, hashes, public_key, signature, minimum)
            check_elf(staged)
            fingerprint = hashlib.sha256(release.statement(tag, hashes)).hexdigest()
            check_floor(output, tag, fingerprint)
            staged.chmod(0o700)
            record = Path(temp) / STATE
            with record.open('xb') as stream:
                stream.write(f'{tag} {fingerprint}\n'.encode('ascii'))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(record, output / STATE)
            os.fsync(directory)
            os.replace(staged, output / 'nrea')
            os.fsync(directory)
    finally:
        os.close(directory)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('assets', type=Path)
    parser.add_argument('--install-dir', type=Path, required=True)
    parser.add_argument('--version', required=True)
    parser.add_argument('--minimum-tag', required=True)
    parser.add_argument('--publisher-key', type=Path, required=True)
    parser.add_argument('--signature', type=Path, required=True)
    args = parser.parse_args()
    try:
        install(args.assets, args.install_dir, args.version, args.minimum_tag, args.publisher_key, args.signature)
    except (ValueError, OSError) as error:
        sys.exit(f'Installation failed: {error}')
    print(f'Installed NREA {args.version}; binary not executed')
