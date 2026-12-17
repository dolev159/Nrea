"""Install a local signed NREA release on x86-64 Linux, macOS or Windows without execution."""
import argparse
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import platform
import re
import stat
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_checks as release


STATE = '.nrea-accepted'


def is_reparse(info):
    return bool(getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def check_download_mark(path):
    if sys.platform == 'darwin':
        result = subprocess.run(['/usr/bin/xattr', path.absolute()], capture_output=True, timeout=10)
        if result.returncode or b'com.apple.quarantine' in result.stdout.splitlines():
            raise ValueError('cannot rule out a quarantined asset')
    if sys.platform == 'win32':
        try:
            with open(str(path) + ':Zone.Identifier', 'rb'):
                raise ValueError('refusing to copy a zone-marked asset')
        except FileNotFoundError:
            return


def stage_release(assets, staged, selected):
    hashes = {}
    for name in release.BINARIES:
        path = assets / name
        info = path.lstat()
        if is_reparse(info) or not stat.S_ISREG(info.st_mode):
            raise ValueError(f'expected regular file: {name}')
        size = info.st_size
        if not 0 < size <= release.MAX_BINARY:
            raise ValueError(f'invalid binary size: {name}')
        if name == selected:
            check_download_mark(path)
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


def check_macho(staged):
    with staged.open('rb') as stream:
        header = stream.read(32)
    if len(header) == 32:
        magic, cpu, _, kind, count, size = struct.unpack_from('<6I', header)
        if (magic == 0xfeedfacf and cpu == 0x01000007 and kind == 2 and count > 0
                and count * 8 <= size <= staged.stat().st_size - 32 and size % 8 == 0):
            return
    raise ValueError('expected a thin x86-64 Mach-O executable header')


def check_pe(staged):
    size = staged.stat().st_size
    with staged.open('rb') as stream:
        dos = stream.read(64)
        offset = int.from_bytes(dos[60:64], 'little')
        if dos[:2] == b'MZ' and 64 <= offset <= size - 26:
            stream.seek(offset)
            signature, machine, sections, optional, flags, magic = struct.unpack('<4sHH12xHHH', stream.read(26))
            if (signature == b'PE\0\0' and machine == 0x8664 and magic == 0x20b
                    and flags & 0x2002 == 2 and 1 <= sections <= 96 and optional >= 112
                    and offset + 24 + optional + 40 * sections <= size):
                return
    raise ValueError('expected an x86-64 PE32+ executable header, not a DLL')


def installed_file(path, label):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if is_reparse(info) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError(f'unsafe {label}')
    if sys.platform == 'win32':
        check_windows_acl(path)
    return True


def check_floor(binary, tag, fingerprint):
    state = binary.parent / STATE
    installed = installed_file(binary, 'destination')
    if not installed_file(state, 'version record'):
        if installed:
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


def check_windows_acl(path):
    try:
        import win32api
        import win32con
        import win32security as security
    except ImportError as exc:
        raise ValueError('Windows installation requires pywin32') from exc
    try:
        process = security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
        user = security.GetTokenInformation(process, security.TokenUser)[0]
        trusted = (user, security.CreateWellKnownSid(security.WinLocalSystemSid),
                   security.CreateWellKnownSid(security.WinBuiltinAdministratorsSid))
        descriptor = security.GetFileSecurity(str(path), security.OWNER_SECURITY_INFORMATION |
                                              security.DACL_SECURITY_INFORMATION)
        acl = descriptor.GetSecurityDescriptorDacl()
        if descriptor.GetSecurityDescriptorOwner() not in trusted or acl is None or not acl.GetAceCount():
            raise ValueError('expected private Windows ownership and permissions')
        for index in range(acl.GetAceCount()):
            entry = acl.GetAce(index)
            if entry[0][0] != security.ACCESS_ALLOWED_ACE_TYPE or entry[2] not in trusted:
                raise ValueError('expected a private Windows access list')
    except win32api.error as exc:
        raise ValueError('cannot verify Windows permissions') from exc


@contextmanager
def locked_directory(output, windows):
    info = output.lstat()
    if is_reparse(info) or not stat.S_ISDIR(info.st_mode):
        raise ValueError('expected a dedicated installation directory, not a link')
    if windows:
        check_windows_acl(output)
        lock = output / '.nrea-installing'
        lock.mkdir(mode=0o700)
        try:
            yield None
        finally:
            lock.rmdir()
        return
    import fcntl
    if info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError('expected a private directory owned by the installing user')
    directory = os.open(output, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield directory
    finally:
        os.close(directory)


def install(assets, output, tag, minimum, public_key, signature):
    targets = {
        ('Linux', 'x86_64'): (release.LINUX, 'nrea', check_elf),
        ('Darwin', 'x86_64'): (release.MACOS, 'nrea', check_macho),
        ('Windows', 'amd64'): (release.WINDOWS, 'nrea.exe', check_pe),
    }
    host = platform.system(), platform.machine().lower()
    if host not in targets:
        raise ValueError('signed installer requires x86-64 Linux, macOS or Windows')
    selected, name, check_header = targets[host]
    windows = selected == release.WINDOWS
    release.stable_version(tag)
    release.stable_version(minimum)
    with locked_directory(output, windows) as directory:
        with TemporaryDirectory(dir=output) as temp:
            if windows:
                check_windows_acl(Path(temp))
            staged = Path(temp) / name
            hashes = stage_release(assets, staged, selected)
            release.authenticate(tag, hashes, public_key, signature, minimum)
            check_header(staged)
            fingerprint = hashlib.sha256(release.statement(tag, hashes)).hexdigest()
            binary = output / name
            check_floor(binary, tag, fingerprint)
            if not windows:
                staged.chmod(0o700)
            record = Path(temp) / STATE
            with record.open('xb') as stream:
                stream.write(f'{tag} {fingerprint}\n'.encode('ascii'))
                stream.flush()
                os.fsync(stream.fileno())
            if windows:
                for path in (staged, record):
                    check_windows_acl(path)
            for path in (record, staged):
                os.replace(path, output / path.name)
                if directory is not None:
                    os.fsync(directory)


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
    except (ValueError, OSError, subprocess.TimeoutExpired) as error:
        sys.exit(f'Installation failed: {error}')
    print(f'Installed NREA {args.version}; binary not executed')
