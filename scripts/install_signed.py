"""Install a local signed NREA release on x86-64 Linux, macOS or Windows without execution."""
import argparse
from contextlib import contextmanager
from functools import partial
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
from receipt_options import Once
import release_checks as release
import release_metadata
import release_ledger


STATE = '.nrea-accepted'
BACKUP = '.nrea-previous'
BACKUP_MAGIC = b'nrea-previous-v1\n'
RECORD_RE = re.compile(rb'(v[0-9.]{5,29}) ([0-9a-f]{64})(?: ([0-9a-f]{64}))?\n')
BACKUP_RECORD_RE = re.compile(rb'(v[0-9.]{5,29}) ([0-9a-f]{64}) ([0-9a-f]{64})')
MAX_RECORD_READ = 163
MAX_BACKUP_LINE = 161
MAX_BACKUP_HEADER = len(BACKUP_MAGIC) + MAX_BACKUP_LINE


def is_reparse(info):
    return bool(getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


class DownloadMarkedError(ValueError):
    """The platform reported a download mark, not an inspection failure."""


def check_download_mark(path):
    if sys.platform == 'darwin':
        result = subprocess.run(['/usr/bin/xattr', path.absolute()], capture_output=True, timeout=10)
        if result.returncode:
            raise ValueError('cannot rule out a quarantined asset')
        if b'com.apple.quarantine' in result.stdout.splitlines():
            raise DownloadMarkedError('refusing to copy a quarantined asset')
    if sys.platform == 'win32':
        try:
            with open(str(path) + ':Zone.Identifier', 'rb'):
                raise DownloadMarkedError('refusing to copy a zone-marked asset')
        except FileNotFoundError:
            return


def check_staging_source(before, current, times=True):
    # Compare timestamps only between snapshots of the same kind (path-to-path or
    # handle-to-handle): on Windows a path lstat and a handle fstat of the same
    # unchanged file can disagree on ctime and on the extension-derived mode bits.
    if (not os.path.samestat(before, current) or is_reparse(current)
            or not stat.S_ISREG(current.st_mode) or current.st_size != before.st_size
            or (times and (current.st_mtime_ns != before.st_mtime_ns
                           or current.st_ctime_ns != before.st_ctime_ns))):
        raise ValueError('selected asset changed during staging')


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
            flags = (os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0)
                     | getattr(os, 'O_NONBLOCK', 0))
            with os.fdopen(os.open(path, flags), 'rb') as source, staged.open('xb') as target:
                opened = os.fstat(source.fileno())
                check_staging_source(info, opened, times=False)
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
                check_staging_source(opened, os.fstat(source.fileno()))
                check_staging_source(info, path.lstat())
                check_download_mark(path)
                check_staging_source(info, path.lstat())
            path = staged
        hashes[name] = release.binary_digest(path, size)
    return hashes


def check_elf(staged, machine=b'\x3e\0'):
    with staged.open('rb') as stream:
        header = stream.read(64)
    if (len(header) != 64 or header[:7] != b'\x7fELF\x02\x01\x01'
            or header[16:18] not in (b'\x02\0', b'\x03\0') or header[18:20] != machine):
        label = 'AArch64' if machine == b'\xb7\0' else 'x86-64'
        raise ValueError(f'expected a little-endian {label} ELF executable or PIE header')


def check_elf_aarch64(staged):
    check_elf(staged, b'\xb7\0')


def check_macho(staged, cpu_type=0x01000007):
    with staged.open('rb') as stream:
        header = stream.read(32)
    if len(header) == 32:
        magic, cpu, _, kind, count, size = struct.unpack_from('<6I', header)
        if (magic == 0xfeedfacf and cpu == cpu_type and kind == 2 and count > 0
                and count * 8 <= size <= staged.stat().st_size - 32 and size % 8 == 0):
            return
    label = 'arm64' if cpu_type == 0x0100000c else 'x86-64'
    raise ValueError(f'expected a thin {label} Mach-O executable header')


def check_macho_aarch64(staged):
    check_macho(staged, 0x0100000c)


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


def prepare_activation(staged, expected_hash, windows):
    before = staged.lstat()
    if (is_reparse(before) or not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
            or not 0 < before.st_size <= release.MAX_BINARY):
        raise ValueError('unsafe staged binary')
    if windows:
        check_windows_acl(staged)
    check_download_mark(staged)
    if release.binary_digest(staged, before.st_size) != expected_hash:
        raise ValueError('staged binary digest mismatch')
    check_staging_source(before, staged.lstat())
    if not windows:
        with os.fdopen(os.open(staged, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
            check_staging_source(before, os.fstat(stream.fileno()))
            os.fchmod(stream.fileno(), 0o700)
            before = os.fstat(stream.fileno())
    check_staging_source(before, staged.lstat())
    return before


def load_state(directory):
    state = directory / STATE
    if not installed_file(state, 'version record'):
        return None
    with state.open('rb') as stream:
        record = stream.read(MAX_RECORD_READ)
    match = RECORD_RE.fullmatch(record)
    if not match:
        raise ValueError('invalid version record')
    tag = match[1].decode('ascii')
    release.stable_version(tag)
    return (tag, match[2].decode('ascii'), match[3].decode('ascii') if match[3] else None)


def check_floor(binary, tag, fingerprint):
    installed = installed_file(binary, 'destination')
    accepted = load_state(binary.parent)
    if accepted is None:
        if installed:
            raise ValueError('refusing to replace an untracked installation')
        return None
    previous = accepted[0]
    if release.stable_version(tag) < release.stable_version(previous):
        raise ValueError('rollback below the accepted version')
    if previous == tag and fingerprint != accepted[1]:
        raise ValueError('different release for an already accepted version')
    return accepted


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


def read_backup_header(path):
    info = path.lstat()
    size = info.st_size
    if not 0 < size <= MAX_BACKUP_HEADER + release.MAX_BINARY:
        raise ValueError('invalid previous backup size')
    with path.open('rb') as stream:
        if stream.read(len(BACKUP_MAGIC)) != BACKUP_MAGIC:
            raise ValueError('invalid previous backup header')
        line = stream.read(MAX_BACKUP_LINE + 1)
    end = line.find(b'\n')
    if end < 0 or end + 1 > MAX_BACKUP_LINE:
        raise ValueError('invalid previous backup header')
    match = BACKUP_RECORD_RE.fullmatch(line[:end])
    if not match:
        raise ValueError('invalid previous backup header')
    tag = match[1].decode('ascii')
    release.stable_version(tag)
    offset = len(BACKUP_MAGIC) + end + 1
    payload = size - offset
    if not 0 < payload <= release.MAX_BINARY:
        raise ValueError('invalid previous backup size')
    return tag, match[2].decode('ascii'), match[3].decode('ascii'), offset, payload


def digest_regular(path, size):
    hasher = hashlib.sha256()
    with path.open('rb') as stream:
        remaining = size
        while remaining:
            chunk = stream.read(min(remaining, 1024 * 1024))
            if not chunk:
                raise ValueError('short read of installed binary')
            hasher.update(chunk)
            remaining -= len(chunk)
        if stream.read(1):
            raise ValueError('installed binary grew while reading')
    return hasher.hexdigest()


def verify_backup_payload(path, offset, payload, expected_hash):
    hasher = hashlib.sha256()
    with path.open('rb') as stream:
        stream.seek(offset)
        remaining = payload
        while remaining:
            chunk = stream.read(min(remaining, 1024 * 1024))
            if not chunk:
                raise ValueError('truncated previous backup')
            hasher.update(chunk)
            remaining -= len(chunk)
        if stream.read(1):
            raise ValueError('previous backup grew')
    if hasher.hexdigest() != expected_hash:
        raise ValueError('previous backup digest mismatch')


def extract_backup_payload(path, offset, payload, expected_hash, target):
    hasher = hashlib.sha256()
    check_download_mark(path)
    with path.open('rb') as source, target.open('xb') as out:
        source.seek(offset)
        remaining = payload
        while remaining:
            chunk = source.read(min(remaining, 1024 * 1024))
            if not chunk:
                raise ValueError('truncated previous backup')
            hasher.update(chunk)
            out.write(chunk)
            remaining -= len(chunk)
        if source.read(1):
            raise ValueError('previous backup grew')
        if hasher.hexdigest() != expected_hash:
            raise ValueError('previous backup digest mismatch')
        out.flush()
        os.fsync(out.fileno())
    check_download_mark(path)


def validate_backup(directory, accepted):
    path = directory / BACKUP
    if not installed_file(path, 'previous backup'):
        return None
    if accepted is None:
        raise ValueError('unexpected previous backup without a version record')
    tag, fingerprint, binary_hash, offset, payload = read_backup_header(path)
    if release.stable_version(tag) > release.stable_version(accepted[0]):
        raise ValueError('invalid previous backup version')
    verify_backup_payload(path, offset, payload, binary_hash)
    return (tag, fingerprint, binary_hash)


def write_backup(temp, tag, fingerprint, binary_hash, source, size, windows):
    target = Path(temp) / BACKUP
    hasher = hashlib.sha256()
    check_download_mark(source)
    with source.open('rb') as origin, target.open('xb') as stream:
        stream.write(BACKUP_MAGIC)
        stream.write(f'{tag} {fingerprint} {binary_hash}\n'.encode('ascii'))
        remaining = size
        while remaining:
            chunk = origin.read(min(remaining, 1024 * 1024))
            if not chunk:
                raise ValueError('short read while backing up installed binary')
            hasher.update(chunk)
            stream.write(chunk)
            remaining -= len(chunk)
        if origin.read(1):
            raise ValueError('installed binary grew while backing up')
        if hasher.hexdigest() != binary_hash:
            raise ValueError('installed binary changed while backing up')
        stream.flush()
        os.fsync(stream.fileno())
    check_download_mark(source)
    if not windows:
        target.chmod(0o600)
    else:
        check_windows_acl(target)
    return target


def prepare_backup(output, temp, accepted, binary, new_hash, windows):
    existing = validate_backup(output, accepted)
    if accepted is None:
        return None
    if not installed_file(binary, 'destination'):
        return None
    size = binary.lstat().st_size
    if not 0 < size <= release.MAX_BINARY:
        return None
    current = digest_regular(binary, size)
    if accepted[2] is not None:
        if current == accepted[2]:
            if current == new_hash:
                return None
            return write_backup(temp, accepted[0], accepted[1], current, binary, size, windows)
        if existing is not None and existing[2] == current:
            return None
        return None
    if existing is not None and existing[2] == current:
        return None
    return write_backup(temp, accepted[0], accepted[1], current, binary, size, windows)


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


def snapshot_metadata(source, directory):
    source = Path(source)
    before = release_metadata.regular_file_info(source, 'metadata JSON')
    limit = release_metadata.MAX_METADATA
    if before.st_size > limit:
        raise ValueError('metadata JSON exceeds size limit')
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    with os.fdopen(os.open(source, flags), 'rb') as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(before, opened):
            raise ValueError('metadata changed before staging')
        raw = stream.read(limit + 1)
    if len(raw) != before.st_size:
        raise ValueError('metadata size changed during staging')
    snapshot = Path(directory) / 'metadata.json'
    release_metadata.write_exclusive(snapshot, raw, mode=0o600)
    return snapshot


def select_target():
    targets = {
        ('Linux', 'x86_64'): (release.LINUX, 'nrea', check_elf),
        ('Linux', 'amd64'): (release.LINUX, 'nrea', check_elf),
        ('Linux', 'aarch64'): (release.LINUX_AARCH64, 'nrea', check_elf_aarch64),
        ('Linux', 'arm64'): (release.LINUX_AARCH64, 'nrea', check_elf_aarch64),
        ('Darwin', 'x86_64'): (release.MACOS, 'nrea', check_macho),
        ('Darwin', 'arm64'): (release.MACOS_AARCH64, 'nrea', check_macho_aarch64),
        ('Darwin', 'aarch64'): (release.MACOS_AARCH64, 'nrea', check_macho_aarch64),
        ('Windows', 'amd64'): (release.WINDOWS, 'nrea.exe', check_pe),
    }
    host = platform.system(), platform.machine().lower()
    if host not in targets:
        raise ValueError('signed installer requires Linux, macOS, or Windows x86-64, plus Linux/macOS aarch64')
    return targets[host]


class MetadataFloorUpdateError(ValueError):
    """Activation completed but the separately stored metadata floor was not confirmed."""


def install(assets, output, tag, minimum, public_key, signature, metadata=None, metadata_now=None, revocation_list=None, revocation_public_key=None, metadata_floor=None, metadata_keyring=None, revocation_keyring=None, metadata_ledger=None, metadata_ledger_public_key=None, metadata_ledger_keyring=None, metadata_ledger_require_latest=False, metadata_ledger_expected_head=None):
    if metadata is None and (any(value is not None for value in (metadata_now, revocation_list, revocation_public_key, metadata_floor, metadata_keyring, revocation_keyring, metadata_ledger, metadata_ledger_public_key, metadata_ledger_keyring, metadata_ledger_expected_head)) or metadata_ledger_require_latest):
        raise ValueError('metadata, revocation and freshness floor options require release metadata')
    if revocation_public_key is not None and revocation_list is None:
        raise ValueError('revocation public key requires a revocation list')
    if revocation_keyring is not None and revocation_list is None:
        raise ValueError('revocation keyring requires a revocation list')
    if revocation_public_key is not None and revocation_keyring is not None:
        raise ValueError('use either a revocation public key or a keyring, not both')
    if metadata_ledger_public_key is not None and metadata_ledger_keyring is not None:
        raise ValueError('use either a metadata ledger public key or a metadata ledger keyring, not both')
    if (metadata_ledger_public_key is not None or metadata_ledger_keyring is not None) and metadata_ledger is None:
        raise ValueError('metadata ledger trust options require --metadata-ledger')
    if metadata_ledger_expected_head is not None and metadata_ledger is None:
        raise ValueError('metadata ledger checkpoint requires --metadata-ledger')
    if metadata_ledger_require_latest and metadata_ledger is None:
        raise ValueError('metadata ledger require-latest requires --metadata-ledger')
    if metadata_ledger is not None and metadata_ledger_public_key is None and metadata_ledger_keyring is None:
        raise ValueError('metadata ledger requires a trusted public key or keyring')
    selected, name, check_header = select_target()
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
            if metadata is not None:
                if metadata_ledger is not None:
                    metadata = snapshot_metadata(metadata, temp)
                metadata_doc = release_metadata.verify_metadata_file(
                    metadata, assets, None if metadata_keyring is not None else public_key,
                    now=metadata_now, min_tag=minimum,
                    revocation_list=revocation_list, revocation_public_key=revocation_public_key,
                    floor_file=metadata_floor, floor_require_exists=True,
                    keyring_path=metadata_keyring, revocation_keyring_path=revocation_keyring,
                )
                if metadata_doc['tag'] != tag:
                    raise ValueError('release metadata tag does not match requested release tag')
                covered = {item['name']: item['sha256'] for item in metadata_doc['assets']}
                if any(covered.get(name) != digest for name, digest in hashes.items()):
                    raise ValueError('release metadata does not match the authenticated binary set')
                if metadata_ledger is not None:
                    release_ledger.verify_ledger_file(
                        metadata_ledger, metadata_ledger_public_key,
                        keyring_path=metadata_ledger_keyring, metadata=metadata,
                        require_latest=metadata_ledger_require_latest, expected_head=metadata_ledger_expected_head,
                    )
            check_header(staged)
            fingerprint = hashlib.sha256(release.statement(tag, hashes)).hexdigest()
            binary = output / name
            accepted = check_floor(binary, tag, fingerprint)
            backup = prepare_backup(output, temp, accepted, binary, hashes[selected], windows)
            record = Path(temp) / STATE
            with record.open('xb') as stream:
                stream.write(f'{tag} {fingerprint} {hashes[selected]}\n'.encode('ascii'))
                stream.flush()
                os.fsync(stream.fileno())
            ready = prepare_activation(staged, hashes[selected], windows)
            if windows:
                check_windows_acl(record)
            if backup is not None:
                os.replace(backup, output / BACKUP)
                if directory is not None:
                    os.fsync(directory)
            for path in (record, staged):
                check_staging_source(ready, staged.lstat())
                os.replace(path, output / path.name)
                if directory is not None:
                    os.fsync(directory)
            if metadata is not None and metadata_floor is not None:
                try:
                    release_metadata.record_metadata_floor(metadata_floor, metadata_doc)
                except (ValueError, OSError) as error:
                    raise MetadataFloorUpdateError(
                        f'NREA {tag} activated but metadata freshness floor update failed: {error}. '
                        'Do not run the binary. Check the floor and retry the same verified release.'
                    ) from error


def rollback(output):
    selected, name, check_header = select_target()
    windows = selected == release.WINDOWS
    with locked_directory(output, windows) as directory:
        accepted = load_state(output)
        if accepted is None:
            raise ValueError('no accepted version record to roll back')
        backup_path = output / BACKUP
        if not installed_file(backup_path, 'previous backup'):
            raise ValueError('no previous backup to restore')
        tag, fingerprint, binary_hash, offset, payload = read_backup_header(backup_path)
        if release.stable_version(tag) > release.stable_version(accepted[0]):
            raise ValueError('invalid previous backup version')
        binary = output / name
        installed_file(binary, 'destination')
        with TemporaryDirectory(dir=output) as temp:
            if windows:
                check_windows_acl(Path(temp))
            staged = Path(temp) / name
            extract_backup_payload(backup_path, offset, payload, binary_hash, staged)
            check_header(staged)
            prepare_activation(staged, binary_hash, windows)
            os.replace(staged, binary)
            if directory is not None:
                os.fsync(directory)
    return tag


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('assets', type=Path, nargs='?')
    option = partial(parser.add_argument, action=Once)
    option('--install-dir', type=Path, required=True)
    option('--version')
    option('--minimum-tag')
    option('--publisher-key', type=Path)
    option('--signature', type=Path)
    option('--metadata', type=Path, help='optional signed release metadata JSON to verify')
    option('--metadata-now', help='UTC timestamp for validity checks (requires --metadata)')
    option('--revocation-list', type=Path, help='revocation list JSON (v1 unsigned or v2 signed; requires --metadata)')
    option('--revocation-public-key', type=Path, help='trusted Ed25519 public key (requires --metadata and --revocation-list v2)')
    option('--metadata-floor', type=Path, help='persisted freshness floor file (requires --metadata)')
    option('--metadata-keyring', type=Path, help='nrea-release-keyring-v1 JSON (requires --metadata)')
    option('--revocation-keyring', type=Path, help='trusted keyring for signer rotation (requires --metadata and --revocation-list v2)')
    option('--metadata-ledger', type=Path, help='optional local signed transparency ledger JSONL requiring metadata membership')
    option('--metadata-ledger-public-key', type=Path, help='trusted Ed25519 public key for the metadata ledger')
    option('--metadata-ledger-keyring', type=Path, help='trusted nrea-release-keyring-v1 JSON for ledger signer rotation')
    parser.add_argument('--metadata-ledger-require-latest', action='store_true', help='require the metadata to be the latest ledger entry')
    option('--metadata-ledger-expected-head', metavar='SHA256',
           help='require an independently trusted exact ledger head before activation')
    parser.add_argument('--rollback', action='store_true')
    args = parser.parse_args()
    if args.rollback:
        if args.metadata_ledger_require_latest or any(value is not None for value in (
                args.assets, args.version, args.minimum_tag, args.publisher_key, args.signature,
                args.metadata, args.metadata_now, args.revocation_list, args.revocation_public_key,
                args.metadata_floor, args.metadata_keyring, args.revocation_keyring, args.metadata_ledger,
                args.metadata_ledger_public_key, args.metadata_ledger_keyring, args.metadata_ledger_expected_head)):
            parser.error('--rollback does not accept release inputs')
        try:
            tag = rollback(args.install_dir)
        except (ValueError, OSError, subprocess.TimeoutExpired) as error:
            sys.exit(f'Rollback failed: {error}')
        print(f'Restored NREA {tag} from the previous backup; binary not executed')
    else:
        missing = [option for option, value in (
            ('assets', args.assets), ('--version', args.version),
            ('--minimum-tag', args.minimum_tag), ('--publisher-key', args.publisher_key),
            ('--signature', args.signature)) if value is None]
        if missing:
            parser.error('the following arguments are required: ' + ', '.join(missing))
        try:
            install(args.assets, args.install_dir, args.version, args.minimum_tag,
                    args.publisher_key, args.signature, metadata=args.metadata,
                    metadata_now=args.metadata_now, revocation_list=args.revocation_list,
                    revocation_public_key=args.revocation_public_key, metadata_floor=args.metadata_floor,
                    metadata_keyring=args.metadata_keyring, revocation_keyring=args.revocation_keyring,
                    metadata_ledger=args.metadata_ledger,
                    metadata_ledger_public_key=args.metadata_ledger_public_key,
                    metadata_ledger_keyring=args.metadata_ledger_keyring,
                    metadata_ledger_require_latest=args.metadata_ledger_require_latest,
                    metadata_ledger_expected_head=args.metadata_ledger_expected_head)
        except MetadataFloorUpdateError as error:
            sys.exit(str(error))
        except (ValueError, OSError, subprocess.TimeoutExpired) as error:
            sys.exit(f'Installation failed: {error}')
        print(f'Installed NREA {args.version}; binary not executed')
