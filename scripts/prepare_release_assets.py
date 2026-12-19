"""Collect and verify the exact allowlisted NREA release assets before upload.

Reads the downloaded GitHub Actions artifacts under ``--dist``, rejects any
unexpected, missing, duplicate or link-like entry, verifies each binary against
its same-release ``.sha256`` file and checks the platform headers of the copied
binaries in a fresh output directory. No network access and no asset execution.
"""
import argparse
import hashlib
import os
import re
import stat
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import install_signed
import release_checks as release
import release_metadata as rm
from release_checks import binary_digest


HEADER_CHECKS = {
    release.LINUX: install_signed.check_elf,
    release.LINUX_AARCH64: install_signed.check_elf_aarch64,
    release.MACOS: install_signed.check_macho,
    release.MACOS_AARCH64: install_signed.check_macho_aarch64,
    release.WINDOWS: install_signed.check_pe,
}
BINARIES = tuple(sorted(release.BINARIES))
EXPECTED_ASSETS = tuple(sorted(name + suffix for name in BINARIES for suffix in ('', '.sha256')))
SHA_LINE_RE = re.compile(r'^([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._-]{0,254})$')
MAX_SHA_FILE = 4096
MAX_DIST_ENTRIES = 64
MAX_DIST_DEPTH = 8
CHUNK = 1024 * 1024


def real_dir(path, label):
    path = Path(path)
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise ValueError(f'missing {label}: {path.name}') from exc
    if rm.is_reparse(info) or stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise ValueError(f'expected a real {label}: {path.name}')
    return path


def copy_exact(source, target, size, created=None):
    with source.open('rb') as src, target.open('xb') as dst:
        if created is not None:
            created[target] = os.fstat(dst.fileno())
        try:
            remaining = size
            while remaining:
                chunk = src.read(min(remaining, CHUNK))
                if not chunk:
                    raise ValueError(f'size changed during copy: {source.name}')
                dst.write(chunk)
                remaining -= len(chunk)
            if src.read(1):
                raise ValueError(f'size changed during copy: {source.name}')
        finally:
            if created is not None:
                dst.flush()
                created[target] = os.fstat(dst.fileno())


def same_output(out, original):
    return os.path.samestat(original, rm.real_directory(out, 'output directory'))


def same_asset(path, original):
    current = rm.regular_file_info(path, 'copied asset')
    return (os.path.samestat(original, current) and current.st_nlink == 1
            and current.st_size == original.st_size and current.st_mtime_ns == original.st_mtime_ns
            and (os.name != 'posix' or current.st_ctime_ns == original.st_ctime_ns))


def rollback(out, original, created):
    for path, info in created.items():
        try:
            if same_output(out, original) and same_asset(path, info):
                path.unlink()
        except (OSError, ValueError):
            pass
    try:
        if same_output(out, original):
            out.rmdir()
    except (OSError, ValueError):
        pass


def parse_sha_file(path, expected_name, *, signed_sha256=None):
    path = Path(path)
    before = rm.regular_file_info(path, 'checksum file')
    raw = rm.read_checked_input(path, before, MAX_SHA_FILE, 'checksum file')
    if len(raw) > MAX_SHA_FILE:
        raise ValueError(f'checksum file too large: {expected_name}')
    if signed_sha256 is not None and hashlib.sha256(raw).hexdigest() != signed_sha256:
        raise ValueError(f'checksum file differs from signed metadata: {expected_name}')
    try:
        text = raw.decode('ascii')
    except UnicodeDecodeError as exc:
        raise ValueError(f'checksum file is not ASCII: {expected_name}') from exc
    if text.endswith('\r\n'):
        text = text[:-2]
    elif text.endswith('\n'):
        text = text[:-1]
    match = SHA_LINE_RE.fullmatch(text)
    if not match:
        raise ValueError(f'malformed checksum file: {expected_name}')
    digest, listed_name = match.groups()
    if listed_name != expected_name:
        raise ValueError(f'checksum file names {listed_name!r}, expected {expected_name!r}')
    return digest


def scan_dist(dist):
    found = {}
    for path in os_walk_no_links(dist):
        rm.regular_file_info(path, 'release asset')
        if path.name in found:
            raise ValueError(f'duplicate release asset: {path.name}')
        found[path.name] = path
    missing = sorted(set(EXPECTED_ASSETS) - set(found))
    if missing:
        raise ValueError(f'missing release asset: {missing[0]}')
    extra = sorted(set(found) - set(EXPECTED_ASSETS))
    if extra:
        raise ValueError(f'unexpected release asset: {extra[0]}')
    return found


def os_walk_no_links(directory):
    root = Path(directory)
    stack = [(root, 0, rm.real_directory(root, 'dist directory'))]
    remaining = MAX_DIST_ENTRIES
    while stack:
        current, depth, expected = stack.pop()
        if not os.path.samestat(expected, rm.real_directory(current, 'artifact directory')):
            raise ValueError('artifact directory changed during collection')
        entries = []
        with os.scandir(current) as listing:
            for item in listing:
                if not remaining:
                    raise ValueError('release tree exceeds entry limit')
                remaining -= 1
                entries.append(current / item.name)
        dirs = []
        for entry in sorted(entries):
            info = entry.lstat()
            if rm.is_reparse(info) or stat.S_ISLNK(info.st_mode):
                raise ValueError(f'link or reparse point is not allowed: {entry.name}')
            if stat.S_ISDIR(info.st_mode):
                if depth >= MAX_DIST_DEPTH:
                    raise ValueError('release tree exceeds directory depth limit')
                dirs.append((entry, depth + 1, info))
            elif stat.S_ISREG(info.st_mode):
                yield entry
            else:
                raise ValueError(f'unsupported entry in dist: {entry.name}')
        stack.extend(reversed(dirs))


def collect(dist_dir, out_dir):
    dist = real_dir(dist_dir, 'dist directory')
    out = Path(out_dir)
    if out.exists() or out.is_symlink():
        raise ValueError('output directory must not already exist')
    found = scan_dist(dist)
    sizes = {}
    expected_digests = {}
    for binary in BINARIES:
        sidecar = binary + '.sha256'
        sizes[binary] = rm.regular_file_info(found[binary], 'binary').st_size
        if not 0 < sizes[binary] <= rm.MAX_ASSET:
            raise ValueError(f'invalid asset size: {binary}')
        sizes[sidecar] = rm.regular_file_info(found[sidecar], 'checksum file').st_size
        if not 0 < sizes[sidecar] <= MAX_SHA_FILE:
            raise ValueError(f'invalid checksum size: {sidecar}')
        expected = parse_sha_file(found[sidecar], binary)
        actual = binary_digest(found[binary], sizes[binary])
        if actual != expected:
            raise ValueError(f'SHA-256 mismatch for release asset: {binary}')
        expected_digests[binary] = expected
    out.mkdir(mode=0o700, parents=False, exist_ok=False)
    original = rm.real_directory(out, 'output directory')
    created = {}
    try:
        for name in EXPECTED_ASSETS:
            if not same_output(out, original):
                raise ValueError('release output changed during collection')
            copy_exact(found[name], out / name, sizes[name], created)
        for binary, expected in expected_digests.items():
            if binary_digest(out / binary, sizes[binary]) != expected:
                raise ValueError(f'copied release asset does not match checksum: {binary}')
            sidecar = out / (binary + '.sha256')
            if parse_sha_file(sidecar, binary) != expected:
                raise ValueError(f'copied checksum file changed: {binary}')
            try:
                HEADER_CHECKS[binary](out / binary)
            except ValueError as exc:
                raise ValueError(f'platform header mismatch for {binary}: {exc}') from exc
        if (not same_output(out, original) or any(entry not in created for entry in out.iterdir())
                or not all(same_asset(path, info) for path, info in created.items())):
            raise ValueError('release output changed during collection')
    except BaseException:
        rollback(out, original, created)
        raise
    return list(EXPECTED_ASSETS)


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--dist', required=True, type=Path)
    parser.add_argument('--out-dir', required=True, type=Path)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        names = collect(args.dist, args.out_dir)
    except (ValueError, OSError) as exc:
        print(f'Release asset preparation failed: {exc}', file=sys.stderr)
        return 1
    print(f'Collected {len(names)} verified release asset(s)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
