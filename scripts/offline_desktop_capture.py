"""Build and exercise a trusted desktop checkout with a private offline wheelhouse."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import release_metadata as metadata


def require_checkout(commit):
    if not re.fullmatch('[0-9a-f]{40}', commit):
        raise ValueError('supply the full approved commit')
    head = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, timeout=30).strip()
    dirty = subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=all', '--ignored'],
                                    cwd=ROOT, timeout=30)
    if head != commit.encode('ascii') or dirty:
        raise ValueError('use a pristine checkout of the approved commit, including ignored files')


def require_host(host):
    if sys.implementation.name != 'cpython' or sys.version_info[:2] != (3, 13) or sys.maxsize <= 2**32:
        raise ValueError('require native x64 CPython 3.13')
    if not (HERE / 'desktop_preflight.py').is_file():
        raise ValueError('integrate the desktop preflight first')
    import native_checkout
    for helper in ('check_intel_process', 'check_windows_process', 'signed_inventory', 'snapshot_build'):
        if not callable(getattr(native_checkout, helper, None)):
            raise ValueError('integrate native checkout controls first')
    native_checkout.check_host(host)


def snapshot_lock(args, lock):
    if args.host == 'macos':
        if not args.intel_lock or not args.approved_sha256:
            raise ValueError('require an approved Intel lock and digest')
        from check_intel_pins import check
        check(args.intel_lock, args.approved_sha256, lock)
    else:
        if args.intel_lock is not None or args.approved_sha256 is not None:
            raise ValueError('Intel pins cannot be used on Windows')
        metadata.write_exclusive(lock, (HERE / 'signed-desktop-requirements.txt').read_bytes(), mode=0o600)


def collect(args, work):
    require_checkout(args.commit)
    require_host(args.host)
    metadata.real_directory(args.wheels, 'wheelhouse')
    metadata.real_directory(args.out, 'private output directory')
    if any(args.out.iterdir()):
        raise ValueError('require an empty private output directory')
    lock = work / 'approved.txt'
    snapshot_lock(args, lock)
    env = work / 'env'
    python = env / ('Scripts/python.exe' if os.name == 'nt' else 'bin/python')
    isolated = [str(python), '-I', '-B']
    pip = [*isolated, '-m', 'pip', '--isolated', '--disable-pip-version-check']
    target = work / 'target'

    def run(command, timeout=180):
        subprocess.run(command, cwd=ROOT, check=True, timeout=timeout)

    run([sys.executable, '-I', '-B', '-m', 'venv', str(env)])
    run([*pip, 'install', '--no-index', '--no-cache-dir', '--no-deps', '--only-binary=:all:',
         '--require-hashes', '--find-links', str(args.wheels.absolute()), '-r', str(lock)])
    run([*pip, 'check'])
    run([*isolated, str(HERE / 'desktop_preflight.py'), args.host])
    run(['cargo', 'build', '--frozen', '--release', '--target-dir', str(target), '-p', 'nrea-cli'], 1200)
    require_checkout(args.commit)
    run([str(python), '-E', '-s', '-B', str(HERE / 'native_checkout.py'),
         args.host, str(target / 'release'), '--require-publisher', '--receipt-dir', str(args.out.absolute())], 600)
    metadata.regular_file_info(args.out / (args.host + '.json'), 'new receipt')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('host', choices=('macos', 'windows'))
    parser.add_argument('--commit', required=True)
    parser.add_argument('--wheels', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--intel-lock', type=Path)
    parser.add_argument('--approved-sha256')
    args = parser.parse_args(argv)
    try:
        with tempfile.TemporaryDirectory() as directory:
            collect(args, Path(directory).resolve())
    except (ImportError, OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        print('Capture failed. Check the approved clean checkout, native host, offline inputs and build logs. '
              'Discard any partial output.', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
