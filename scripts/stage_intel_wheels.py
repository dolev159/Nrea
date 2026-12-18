"""Stage an Intel wheelhouse only after independent wheel and lock approval."""
import argparse
import json
from pathlib import Path
import sys
import tempfile
import zipfile
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_intel_pins
import compare_intel_builds
import intel_wheel_lock as locks
import release_metadata as metadata
import receipt_options
from stage_windows_wheels import snapshot


CFFI = 'cffi-2.1.1-cp313-cp313-macosx_10_15_x86_64.whl'
PARSER = 'pycparser-3.12-py3-none-any.whl'


def stage(first, second, wheel_digest, approved_lock, lock_digest, output):
    metadata.real_directory(first.parent)
    metadata.real_directory(second.parent)
    metadata.real_directory(output.parent)
    if compare_intel_builds.compare(first, second) != wheel_digest:
        raise ValueError('rebuilds differ from approved bytes')
    expected = locks.candidate(first, wheel_digest)
    with tempfile.TemporaryDirectory() as directory:
        checked = Path(directory).resolve() / 'approved.txt'
        check_intel_pins.check(approved_lock, lock_digest, checked)
        if checked.read_bytes() != expected:
            raise ValueError('lock does not bind exactly the reviewed inputs')
    wheels = {first.name: snapshot(first, wheel_digest),
              CFFI: snapshot(first.parent / CFFI, locks.CFFI.split(':')[-1]),
              PARSER: snapshot(first.parent / PARSER, locks.PARSER.split(':')[-1])}
    output.mkdir(mode=0o700)
    for name, raw in wheels.items():
        metadata.write_exclusive(output / name, raw, mode=0o600)
    return sorted(wheels)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('first', type=Path)
    parser.add_argument('second', type=Path)
    parser.add_argument('--approved-wheel-sha256', action=receipt_options.Once, required=True)
    parser.add_argument('--lock', action=receipt_options.Once, required=True, type=Path)
    parser.add_argument('--approved-lock-sha256', action=receipt_options.Once, required=True)
    parser.add_argument('--out', action=receipt_options.Once, required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        names = stage(args.first, args.second, args.approved_wheel_sha256, args.lock,
                      args.approved_lock_sha256, args.out)
    except (ValueError, OSError, RuntimeError, zipfile.BadZipFile, EOFError, zlib.error):
        print('Check the Intel rebuilds, approved digests, canonical lock and private inputs. '
              'Discard partial output.', file=sys.stderr)
        return 1
    print(json.dumps({'staged': names, 'installed': False, 'receipt_created': False}))
    return 0


if __name__ == '__main__':
    sys.exit(main())
