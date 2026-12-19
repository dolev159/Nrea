"""Compare independent Intel builds without executing, installing or approving either wheel."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_metadata as metadata


LIMIT = 32 * 1024 * 1024
NAME = re.compile(r'cryptography-51\.0\.1-cp(?:39|31[0-3])-abi3-macosx_(?:10_(?:9|1[0-5])|1[1-5]_0)_x86_64\.whl')


def snapshot(path):
    before = metadata.regular_file_info(path, 'wheel')
    if not 0 < before.st_size <= LIMIT:
        raise ValueError('invalid wheel input')
    raw = metadata.read_checked_input(path, before, LIMIT, 'wheel')
    if len(raw) != before.st_size:
        raise ValueError('wheel size changed')
    return before, hashlib.sha256(raw).hexdigest()


def compare(first, second):
    if first.name != second.name or not NAME.fullmatch(first.name):
        raise ValueError('expected matching Intel filenames')
    original, digest = snapshot(first)
    rebuild, other = snapshot(second)
    if os.path.samestat(original, rebuild) or digest != other:
        raise ValueError('require separate, matching outputs')
    for path, before in ((first, original), (second, rebuild)):
        after = metadata.regular_file_info(path, 'wheel')
        if (not os.path.samestat(before, after) or before.st_size != after.st_size
                or before.st_mtime_ns != after.st_mtime_ns
                or (os.name == 'posix' and before.st_ctime_ns != after.st_ctime_ns)):
            raise ValueError('wheel changed during comparison')
    return digest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('first', type=Path)
    parser.add_argument('second', type=Path)
    args = parser.parse_args(argv)
    try:
        digest = compare(args.first, args.second)
    except (ValueError, OSError):
        print(json.dumps({'matched': False, 'approved': False}))
        return 1
    print(json.dumps({'matched': True, 'approved': False, 'wheel_sha256': digest}))
    return 0


if __name__ == '__main__':
    sys.exit(main())
