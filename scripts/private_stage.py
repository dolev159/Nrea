"""Stage verified desktop inputs in a fresh directory under a trusted private parent."""
from contextlib import suppress
import os
from pathlib import Path

import release_metadata as metadata


def write_set(output, files):
    if any(not name or Path(name).name != name or name == '..' for name in files):
        raise ValueError('expected simple staging names')
    metadata.real_directory(output.parent, 'output parent')
    output.mkdir(mode=0o700)
    directory = metadata.real_directory(output)
    written = {}
    try:
        for name, data in files.items():
            path = output / name
            metadata.write_exclusive(path, data, mode=0o600)
            written[path] = metadata.regular_file_info(path)
    except BaseException:
        with suppress(OSError, ValueError):
            if os.path.samestat(directory, metadata.real_directory(output)):
                for path, original in written.items():
                    with suppress(OSError, ValueError):
                        current = metadata.regular_file_info(path)
                        if (os.path.samestat(original, current) and original.st_size == current.st_size
                                and original.st_mtime_ns == current.st_mtime_ns):
                            path.unlink()
                output.rmdir()
        raise
