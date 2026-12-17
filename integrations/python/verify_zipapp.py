"""Check a CPython zipapp against an independently trusted path-to-SHA256 JSON object."""

import argparse
import hashlib
import io
import json
import re
import stat
import struct
import zipfile
import zlib

import verify_wheel as bounds
from verify_wheel import WheelError, require


MAX_INVENTORY = 1024 * 1024
SHEBANG = b"#!/usr/bin/env python3\n"
DIGEST = re.compile(r"[a-f0-9]{64}")


def inventory_pairs(pairs):
    require(0 < len(pairs) <= bounds.MAX_FILES, "invalid_inventory")
    files = {}
    spellings = {}
    for name, digest in pairs:
        require(isinstance(digest, str) and DIGEST.fullmatch(digest), "invalid_inventory")
        require(name not in files and len(name) <= 512, "invalid_inventory")
        parts = name.split("/")
        require(len(parts) <= 32, "invalid_inventory")
        parent = ""
        for part in parts:
            require(re.fullmatch(r"[a-zA-Z0-9_.-]+", part) and not part.endswith("."), "invalid_inventory")
            current = parent + part
            require(spellings.setdefault(current.lower(), current) == current, "invalid_inventory")
            parent = current + "/"
        files[name] = digest
    require("__main__.py" in files, "missing_entry_point")
    require(not files.keys() & parents(files), "invalid_inventory")
    return files


def parents(files):
    return {name[:index] for name in files for index, char in enumerate(name) if char == "/"}


def load_inventory(path):
    raw = bounds.read_snapshot(path, limit=MAX_INVENTORY)
    try:
        files = json.loads(raw.decode("utf-8"), object_pairs_hook=inventory_pairs)
    except WheelError:
        raise
    except (ValueError, RecursionError):
        raise WheelError("invalid_inventory") from None
    require(isinstance(files, dict), "invalid_inventory")
    return files


def payload(raw, item, offset):
    require(item.header_offset == offset, "invalid_layout")
    header = struct.unpack_from("<4s5H3L2H", raw, offset)
    magic, _, flags, method, _, _, crc, packed, size, length, extra = header
    require(magic == b"PK\x03\x04" and not flags and not item.flag_bits and not extra
            and not item.extra and not item.comment, "unsupported_member")
    require((method, crc, packed, size) == (item.compress_type, item.CRC, item.compress_size, item.file_size),
            "header_mismatch")
    start = offset + 30 + length
    require(raw[offset + 30:start] == item.filename.encode("ascii"), "header_mismatch")
    end = start + packed
    data = memoryview(raw)[start:end]
    require(len(data) == packed, "invalid_layout")
    if method == zipfile.ZIP_DEFLATED:
        decoder = zlib.decompressobj(-zlib.MAX_WBITS)
        data = decoder.decompress(data, size + 1)
        require(decoder.eof and not decoder.unused_data, "invalid_deflate")
    else:
        require(method == zipfile.ZIP_STORED, "unsupported_member")
    require(len(data) == size and zlib.crc32(data) == crc, "invalid_payload")
    return data, end


def check_members(raw, expected):
    prefix = SHEBANG if raw.startswith(SHEBANG) else b""
    count = bounds.check_directory(raw, prefix=prefix)
    allowed_dirs = parents(expected)
    offset = len(prefix)
    seen = set()
    expanded = 0
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        require(len(archive.infolist()) == count, "entry_count")
        for item in archive.infolist():
            name = item.orig_filename
            require(name == item.filename and name not in seen, "ambiguous_member")
            seen.add(name)
            kind = stat.S_IFMT(item.external_attr >> 16)
            if item.is_dir():
                require(name[:-1] in allowed_dirs and kind in (0, stat.S_IFDIR)
                        and not item.file_size, "unexpected_directory")
            else:
                require(name in expected, "unexpected_file")
                require(kind in (0, stat.S_IFREG) and not item.external_attr & 16, "not_regular_member")
            expanded += item.file_size
            require(item.file_size <= bounds.MAX_MEMBER and expanded <= bounds.MAX_EXPANDED, "expanded_limit")
            data, offset = payload(raw, item, offset)
            if not item.is_dir():
                require(hashlib.sha256(data).hexdigest() == expected[name], "digest_mismatch")
        require(offset == archive.start_dir, "invalid_layout")
    require(expected.keys() <= seen, "missing_file")


def verify_zipapp(path, inventory, sha256=None):
    result = {"ok": False, "files_verified": 0, "pin_matched": None}
    try:
        require(sha256 is None or DIGEST.fullmatch(sha256), "invalid_pin")
        raw = bounds.read_snapshot(path)
        result["archive_sha256"] = hashlib.sha256(raw).hexdigest()
        if sha256 is not None:
            result["pin_matched"] = result["archive_sha256"] == sha256
            require(result["pin_matched"], "pin_mismatch")
        expected = load_inventory(inventory)
        check_members(raw, expected)
        result.update(ok=True, files_verified=len(expected))
    except WheelError as exc:
        result["error"] = str(exc)
    except OSError:
        result["error"] = "input_error"
    except (zipfile.BadZipFile, RuntimeError, ValueError, EOFError, struct.error, zlib.error):
        result["error"] = "invalid_archive"
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("archive")
    parser.add_argument("--inventory", required=True)
    parser.add_argument("--sha256", help="Independent lowercase SHA-256 of the complete archive")
    args = parser.parse_args()
    result = verify_zipapp(args.archive, args.inventory, args.sha256)
    print(json.dumps(result, sort_keys=True))
    return 0 if result["ok"] else 2 if result["error"] in ("input_error", "invalid_pin", "invalid_inventory") else 1


if __name__ == "__main__":
    raise SystemExit(main())
