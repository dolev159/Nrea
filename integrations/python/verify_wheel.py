"""Offline RECORD check for a bounded subset of first-party Python wheels."""

import argparse
import base64
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import struct
import unicodedata
import zipfile
import zlib


MAX_ARCHIVE = 32 * 1024 * 1024
MAX_MEMBER = 16 * 1024 * 1024
MAX_EXPANDED = 64 * 1024 * 1024
MAX_RECORD = 1024 * 1024
MAX_DIRECTORY = 1024 * 1024
MAX_FILES = 4096


class WheelError(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise WheelError(reason)


def read_snapshot(path, *, limit=None):
    if limit is None:
        limit = MAX_ARCHIVE
    path = Path(path).absolute()
    for component in (*reversed(path.parents), path):
        info = component.lstat()
        flags = getattr(info, "st_file_attributes", 0)
        require(not stat.S_ISLNK(info.st_mode) and not flags & stat.FILE_ATTRIBUTE_REPARSE_POINT, "linked_input")
    require(stat.S_ISREG(info.st_mode), "not_regular")
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        require(stat.S_ISREG(opened.st_mode) and os.path.samestat(info, opened), "input_changed")
        require(opened.st_size <= limit, "archive_limit")
        raw = stream.read(limit + 1)
        require(len(raw) == opened.st_size, "input_changed")
    return raw


def check_directory(raw, *, prefix=b""):
    require(len(raw) >= 22, "invalid_archive")
    marker, disk, start, local, count, size, offset, comment = struct.unpack("<4s4H2LH", raw[-22:])
    require(marker == b"PK\x05\x06" and not (disk or start or comment) and local == count,
            "unsupported_directory")
    require(0 < count <= MAX_FILES and size <= MAX_DIRECTORY, "directory_limit")
    require(offset + size == len(raw) - 22 and raw.startswith(prefix + b"PK\x03\x04"), "invalid_directory")
    require(raw[-42:-38] != b"PK\x06\x07", "unsupported_zip64")
    return count


def member_index(archive, count):
    items = archive.infolist()
    require(len(items) == count, "entry_count")
    seen = set()
    total = 0
    for item in items:
        name = item.orig_filename
        require(item.filename == name and len(name) <= 1024 and not re.search(r"[\\:\x00-\x1f\x7f]", name)
                and all(part and not part.endswith((" ", ".")) for part in name.split("/")), "invalid_path")
        key = unicodedata.normalize("NFC", name).casefold()
        require(key not in seen, "duplicate_path")
        seen.add(key)
        require(stat.S_IFMT(item.external_attr >> 16) in (0, stat.S_IFREG), "not_regular_member")
        require(not item.flag_bits & 1 and item.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED),
                "unsupported_member")
        total += item.file_size
        require(item.file_size <= MAX_MEMBER and total <= MAX_EXPANDED, "expanded_limit")
    return {item.filename: item for item in items}


def inventory(archive, members):
    folders = {name.split("/")[0] for name in members if name.split("/")[0].endswith(".dist-info")}
    require(len(folders) == 1, "metadata_directory")
    folder = folders.pop()
    record = folder + "/RECORD"
    require({record, folder + "/WHEEL", folder + "/METADATA"} <= members.keys(), "missing_metadata")
    require(members[record].file_size <= MAX_RECORD, "record_limit")
    data = archive.read(record)
    require(len(data) == members[record].file_size, "size_mismatch")
    text = data.decode("utf-8")
    expected = {}
    for row in csv.reader(io.StringIO(text, newline=""), strict=True):
        require(len(row) == 3, "record_columns")
        name, digest, size = row
        require(name in members and name not in expected, "unexpected_record")
        if name == record:
            require(not digest and not size, "record_self_entry")
        else:
            require(size == str(members[name].file_size), "size_mismatch")
            require(re.fullmatch(r"sha256=[A-Za-z0-9_-]{43}", digest), "unsupported_digest")
        expected[name] = digest
    require(expected.keys() == members.keys(), "incomplete_record")
    del expected[record]
    return expected


def check_payload(archive, expected):
    for name, digest in expected.items():
        hasher = hashlib.sha256()
        size = 0
        with archive.open(name) as stream:
            while chunk := stream.read(64 * 1024):
                size += len(chunk)
                hasher.update(chunk)
        require(size == archive.getinfo(name).file_size, "size_mismatch")
        encoded = base64.urlsafe_b64encode(hasher.digest()).rstrip(b"=").decode("ascii")
        require(digest == "sha256=" + encoded, "digest_mismatch")


def verify_wheel(path, sha256=None):
    result = {"ok": False, "pin_matched": None, "files_verified": 0}
    try:
        if sha256 is not None:
            require(re.fullmatch(r"[a-f0-9]{64}", sha256), "invalid_pin")
        raw = read_snapshot(path)
        result["archive_sha256"] = hashlib.sha256(raw).hexdigest()
        if sha256 is not None:
            result["pin_matched"] = result["archive_sha256"] == sha256
            require(result["pin_matched"], "pin_mismatch")
        count = check_directory(raw)
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            members = member_index(archive, count)
            expected = inventory(archive, members)
            check_payload(archive, expected)
        result.update(ok=True, files_verified=len(expected),
                      python_sources=sum(name.endswith(".py") for name in expected),
                      bytecode_files=sum(name.endswith((".pyc", ".pyo")) for name in expected))
    except WheelError as exc:
        result["error"] = str(exc)
    except (zipfile.BadZipFile, RuntimeError, ValueError, EOFError, csv.Error, struct.error, zlib.error):
        result["error"] = "invalid_archive"
    except OSError:
        result["error"] = "input_error"
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheel", type=Path)
    parser.add_argument("--sha256", help="Independently trusted lowercase SHA-256 of the entire wheel")
    args = parser.parse_args()
    result = verify_wheel(args.wheel, args.sha256)
    print(json.dumps(result, sort_keys=True))
    return 0 if result["ok"] else 2 if result.get("error") in ("input_error", "invalid_pin") else 1


if __name__ == "__main__":
    raise SystemExit(main())
