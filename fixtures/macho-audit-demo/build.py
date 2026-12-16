#!/usr/bin/env python3
"""Build deterministic first-party synthetic Mach-O fixtures for NREA.

Everything generated here is invented: the headers, section names, symbol
table sizes, and string tables are synthetic bytes for parser coverage. No
compiler, macOS/Xcode toolchain, network access, or paid service is used.
No personal paths, secrets, or customer data are present.

Usage (from the repository root):
    python fixtures/macho-audit-demo/build.py
    python fixtures/macho-audit-demo/build.py --report benchmarks/raw/macho-audit-demo/build-info.json
"""

import argparse
import hashlib
import json
import platform
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path

LC_SEGMENT = 0x1
LC_SYMTAB = 0x2
LC_SEGMENT_64 = 0x19
LC_UUID = 0x1B
LC_CODE_SIGNATURE = 0x1D
S_ZEROFILL = 0x1

MAGIC_32_LE = bytes([0xCE, 0xFA, 0xED, 0xFE])
MAGIC_64_LE = bytes([0xCF, 0xFA, 0xED, 0xFE])
MAGIC_32_BE = bytes([0xFE, 0xED, 0xFA, 0xCE])
MAGIC_64_BE = bytes([0xFE, 0xED, 0xFA, 0xCF])
FAT_MAGIC = bytes([0xCA, 0xFE, 0xBA, 0xBE])


def align_up(value: int, alignment: int) -> int:
    if alignment <= 0:
        return value
    return ((value + alignment - 1) // alignment) * alignment


def put_name16(buf: bytearray, off: int, name: str) -> None:
    raw = name.encode("ascii")
    if len(raw) > 16:
        raise ValueError(f"Mach-O name longer than 16 bytes: {name}")
    buf[off : off + len(raw)] = raw


def build_thin(
    *,
    is64: bool,
    be: bool,
    filetype: int,
    segments,
    symtab=None,
    uuid: bool = False,
    code_signature: bool = False,
) -> bytes:
    endian = ">" if be else "<"
    header_size = 32 if is64 else 28
    seg_header = 72 if is64 else 56
    sect_size = 80 if is64 else 68
    nlist_size = 16 if is64 else 12

    cmd_sizes = []
    for _name, sections in segments:
        cmd_sizes.append(seg_header + len(sections) * sect_size)
    if symtab is not None:
        cmd_sizes.append(24)
    if uuid:
        cmd_sizes.append(24)
    if code_signature:
        cmd_sizes.append(16)
    ncmds = len(cmd_sizes)
    sizeofcmds = sum(cmd_sizes)
    data_start = align_up(header_size + sizeofcmds, 16)

    places = []
    seg_ranges = []
    cursor = data_start
    for _name, sections in segments:
        seg_places = []
        min_off = None
        max_end = 0
        for _sectname, size, zerofill in sections:
            if zerofill or size == 0:
                seg_places.append((0, zerofill))
            else:
                off = cursor
                cursor += size
                seg_places.append((off, False))
                min_off = off if min_off is None else min(min_off, off)
                max_end = max(max_end, off + size)
        if min_off is None:
            seg_ranges.append((0, 0))
        else:
            seg_ranges.append((min_off, max_end - min_off))
        places.append(seg_places)

    if symtab is not None:
        nsyms, strsize = symtab
        symoff = cursor
        cursor += nsyms * nlist_size
        stroff = cursor
        cursor += strsize
    else:
        symoff = nsyms = stroff = strsize = 0
    if code_signature:
        cs_off = cursor
        cs_size = 16
        cursor += cs_size
    else:
        cs_off = cs_size = 0

    out = bytearray(cursor)
    if is64 and not be:
        magic = MAGIC_64_LE
    elif not is64 and not be:
        magic = MAGIC_32_LE
    elif not is64 and be:
        magic = MAGIC_32_BE
    else:
        magic = MAGIC_64_BE
    out[0:4] = magic
    struct.pack_into(endian + "IIIIII", out, 4, 0x01000007, 3, filetype, ncmds, sizeofcmds, 0)
    if is64:
        struct.pack_into(endian + "I", out, 28, 0)

    off = header_size
    for si, (segname, sections) in enumerate(segments):
        cmd = LC_SEGMENT_64 if is64 else LC_SEGMENT
        struct.pack_into(endian + "II", out, off, cmd, cmd_sizes[si])
        put_name16(out, off + 8, segname)
        fileoff, filesize = seg_ranges[si]
        if is64:
            struct.pack_into(endian + "QQ", out, off + 40, fileoff, filesize)
            struct.pack_into(endian + "I", out, off + 64, len(sections))
        else:
            struct.pack_into(endian + "II", out, off + 32, fileoff, filesize)
            struct.pack_into(endian + "I", out, off + 48, len(sections))
        so = off + seg_header
        for ci, (sectname, size, zerofill) in enumerate(sections):
            sec_off, _zf = places[si][ci]
            put_name16(out, so, sectname)
            put_name16(out, so + 16, segname)
            flags = S_ZEROFILL if zerofill else 0
            if is64:
                struct.pack_into(endian + "Q", out, so + 40, size)
                struct.pack_into(endian + "I", out, so + 48, sec_off)
                struct.pack_into(endian + "I", out, so + 64, flags)
            else:
                struct.pack_into(endian + "I", out, so + 36, size)
                struct.pack_into(endian + "I", out, so + 40, sec_off)
                struct.pack_into(endian + "I", out, so + 56, flags)
            so += sect_size
        off += cmd_sizes[si]

    if symtab is not None:
        struct.pack_into(
            endian + "IIIIII", out, off, LC_SYMTAB, 24, symoff, nsyms, stroff, strsize
        )
        off += 24
    if uuid:
        struct.pack_into(endian + "II", out, off, LC_UUID, 24)
        for k in range(16):
            out[off + 8 + k] = k
        off += 24
    if code_signature:
        struct.pack_into(
            endian + "IIII", out, off, LC_CODE_SIGNATURE, 16, cs_off, cs_size
        )
        off += 16
    if off != header_size + sizeofcmds:
        raise AssertionError("internal load-command size mismatch")
    return bytes(out)


def build_fat(slices, *, is64_fat: bool = False, be: bool = True) -> bytes:
    endian = ">" if be else "<"
    entry_size = 32 if is64_fat else 20
    table_end = 8 + len(slices) * entry_size
    first_off = align_up(table_end, 0x1000)
    offsets = []
    cursor = first_off
    for _cputype, data in slices:
        offsets.append(cursor)
        cursor = align_up(cursor + len(data), 0x1000)
    total = max(offsets[i] + len(data) for i, (_c, data) in enumerate(slices))
    out = bytearray(total)
    out[0:4] = FAT_MAGIC
    struct.pack_into(endian + "I", out, 4, len(slices))
    for i, (cputype, data) in enumerate(slices):
        e = 8 + i * entry_size
        struct.pack_into(endian + "II", out, e, cputype, 3)
        if is64_fat:
            struct.pack_into(endian + "QQII", out, e + 8, offsets[i], len(data), 12, 0)
        else:
            struct.pack_into(endian + "III", out, e + 8, offsets[i], len(data), 12)
        out[offsets[i] : offsets[i] + len(data)] = data
    return bytes(out)


def build_all() -> dict:
    files = {}

    files["baseline/macho/native-audit-debug.macho"] = build_thin(
        is64=True,
        be=False,
        filetype=2,
        segments=[
            ("__TEXT", [("__text", 64, False)]),
            (
                "__DWARF",
                [
                    ("__debug_info", 128, False),
                    ("__debug_line", 64, False),
                    ("__debug_abbrev", 32, False),
                ],
            ),
        ],
        symtab=(3, 48),
        uuid=True,
        code_signature=True,
    )

    files["baseline/macho/native-audit-symbols.macho"] = build_thin(
        is64=True,
        be=False,
        filetype=2,
        segments=[
            ("__TEXT", [("__text", 32, False)]),
            ("__DATA", [("__data", 16, False)]),
        ],
        symtab=(2, 32),
        uuid=True,
        code_signature=False,
    )

    files["baseline/macho/native-audit-debug.dylib"] = build_thin(
        is64=True,
        be=False,
        filetype=6,
        segments=[
            ("__TEXT", [("__text", 32, False)]),
            ("__DWARF", [("__debug_info", 64, False)]),
        ],
        symtab=(1, 16),
        uuid=True,
        code_signature=True,
    )

    fat_debug_slice = build_thin(
        is64=True,
        be=False,
        filetype=2,
        segments=[
            ("__TEXT", [("__text", 48, False)]),
            ("__DWARF", [("__debug_info", 96, False)]),
        ],
        symtab=(2, 24),
        uuid=True,
        code_signature=True,
    )
    fat_clean_slice = build_thin(
        is64=True,
        be=False,
        filetype=2,
        segments=[
            ("__TEXT", [("__text", 48, False)]),
            ("__DATA", [("__data", 16, False)]),
        ],
        symtab=None,
        uuid=True,
        code_signature=True,
    )
    files["baseline/macho/native-audit-fat.macho"] = build_fat(
        [(0x01000007, fat_debug_slice), (0x0100000C, fat_clean_slice)],
        is64_fat=False,
        be=True,
    )

    files["stripped/macho/native-audit-stripped.macho"] = build_thin(
        is64=True,
        be=False,
        filetype=2,
        segments=[
            ("__TEXT", [("__text", 64, False)]),
            ("__DATA", [("__data", 32, False)]),
        ],
        symtab=None,
        uuid=True,
        code_signature=True,
    )

    files["stripped/macho/native-audit-stripped.dylib"] = build_thin(
        is64=True,
        be=False,
        filetype=6,
        segments=[("__TEXT", [("__text", 48, False)])],
        symtab=None,
        uuid=True,
        code_signature=True,
    )

    files["synthetic/native-audit-object.o"] = build_thin(
        is64=False,
        be=True,
        filetype=1,
        segments=[
            ("__TEXT", [("__text", 24, False)]),
            (
                "__DWARF",
                [
                    ("__debug_info", 40, False),
                    ("__debug_line", 20, False),
                ],
            ),
        ],
        symtab=(4, 64),
        uuid=False,
        code_signature=False,
    )

    files["synthetic/native-audit-bundle.bundle"] = build_thin(
        is64=True,
        be=False,
        filetype=8,
        segments=[
            ("__TEXT", [("__text", 32, False)]),
            ("__DWARF", [("__debug_line", 24, False)]),
        ],
        symtab=None,
        uuid=True,
        code_signature=False,
    )

    return files


def assert_clean_bytes(path_label: str, data: bytes) -> None:
    text = data.decode("latin-1").lower()
    forbidden = ["c:\\", "c:/", "users\\", "users/", "appdata", "/home/", "/tmp/", "\\temp\\"]
    for needle in forbidden:
        if needle in text:
            raise AssertionError(f"personal/local path fragment leaked in {path_label}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Build synthetic Mach-O fixtures")
    parser.add_argument(
        "--release-dir",
        default=str(Path(__file__).resolve().parent / "release"),
        help="output release directory (default: fixtures/macho-audit-demo/release)",
    )
    parser.add_argument("--report", default="", help="optional build-info JSON path")
    args = parser.parse_args()

    fixture_root = Path(__file__).resolve().parent
    repo_root = fixture_root.parent.parent
    release_dir = Path(args.release_dir)
    release_dir.mkdir(parents=True, exist_ok=True)

    files = build_all()
    outputs = []
    for rel, data in sorted(files.items()):
        assert_clean_bytes(rel, data)
        dest = release_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        outputs.append(
            {
                "path": f"fixtures/macho-audit-demo/release/{rel}",
                "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        )

    if args.report:
        report_path = Path(args.report)
        if not report_path.is_absolute():
            report_path = Path.cwd() / report_path
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report = {
            "schema_version": "1.0",
            "label": "MEASURED",
            "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "fixture": "fixtures/macho-audit-demo",
            "toolchain": {
                "builder": "fixtures/macho-audit-demo/build.py",
                "python": platform.python_version(),
                "external_compiler": None,
                "note": "Deterministic synthetic bytes only; no macOS/Xcode toolchain or real Mach-O binary involved.",
            },
            "outputs": outputs,
            "synthetic_macho": (
                "Hand-built Mach-O 64-bit LE, Mach-O 32-bit BE, and fat/universal "
                "fixtures with __DWARF sections, LC_SYMTAB counts, LC_UUID, and "
                "LC_CODE_SIGNATURE metadata generated by build.py; parser fixtures only, not executable."
            ),
        }
        report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    for item in outputs:
        print(f"{item['path']} {item['bytes']} bytes sha256={item['sha256']}")
    print("macho-audit-demo fixture build complete")
    return 0


if __name__ == "__main__":
    sys.exit(main())
