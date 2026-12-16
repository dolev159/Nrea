#!/usr/bin/env python3
"""Self-test for the committed synthetic Mach-O fixtures.

Verifies file presence, Mach-O magic/header/load-command bounds, expected
debug sections, LC_SYMTAB counts, LC_UUID / LC_CODE_SIGNATURE metadata,
fat/universal slice handling, and clean bytes (no drive/user/temp/repo
absolute paths). Does not execute any fixture.
"""

import re
import struct
import sys
from pathlib import Path

MAGIC_THIN = {
    bytes([0xCE, 0xFA, 0xED, 0xFE]): (False, False),
    bytes([0xCF, 0xFA, 0xED, 0xFE]): (True, False),
    bytes([0xFE, 0xED, 0xFA, 0xCE]): (False, True),
    bytes([0xFE, 0xED, 0xFA, 0xCF]): (True, True),
}
MAGIC_FAT = {
    bytes([0xCA, 0xFE, 0xBA, 0xBE]): (False, True),
    bytes([0xBE, 0xBA, 0xFE, 0xCA]): (False, False),
    bytes([0xCA, 0xFE, 0xBA, 0xBF]): (True, True),
    bytes([0xBF, 0xBA, 0xFE, 0xCA]): (True, False),
}
LC_SEGMENT = 0x1
LC_SYMTAB = 0x2
LC_SEGMENT_64 = 0x19
LC_UUID = 0x1B
LC_CODE_SIGNATURE = 0x1D
S_ZEROFILL_TYPES = {0x1, 0xC, 0x12}


def cstr(field: bytes) -> str:
    return field.split(b"\0", 1)[0].decode("latin-1")


def parse_thin(data: bytes, base: int = 0, length: int = None) -> dict:
    if length is None:
        length = len(data) - base
    magic = data[base : base + 4]
    if magic not in MAGIC_THIN:
        raise AssertionError(f"unexpected thin Mach-O magic {magic.hex()}")
    is64, be = MAGIC_THIN[magic]
    endian = ">" if be else "<"
    header_size = 32 if is64 else 28
    if length < header_size:
        raise AssertionError("truncated Mach-O header")
    (
        _magic,
        _cputype,
        _cpusubtype,
        filetype,
        ncmds,
        sizeofcmds,
        _flags,
    ) = struct.unpack_from(endian + "IIIIIII", data, base)
    if header_size + sizeofcmds > length:
        raise AssertionError("load commands exceed slice")
    pos = base + header_size
    end = pos + sizeofcmds
    sections = []
    symtabs = []
    has_uuid = False
    has_code_signature = False
    parsed = 0
    for _ in range(ncmds):
        if pos + 8 > end:
            raise AssertionError("load command header out of bounds")
        cmd, cmdsize = struct.unpack_from(endian + "II", data, pos)
        if cmdsize < 8 or cmdsize % 4 != 0 or pos + cmdsize > end:
            raise AssertionError("invalid load command size")
        if cmd in (LC_SEGMENT, LC_SEGMENT_64):
            seg64 = cmd == LC_SEGMENT_64
            seg_header = 72 if seg64 else 56
            sect_size = 80 if seg64 else 68
            if cmdsize < seg_header:
                raise AssertionError("short segment command")
            segname = cstr(data[pos + 8 : pos + 24])
            if seg64:
                _vmaddr, _vmsize, fileoff, filesize, _maxp, _initp, nsects, _sflags = (
                    struct.unpack_from(endian + "QQQQiiII", data, pos + 24)
                )
            else:
                _vmaddr, _vmsize, fileoff, filesize, _maxp, _initp, nsects, _sflags = (
                    struct.unpack_from(endian + "IIIIiiII", data, pos + 24)
                )
            if filesize > 0 and fileoff + filesize > length:
                raise AssertionError("segment range outside slice")
            if seg_header + nsects * sect_size > cmdsize:
                raise AssertionError("sections do not fit in segment command")
            so = pos + seg_header
            for _ in range(nsects):
                sectname = cstr(data[so : so + 16])
                sect_seg = cstr(data[so + 16 : so + 32])
                if seg64:
                    size = struct.unpack_from(endian + "Q", data, so + 40)[0]
                    offset = struct.unpack_from(endian + "I", data, so + 48)[0]
                    flags = struct.unpack_from(endian + "I", data, so + 64)[0]
                else:
                    size = struct.unpack_from(endian + "I", data, so + 36)[0]
                    offset = struct.unpack_from(endian + "I", data, so + 40)[0]
                    flags = struct.unpack_from(endian + "I", data, so + 56)[0]
                if (flags & 0xFF) not in S_ZEROFILL_TYPES and size > 0:
                    if offset + size > length:
                        raise AssertionError("section range outside slice")
                sections.append(
                    {
                        "segment": segname,
                        "section_segment": sect_seg,
                        "name": sectname,
                        "size": size,
                        "offset": offset,
                        "flags": flags,
                    }
                )
                so += sect_size
        elif cmd == LC_SYMTAB:
            if cmdsize < 24:
                raise AssertionError("short LC_SYMTAB")
            symoff, nsyms, stroff, strsize = struct.unpack_from(
                endian + "IIII", data, pos + 8
            )
            nlist_size = 16 if is64 else 12
            if nsyms > 0 and symoff + nsyms * nlist_size > length:
                raise AssertionError("LC_SYMTAB symbols outside slice")
            if strsize > 0 and stroff + strsize > length:
                raise AssertionError("LC_SYMTAB strings outside slice")
            symtabs.append(
                {
                    "nsyms": nsyms,
                    "table_bytes": nsyms * nlist_size,
                    "nlist_size": nlist_size,
                    "strsize": strsize,
                }
            )
        elif cmd == LC_UUID:
            if cmdsize < 24:
                raise AssertionError("short LC_UUID")
            has_uuid = True
        elif cmd == LC_CODE_SIGNATURE:
            if cmdsize < 16:
                raise AssertionError("short LC_CODE_SIGNATURE")
            dataoff, datasize = struct.unpack_from(endian + "II", data, pos + 8)
            if datasize > 0 and dataoff + datasize > length:
                raise AssertionError("LC_CODE_SIGNATURE outside slice")
            has_code_signature = True
        parsed += 1
        pos += cmdsize
    if parsed != ncmds or pos != end:
        raise AssertionError("load commands do not cover declared size")
    return {
        "magic": magic.hex(),
        "is64": is64,
        "be": be,
        "filetype": filetype,
        "ncmds": ncmds,
        "sizeofcmds": sizeofcmds,
        "sections": sections,
        "symtabs": symtabs,
        "has_uuid": has_uuid,
        "has_code_signature": has_code_signature,
    }


def parse_fat(data: bytes) -> list:
    magic = data[:4]
    if magic not in MAGIC_FAT:
        raise AssertionError("unexpected fat Mach-O magic")
    is64_fat, be = MAGIC_FAT[magic]
    endian = ">" if be else "<"
    nfat = struct.unpack_from(endian + "I", data, 4)[0]
    entry_size = 32 if is64_fat else 20
    if 8 + nfat * entry_size > len(data):
        raise AssertionError("fat architecture table outside file")
    slices = []
    for i in range(nfat):
        e = 8 + i * entry_size
        cputype = struct.unpack_from(endian + "I", data, e)[0]
        if is64_fat:
            offset, size = struct.unpack_from(endian + "QQ", data, e + 8)
        else:
            offset, size = struct.unpack_from(endian + "II", data, e + 8)
        if offset + size > len(data):
            raise AssertionError("fat slice outside file")
        parsed = parse_thin(data, offset, size)
        parsed["cputype"] = cputype
        slices.append(parsed)
    return slices


def debug_sections(parsed: dict) -> list:
    names = []
    for s in parsed["sections"]:
        low = s["name"].lower()
        if (
            s["segment"].lower() == "__dwarf"
            or s["section_segment"].lower() == "__dwarf"
            or low.startswith("__debug")
            or low.startswith("__zdebug")
            or low.startswith(".debug")
            or low.startswith(".zdebug")
        ):
            names.append(s["name"])
    return names


def main() -> int:
    fixture = Path(__file__).resolve().parent
    release = fixture / "release"
    checks = 0
    passed = 0
    failures = []

    def check(name: str, fn) -> None:
        nonlocal checks, passed
        checks += 1
        try:
            detail = fn()
            passed += 1
            print(f"ok {name}: {detail}")
        except Exception as exc:  # noqa: BLE001
            failures.append((name, str(exc)))
            print(f"FAIL {name}: {exc}")

    files = [
        "baseline/macho/native-audit-debug.macho",
        "baseline/macho/native-audit-symbols.macho",
        "baseline/macho/native-audit-debug.dylib",
        "baseline/macho/native-audit-fat.macho",
        "stripped/macho/native-audit-stripped.macho",
        "stripped/macho/native-audit-stripped.dylib",
        "synthetic/native-audit-object.o",
        "synthetic/native-audit-bundle.bundle",
    ]
    raw = {}

    def load_all():
        missing = [rel for rel in files if not (release / rel).is_file()]
        if missing:
            raise AssertionError(f"missing fixtures: {missing}")
        for rel in files:
            raw[rel] = (release / rel).read_bytes()
        return f"{len(files)} fixture binaries present"

    check("fixture-files", load_all)

    def check_debug_macho():
        p = parse_thin(raw[files[0]])
        dbg = debug_sections(p)
        assert p["is64"] and not p["be"] and p["filetype"] == 2
        assert p["magic"] == "cffaedfe"
        assert dbg == ["__debug_info", "__debug_line", "__debug_abbrev"], dbg
        assert sum(s["size"] for s in p["sections"] if s["name"] in dbg) == 224
        assert len(p["symtabs"]) == 1 and p["symtabs"][0]["nsyms"] == 3
        assert p["has_uuid"] and p["has_code_signature"]
        return "Mach-O64 LE debug: 3 debug sections, 3 symbols"

    check("baseline-debug-macho", check_debug_macho)

    def check_symbols_macho():
        p = parse_thin(raw[files[1]])
        assert p["is64"] and not p["be"] and p["filetype"] == 2
        assert debug_sections(p) == []
        assert len(p["symtabs"]) == 1 and p["symtabs"][0]["nsyms"] == 2
        assert p["has_uuid"] and not p["has_code_signature"]
        return "Mach-O64 LE symbols-only: 0 debug sections, 2 symbols"

    check("baseline-symbols-macho", check_symbols_macho)

    def check_debug_dylib():
        p = parse_thin(raw[files[2]])
        assert p["is64"] and not p["be"] and p["filetype"] == 6
        assert debug_sections(p) == ["__debug_info"]
        assert len(p["symtabs"]) == 1 and p["symtabs"][0]["nsyms"] == 1
        assert p["has_uuid"] and p["has_code_signature"]
        return "Mach-O64 LE dylib debug: 1 debug section, 1 symbol"

    check("baseline-debug-dylib", check_debug_dylib)

    def check_fat_macho():
        slices = parse_fat(raw[files[3]])
        assert len(slices) == 2
        assert slices[0]["cputype"] == 0x01000007
        assert debug_sections(slices[0]) == ["__debug_info"]
        assert slices[0]["symtabs"][0]["nsyms"] == 2
        assert slices[1]["cputype"] == 0x0100000C
        assert debug_sections(slices[1]) == []
        assert slices[1]["symtabs"] == []
        return "fat Mach-O: 2 slices (debug+symbols, clean)"

    check("baseline-fat-macho", check_fat_macho)

    def check_stripped_macho():
        p = parse_thin(raw[files[4]])
        assert p["is64"] and not p["be"] and p["filetype"] == 2
        assert debug_sections(p) == [] and p["symtabs"] == []
        assert p["has_uuid"] and p["has_code_signature"]
        return "stripped Mach-O64 LE: 0 debug sections, no LC_SYMTAB"

    check("stripped-macho", check_stripped_macho)

    def check_stripped_dylib():
        p = parse_thin(raw[files[5]])
        assert p["is64"] and not p["be"] and p["filetype"] == 6
        assert debug_sections(p) == [] and p["symtabs"] == []
        assert p["has_uuid"] and p["has_code_signature"]
        return "stripped Mach-O64 LE dylib: 0 debug sections, no LC_SYMTAB"

    check("stripped-dylib", check_stripped_dylib)

    def check_object():
        p = parse_thin(raw[files[6]])
        assert not p["is64"] and p["be"] and p["filetype"] == 1
        assert p["magic"] == "feedface"
        assert debug_sections(p) == ["__debug_info", "__debug_line"]
        assert p["symtabs"][0]["nsyms"] == 4
        assert p["symtabs"][0]["nlist_size"] == 12
        assert not p["has_uuid"] and not p["has_code_signature"]
        return "Mach-O32 BE object: 2 debug sections, 4 symbols"

    check("synthetic-object-o", check_object)

    def check_bundle():
        p = parse_thin(raw[files[7]])
        assert p["is64"] and not p["be"] and p["filetype"] == 8
        assert debug_sections(p) == ["__debug_line"]
        assert p["symtabs"] == []
        assert p["has_uuid"] and not p["has_code_signature"]
        return "Mach-O64 LE bundle: 1 debug section, no LC_SYMTAB"

    check("synthetic-bundle", check_bundle)

    def check_clean_paths():
        needles = [str(fixture).lower(), str(fixture.parent.parent).lower()]
        for rel, data in raw.items():
            text = data.decode("latin-1").lower()
            if re.search(r"[a-z]:[\\/]", text):
                raise AssertionError(f"drive path leaked in {rel}")
            for pat in ("users\\", "users/", "appdata", "/home/", "/tmp/", "\\temp\\"):
                if pat in text:
                    raise AssertionError(f"local path fragment {pat!r} leaked in {rel}")
            for needle in needles:
                if needle and needle in text:
                    raise AssertionError(f"repository path leaked in {rel}")
            if b"\0" not in data and not data:
                raise AssertionError(f"empty fixture {rel}")
        return f"{len(raw)} binaries free of drive/user/temp/repo paths"

    check("clean-paths", check_clean_paths)

    print(f"macho-audit-demo self-test: {passed}/{checks} checks passed")
    return 0 if passed == checks and not failures else 1


if __name__ == "__main__":
    sys.exit(main())
