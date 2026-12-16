#!/usr/bin/env python3
"""Build deterministic first-party synthetic exported-symbol fixtures for NREA.

Everything generated here is invented synthetic bytes for parser coverage:
a PE32+ image with an export directory, an ELF64 shared object with a linked
.dynsym/.dynstr, clean/minimal controls, and two intentionally malformed
fixtures. No compiler, linker, network access, or paid service is used.
No personal paths, secrets, or customer data are present.

Usage (from the repository root):
    python fixtures/native-exports-demo/build.py
    python fixtures/native-exports-demo/build.py --report benchmarks/raw/native-exports-demo/build-info.json
"""

import argparse
import hashlib
import json
import platform
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path

RELEASE_DIR = Path(__file__).resolve().parent / "release"

PE_EXPORT_NAMES = ["DemoPricingEngine", "ComputeQuote", "InternalSeatRate"]
PE_LIBRARY_NAME = "demo-pricing.dll"

ELF_EXPORTS = [
    # (name, bind, type, shndx); bind 1=GLOBAL, 2=WEAK; shndx 0=SHN_UNDEF
    ("__libc_start_main", 1, 2, 0),
    ("DemoPricingEngine", 1, 2, 1),
    ("ComputeQuote", 1, 2, 1),
    ("SeatRateLookup", 2, 2, 1),
]
ELF_CLEAN_IMPORTS = [
    ("__libc_start_main", 1, 2, 0),
    ("strcmp", 1, 2, 0),
]
ELF_BUILD_ID = bytes(range(16))


def align_up(value: int, alignment: int) -> int:
    if alignment <= 0:
        return value
    return ((value + alignment - 1) // alignment) * alignment


def build_pe_export_section(va: int, library: str, names) -> bytes:
    n = len(names)
    funcs_off = 40
    names_off = funcs_off + n * 4
    ords_off = names_off + n * 4
    strings_off = ords_off + n * 2
    lib_bytes = library.encode("ascii")
    name_rva = va + strings_off
    strings_off += len(lib_bytes) + 1
    name_rvas = []
    for name in names:
        name_rvas.append(va + strings_off)
        strings_off += len(name.encode("ascii")) + 1
    data = bytearray(strings_off)
    struct.pack_into("<I", data, 12, name_rva)
    struct.pack_into("<I", data, 16, 1)  # ordinal base
    struct.pack_into("<I", data, 20, n)  # NumberOfFunctions
    struct.pack_into("<I", data, 24, n)  # NumberOfNames
    struct.pack_into("<I", data, 28, va + funcs_off)
    struct.pack_into("<I", data, 32, va + names_off)
    struct.pack_into("<I", data, 36, va + ords_off)
    for i, name in enumerate(names):
        struct.pack_into("<I", data, funcs_off + i * 4, 0x1000)
        struct.pack_into("<I", data, names_off + i * 4, name_rvas[i])
        struct.pack_into("<H", data, ords_off + i * 2, i)
    off = name_rva - va
    data[off : off + len(lib_bytes)] = lib_bytes
    for i, name in enumerate(names):
        raw = name.encode("ascii")
        off = name_rvas[i] - va
        data[off : off + len(raw)] = raw
    return bytes(data)


def build_pe(*, export_names=None, export_rva_override=None) -> bytes:
    """Build a minimal deterministic PE32+ image.

    With `export_names`, adds an `.edata` section and data directory 0.
    Without it, emits a clean `.text`/`.rdata` control with no export
    directory. `export_rva_override` produces a malformed export directory
    RVA for fail-closed coverage.
    """
    has_export = export_names is not None
    opt_size = 240
    dir_start = 112
    sections = [(".text", 0x60000020, bytes([0x90] * 0x100))]
    if has_export:
        edata = build_pe_export_section(0x2000, PE_LIBRARY_NAME, export_names)
        sections.append((".edata", 0x40000040, edata))
    else:
        sections.append((".rdata", 0x40000040, bytes(0x100)))
    nsec = len(sections)
    header_size = align_up(0x40 + 4 + 20 + opt_size + nsec * 40, 0x200)
    raw_ptrs = []
    raw_sizes = []
    cursor = header_size
    for _name, _chars, data in sections:
        rs = align_up(len(data), 0x200)
        raw_ptrs.append(cursor)
        raw_sizes.append(rs)
        cursor += rs
    out = bytearray(cursor)
    out[0:2] = b"MZ"
    struct.pack_into("<I", out, 0x3C, 0x40)
    out[0x40:0x44] = b"PE\0\0"
    coff = 0x44
    struct.pack_into("<H", out, coff, 0x8664)
    struct.pack_into("<H", out, coff + 2, nsec)
    struct.pack_into("<I", out, coff + 4, 0)  # TimeDateStamp deterministic
    struct.pack_into("<I", out, coff + 8, 0)  # PointerToSymbolTable
    struct.pack_into("<I", out, coff + 12, 0)  # NumberOfSymbols
    struct.pack_into("<H", out, coff + 16, opt_size)
    struct.pack_into("<H", out, coff + 18, 0x2022)
    opt = 0x58
    struct.pack_into("<H", out, opt, 0x20B)  # PE32+
    struct.pack_into("<I", out, opt + 16, 0x1000)  # AddressOfEntryPoint
    struct.pack_into("<I", out, opt + 20, 0x1000)  # BaseOfCode
    struct.pack_into("<Q", out, opt + 24, 0x140000000)  # ImageBase
    struct.pack_into("<I", out, opt + 32, 0x1000)  # SectionAlignment
    struct.pack_into("<I", out, opt + 36, 0x200)  # FileAlignment
    struct.pack_into("<I", out, opt + 56, 0x1000 * (nsec + 1))  # SizeOfImage
    struct.pack_into("<I", out, opt + 60, header_size)  # SizeOfHeaders
    struct.pack_into("<H", out, opt + 68, 3)  # Subsystem CUI
    struct.pack_into("<I", out, opt + 108, 16)  # NumberOfRvaAndSizes
    if has_export:
        rva = 0x2000 if export_rva_override is None else export_rva_override
        struct.pack_into("<I", out, opt + dir_start, rva)
        struct.pack_into("<I", out, opt + dir_start + 4, len(sections[1][2]))
    sec_table = opt + opt_size
    for i, (name, chars, data) in enumerate(sections):
        h = sec_table + i * 40
        raw_name = name.encode("ascii")
        out[h : h + len(raw_name)] = raw_name
        va = 0x1000 + i * 0x1000
        struct.pack_into("<I", out, h + 8, len(data))
        struct.pack_into("<I", out, h + 12, va)
        struct.pack_into("<I", out, h + 16, raw_sizes[i])
        struct.pack_into("<I", out, h + 20, raw_ptrs[i])
        struct.pack_into("<I", out, h + 36, chars)
        start = raw_ptrs[i]
        out[start : start + len(data)] = data
    return bytes(out)


def build_elf64_dynsym(symbols, *, dynsym_link_override=None) -> bytes:
    """Build a minimal deterministic ELF64 shared object with .dynsym/.dynstr."""
    shstr_names = [
        "",
        ".text",
        ".dynsym",
        ".dynstr",
        ".note.gnu.build-id",
        ".shstrtab",
    ]
    shstr = bytearray(b"\0")
    name_offsets = [0]
    for name in shstr_names[1:]:
        name_offsets.append(len(shstr))
        shstr.extend(name.encode("ascii"))
        shstr.append(0)

    strtab = bytearray(b"\0")
    symtab = bytearray()
    for name, bind, typ, shndx in symbols:
        if name:
            name_off = len(strtab)
            strtab.extend(name.encode("ascii"))
            strtab.append(0)
        else:
            name_off = 0
        symtab.extend(
            struct.pack(
                "<IBBHQQ",
                name_off,
                (bind << 4) | typ,
                0,
                shndx,
                0x1000 if shndx else 0,
                16 if shndx else 0,
            )
        )

    section_payloads = [
        None,  # null section
        bytes([0x90] * 16),  # .text
        bytes(symtab),  # .dynsym
        bytes(strtab),  # .dynstr
        ELF_BUILD_ID,  # .note.gnu.build-id
        bytes(shstr),  # .shstrtab
    ]
    section_types = [0, 1, 11, 3, 7, 3]
    section_entsizes = [0, 0, 24, 0, 0, 0]
    count = len(section_payloads)
    ehsize = 64
    shentsize = 64
    offsets = [0] * count
    sizes = [0] * count
    blob = bytearray()
    cursor = ehsize
    for i in range(1, count):
        data = section_payloads[i]
        offsets[i] = cursor
        sizes[i] = len(data)
        blob.extend(data)
        cursor += len(data)
        pad = align_up(cursor, 8) - cursor
        if pad:
            blob.extend(b"\0" * pad)
            cursor += pad
    shoff = cursor
    total = shoff + count * shentsize
    out = bytearray(total)
    out[0:4] = b"\x7fELF"
    out[4] = 2  # ELFCLASS64
    out[5] = 1  # little-endian
    out[6] = 1  # EV_CURRENT
    struct.pack_into("<H", out, 16, 3)  # ET_DYN
    struct.pack_into("<H", out, 18, 0x3E)  # x86-64
    struct.pack_into("<I", out, 20, 1)
    struct.pack_into("<Q", out, 40, shoff)
    struct.pack_into("<H", out, 52, ehsize)
    struct.pack_into("<H", out, 58, shentsize)
    struct.pack_into("<H", out, 60, count)
    struct.pack_into("<H", out, 62, count - 1)  # e_shstrndx = .shstrtab
    out[ehsize : ehsize + len(blob)] = blob
    dynsym_link = 3 if dynsym_link_override is None else dynsym_link_override
    for i in range(count):
        h = shoff + i * shentsize
        struct.pack_into("<I", out, h, name_offsets[i])
        struct.pack_into("<I", out, h + 4, section_types[i])
        struct.pack_into("<Q", out, h + 24, offsets[i])
        struct.pack_into("<Q", out, h + 32, sizes[i])
        if i == 2:
            struct.pack_into("<I", out, h + 40, dynsym_link)
        if i == 3:
            struct.pack_into("<I", out, h + 40, 0)
        struct.pack_into("<Q", out, h + 56, section_entsizes[i])
    return bytes(out)


def assert_clean(data: bytes, label: str) -> None:
    lowered = data.lower()
    for needle in [b"users", b"appdata", b"\\temp", b"/tmp/", b"d:\\nrea"]:
        if needle in lowered:
            raise AssertionError(f"hygiene failure in {label}: found {needle!r}")
    for i in range(len(data) - 2):
        if data[i : i + 1].isalpha() and data[i + 1 : i + 2] == b":" and data[i + 2 : i + 3] in (b"\\", b"/"):
            raise AssertionError(f"hygiene failure in {label}: drive path at offset {i}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", default="", help="optional build-info JSON path")
    parser.add_argument("--release-dir", default=str(RELEASE_DIR))
    args = parser.parse_args()
    release = Path(args.release_dir).resolve()

    outputs = {
        "baseline/win/native-exports-pe.dll": build_pe(export_names=PE_EXPORT_NAMES),
        "stripped/win/native-exports-clean.dll": build_pe(export_names=None),
        "baseline/linux/native-exports-elf.so": build_elf64_dynsym(ELF_EXPORTS),
        "stripped/linux/native-exports-clean.so": build_elf64_dynsym(ELF_CLEAN_IMPORTS),
        "corrupt/native-exports-bad-export.dll": build_pe(
            export_names=PE_EXPORT_NAMES, export_rva_override=0x7FFF0000
        ),
        "corrupt/native-exports-bad-dynsym.so": build_elf64_dynsym(
            ELF_EXPORTS, dynsym_link_override=999
        ),
    }
    for rel, data in outputs.items():
        assert_clean(data, rel)
        path = release / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    if args.report:
        report_path = Path(args.report)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        files = []
        for rel in outputs:
            full = release / rel
            data = full.read_bytes()
            files.append(
                {
                    "path": f"fixtures/native-exports-demo/release/{rel}",
                    "bytes": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                }
            )
        report = {
            "schema_version": "1.0",
            "label": "MEASURED",
            "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "fixture": "fixtures/native-exports-demo",
            "toolchain": {
                "python": platform.python_version(),
                "kind": "deterministic synthetic bytes; no compiler or linker used",
            },
            "outputs": files,
        }
        report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"native-exports-demo: wrote {len(outputs)} deterministic fixture binaries")
    return 0


if __name__ == "__main__":
    sys.exit(main())
