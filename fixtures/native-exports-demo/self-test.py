#!/usr/bin/env python3
"""Self-test for the committed synthetic exported-symbol fixtures.

Verifies presence, PE32+ export directory structure and names, ELF64
.dynsym/.dynstr linkage and defined exports, clean/minimal controls, the
intentionally malformed fixtures, and hygiene (no drive/user/temp/repo
absolute paths). Does not execute any fixture.
"""

import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent / "release"
EXPECTED_PE_EXPORTS = {"DemoPricingEngine", "ComputeQuote", "InternalSeatRate"}
EXPECTED_ELF_EXPORTS = {"DemoPricingEngine", "ComputeQuote", "SeatRateLookup"}


def cstr(data: bytes, off: int) -> str:
    end = data.find(b"\0", off)
    if end < 0:
        raise AssertionError(f"unterminated string at offset {off}")
    return data[off:end].decode("ascii")


def parse_pe(data: bytes) -> dict:
    if data[0:2] != b"MZ":
        raise AssertionError("missing MZ magic")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e_lfanew : e_lfanew + 4] != b"PE\0\0":
        raise AssertionError("missing PE signature")
    coff = e_lfanew + 4
    nsec = struct.unpack_from("<H", data, coff + 2)[0]
    opt_size = struct.unpack_from("<H", data, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic != 0x20B:
        raise AssertionError(f"expected PE32+ magic 0x20b, got 0x{magic:x}")
    nrva = struct.unpack_from("<I", data, opt + 108)[0]
    if nrva < 1:
        raise AssertionError("PE32+ optional header has no data directories")
    dir_start = 112
    export_rva, export_size = struct.unpack_from("<II", data, opt + dir_start)
    sec_table = opt + opt_size
    sections = []
    for i in range(nsec):
        h = sec_table + i * 40
        name = data[h : h + 8].split(b"\0", 1)[0].decode("ascii")
        vsize, va, rsize, rptr = struct.unpack_from("<IIII", data, h + 8)
        if rsize and rptr + rsize > len(data):
            raise AssertionError(f"section {name} raw range outside file")
        sections.append(
            {"name": name, "vsize": vsize, "va": va, "rsize": rsize, "rptr": rptr}
        )
    result = {
        "sections": sections,
        "export_rva": export_rva,
        "export_size": export_size,
        "exports": [],
        "library": "",
    }
    if export_rva == 0 and export_size == 0:
        return result
    mapped = None
    for sec in sections:
        span = max(sec["vsize"], sec["rsize"])
        if sec["va"] <= export_rva < sec["va"] + span:
            delta = export_rva - sec["va"]
            if delta + 40 > sec["rsize"]:
                raise AssertionError("export directory outside section raw data")
            mapped = sec["rptr"] + delta
            break
    if mapped is None:
        result["malformed_export_rva"] = True
        return result
    if export_size < 40:
        raise AssertionError("export directory smaller than header")
    header = data[mapped : mapped + 40]
    name_rva, base, nfunc, nnames, addr_funcs, addr_names, addr_ords = struct.unpack_from(
        "<IIIIIII", header, 12
    )

    def rva_to_off(rva: int, length: int) -> int:
        for sec in sections:
            span = max(sec["vsize"], sec["rsize"])
            if sec["va"] <= rva < sec["va"] + span:
                delta = rva - sec["va"]
                if delta + length > sec["rsize"]:
                    break
                return sec["rptr"] + delta
        raise AssertionError(f"RVA 0x{rva:x} is not file-backed")

    result["library"] = cstr(data, rva_to_off(name_rva, 1))
    result["ordinal_base"] = base
    result["num_functions"] = nfunc
    result["num_names"] = nnames
    if nfunc:
        rva_to_off(addr_funcs, nfunc * 4)
    if nnames:
        names_off = rva_to_off(addr_names, nnames * 4)
        ords_off = rva_to_off(addr_ords, nnames * 2)
        names = []
        for i in range(nnames):
            entry_rva = struct.unpack_from("<I", data, names_off + i * 4)[0]
            ordinal = struct.unpack_from("<H", data, ords_off + i * 2)[0]
            if ordinal >= nfunc:
                raise AssertionError(f"export ordinal {ordinal} out of range")
            names.append(cstr(data, rva_to_off(entry_rva, 1)))
        result["exports"] = names
    return result


def parse_elf64(data: bytes) -> dict:
    if data[0:4] != b"\x7fELF":
        raise AssertionError("missing ELF magic")
    if data[4] != 2 or data[5] != 1 or data[6] != 1:
        raise AssertionError("expected ELF64 little-endian version 1")
    e_type = struct.unpack_from("<H", data, 16)[0]
    if e_type != 3:
        raise AssertionError(f"expected ET_DYN, got {e_type}")
    shoff = struct.unpack_from("<Q", data, 40)[0]
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 58)
    if shentsize != 64 or shnum < 2 or shstrndx >= shnum:
        raise AssertionError("malformed ELF section header table")
    raw = []
    for i in range(shnum):
        h = shoff + i * shentsize
        name_off, sh_type = struct.unpack_from("<II", data, h)
        offset, size = struct.unpack_from("<QQ", data, h + 24)
        link = struct.unpack_from("<I", data, h + 40)[0]
        entsize = struct.unpack_from("<Q", data, h + 56)[0]
        raw.append(
            {
                "name_off": name_off,
                "type": sh_type,
                "offset": offset,
                "size": size,
                "link": link,
                "entsize": entsize,
            }
        )
    shstr = raw[shstrndx]
    shstr_data = data[shstr["offset"] : shstr["offset"] + shstr["size"]]
    for sec in raw:
        sec["name"] = cstr(shstr_data, sec["name_off"])
    result = {"sections": {s["name"]: s for s in raw if s["name"]}, "exports": [], "imports": []}
    dynsym = result["sections"].get(".dynsym")
    dynstr = result["sections"].get(".dynstr")
    if dynsym is None or dynstr is None:
        return result
    if dynsym["type"] != 11 or dynstr["type"] != 3:
        raise AssertionError("unexpected .dynsym/.dynstr section types")
    if dynsym["entsize"] != 24:
        raise AssertionError(f"unexpected .dynsym entsize {dynsym['entsize']}")
    if dynsym["link"] != raw.index(dynstr):
        result["malformed_link"] = True
        return result
    strtab = data[dynstr["offset"] : dynstr["offset"] + dynstr["size"]]
    count = dynsym["size"] // 24
    for i in range(count):
        off = dynsym["offset"] + i * 24
        name_off, info, _other, shndx = struct.unpack_from("<IBBH", data, off)
        bind = info >> 4
        name = "" if name_off == 0 else cstr(strtab, name_off)
        if shndx == 0:
            if name:
                result["imports"].append(name)
            continue
        if bind in (1, 2) and name:
            result["exports"].append(name)
    return result


def assert_hygiene(path: Path) -> None:
    data = path.read_bytes()
    lowered = data.lower()
    for needle in [b"users", b"appdata", b"\\temp", b"/tmp/", b"d:\\nrea"]:
        if needle in lowered:
            raise AssertionError(f"{path.name}: found forbidden path fragment {needle!r}")
    if re.search(rb"[A-Za-z]:[\\/]", data):
        raise AssertionError(f"{path.name}: found drive-letter path")
    repo_root = str(Path(__file__).resolve().parents[2]).encode("utf-8")
    if repo_root and repo_root.lower() in lowered:
        raise AssertionError(f"{path.name}: found repository absolute path")


def main() -> int:
    checks = 0
    passed = 0

    def check(cond: bool, label: str) -> None:
        nonlocal checks, passed
        checks += 1
        if cond:
            passed += 1
            print(f"ok {label}")
        else:
            print(f"FAIL {label}")

    files = {
        "pe_baseline": ROOT / "baseline/win/native-exports-pe.dll",
        "pe_clean": ROOT / "stripped/win/native-exports-clean.dll",
        "elf_baseline": ROOT / "baseline/linux/native-exports-elf.so",
        "elf_clean": ROOT / "stripped/linux/native-exports-clean.so",
        "pe_corrupt": ROOT / "corrupt/native-exports-bad-export.dll",
        "elf_corrupt": ROOT / "corrupt/native-exports-bad-dynsym.so",
    }
    present = all(p.is_file() for p in files.values())
    check(present, "all six fixture binaries present")
    if not present:
        print(f"native-exports-demo self-test: {passed}/{checks} checks passed")
        return 1

    for path in files.values():
        try:
            assert_hygiene(path)
            ok = True
        except AssertionError as exc:
            print(f"  {exc}")
            ok = False
        check(ok, f"{path.relative_to(ROOT)} clean bytes (no personal/local paths)")

    pe_base = parse_pe(files["pe_baseline"].read_bytes())
    check(
        pe_base.get("library") == "demo-pricing.dll"
        and set(pe_base.get("exports", [])) == EXPECTED_PE_EXPORTS
        and pe_base.get("num_names") == 3
        and pe_base.get("ordinal_base") == 1,
        "PE32+ export directory parses with expected library and 3 exported names",
    )
    pe_clean = parse_pe(files["pe_clean"].read_bytes())
    check(
        pe_clean.get("export_rva") == 0
        and pe_clean.get("export_size") == 0
        and pe_clean.get("exports") == [],
        "clean PE32+ control has no export directory",
    )
    pe_corrupt = parse_pe(files["pe_corrupt"].read_bytes())
    check(
        pe_corrupt.get("malformed_export_rva") is True,
        "corrupt PE32+ fixture has an unmapped export-directory RVA",
    )

    elf_base = parse_elf64(files["elf_baseline"].read_bytes())
    check(
        set(elf_base.get("exports", [])) == EXPECTED_ELF_EXPORTS
        and elf_base.get("imports") == ["__libc_start_main"],
        "ELF64 .dynsym/.dynstr parses with 3 defined exports and 1 skipped import",
    )
    elf_clean = parse_elf64(files["elf_clean"].read_bytes())
    check(
        elf_clean.get("exports") == []
        and set(elf_clean.get("imports", [])) == {"__libc_start_main", "strcmp"},
        "clean ELF64 control has only undefined dynamic imports",
    )
    elf_corrupt = parse_elf64(files["elf_corrupt"].read_bytes())
    check(
        elf_corrupt.get("malformed_link") is True,
        "corrupt ELF64 fixture links .dynsym to an invalid section index",
    )

    print(f"native-exports-demo self-test: {passed}/{checks} checks passed")
    return 0 if passed == checks else 1


if __name__ == "__main__":
    sys.exit(main())
