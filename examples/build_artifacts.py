#!/usr/bin/env python3
"""Build original NREA example release artifacts.

Everything generated here is first-party synthetic sample content for
authorized release-validation demos. No real credentials, personal paths,
or third-party game binaries are included.

Usage (from the repository root):
    python3 examples/build_artifacts.py
"""
from __future__ import annotations

import hashlib
import os
import stat
import struct
import subprocess
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MARKER = "DEMO_ONLY_NOT_A_REAL_SECRET_0000"


def write(path: Path, data: str | bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, str):
        path.write_text(data, encoding="utf-8", newline="\n")
    else:
        path.write_bytes(data)


def sha1(data: bytes) -> bytes:
    return hashlib.sha1(data).digest()


def uleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def wasm_with_name_section(export_name: str, const_value: int) -> bytes:
    """Minimal i32 module plus a custom `name` section for metadata scanning."""
    type_sec = bytes([0x01, 0x60, 0x00, 0x01, 0x7F])  # () -> i32
    func_sec = bytes([0x01, 0x00])
    export_bytes = export_name.encode("utf-8")
    export_sec = bytes([0x01, len(export_bytes)]) + export_bytes + bytes([0x00, 0x00])
    # locals=0, i32.const <n>, end. const uses signed LEB; keep values small/positive.
    body = bytes([0x00, 0x41]) + uleb(const_value) + bytes([0x0B])
    code_sec = bytes([0x01, len(body)]) + body
    name = b"name"
    name_payload = uleb(len(name)) + name + b"\x01\x00" + bytes([len(export_bytes)]) + export_bytes
    custom = bytes([0x00]) + uleb(len(name_payload)) + name_payload

    def section(sec_id: int, payload: bytes) -> bytes:
        return bytes([sec_id]) + uleb(len(payload)) + payload

    return (
        b"\x00asm\x01\x00\x00\x00"
        + custom
        + section(1, type_sec)
        + section(3, func_sec)
        + section(7, export_sec)
        + section(10, code_sec)
    )


def build_godot_pck(entries: list[tuple[str, bytes]]) -> bytes:
    magic = b"GDPC"
    version = 2
    header_size = 100
    prepared = []
    for path, content in sorted(entries, key=lambda item: item[0]):
        raw = path.encode("utf-8")
        pad = (4 - (len(raw) % 4)) % 4
        prepared.append(
            {
                "path": raw + (b"\x00" * pad),
                "content": content,
                "md5": hashlib.md5(content).digest(),
                "offset": 0,
            }
        )
    dir_size = sum(4 + len(e["path"]) + 8 + 8 + 16 + 4 for e in prepared)
    file_base = header_size + dir_size
    if file_base % 16:
        file_base += 16 - (file_base % 16)
    data = bytearray()
    for entry in prepared:
        while len(data) % 4:
            data.append(0)
        entry["offset"] = len(data)
        data.extend(entry["content"])
    while len(data) % 4:
        data.append(0)
    header = bytearray(header_size)
    header[0:4] = magic
    struct.pack_into("<I", header, 4, version)
    struct.pack_into("<III", header, 8, 4, 3, 0)
    struct.pack_into("<I", header, 20, 0)
    struct.pack_into("<Q", header, 24, file_base)
    struct.pack_into("<I", header, 96, len(prepared))
    directory = bytearray()
    for entry in prepared:
        directory.extend(struct.pack("<I", len(entry["path"])))
        directory.extend(entry["path"])
        directory.extend(struct.pack("<Q", entry["offset"]))
        directory.extend(struct.pack("<Q", len(entry["content"])))
        directory.extend(entry["md5"])
        directory.extend(struct.pack("<I", 0))
    gap = b"\x00" * (file_base - (len(header) + len(directory)))
    return bytes(header) + bytes(directory) + gap + bytes(data)


def fstring(text: str) -> bytes:
    encoded = text.encode("utf-8")
    return struct.pack("<i", len(encoded) + 1) + encoded + b"\x00"


def build_unreal_pak(entries: list[tuple[str, bytes]]) -> bytes:
    magic = 0x5A6F12E1
    version = 8
    data = bytearray()
    metas = []
    for name, content in sorted(entries, key=lambda item: item[0]):
        offset = len(data)
        digest = sha1(content)
        # offset placeholder 0 in the data record; real offset lives in the index.
        data.extend(struct.pack("<QQQ", 0, len(content), len(content)))
        data.extend(struct.pack("<I", 0))
        data.extend(digest)
        data.extend(b"\x00")
        data.extend(struct.pack("<I", 0))
        data.extend(content)
        metas.append((name, offset, len(content), digest))
    index_offset = len(data)
    index = bytearray()
    index.extend(fstring("../../../"))
    index.extend(struct.pack("<I", len(metas)))
    for name, offset, size, digest in metas:
        index.extend(fstring(name))
        index.extend(struct.pack("<QQQ", offset, size, size))
        index.extend(struct.pack("<I", 0))
        index.extend(digest)
        index.extend(b"\x00")
        index.extend(struct.pack("<I", 0))
    footer = bytearray()
    footer.extend(b"\x00" * 16)
    footer.extend(b"\x00")
    footer.extend(struct.pack("<I", magic))
    footer.extend(struct.pack("<I", version))
    footer.extend(struct.pack("<Q", index_offset))
    footer.extend(struct.pack("<Q", len(index)))
    footer.extend(sha1(bytes(index)))
    for name in ("Zlib", "Gzip", "Oodle", "Zstd", "LZ4"):
        slot = bytearray(32)
        slot[: len(name)] = name.encode("ascii")
        footer.extend(slot)
    return bytes(data) + bytes(index) + bytes(footer)


def build_synthetic_pe(pdb_name: str) -> bytes:
    """Parser fixture PE32+ with .debug, COFF symbols, and a CodeView PDB path."""
    data = bytearray(0x928)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x40)
    data[0x40:0x44] = b"PE\x00\x00"
    struct.pack_into("<H", data, 0x44, 0x8664)
    struct.pack_into("<H", data, 0x46, 3)
    struct.pack_into("<I", data, 0x4C, 0x900)
    struct.pack_into("<I", data, 0x50, 2)
    struct.pack_into("<H", data, 0x54, 240)
    struct.pack_into("<H", data, 0x56, 0x22)
    struct.pack_into("<H", data, 0x58, 0x20B)
    struct.pack_into("<I", data, 0x58 + 32, 0x1000)
    struct.pack_into("<I", data, 0x58 + 36, 0x200)
    struct.pack_into("<I", data, 0x58 + 56, 0x4000)
    struct.pack_into("<I", data, 0x58 + 60, 0x200)
    struct.pack_into("<H", data, 0x58 + 68, 3)
    struct.pack_into("<I", data, 0x58 + 108, 16)
    struct.pack_into("<I", data, 0x58 + 112 + 48, 0x3000)
    struct.pack_into("<I", data, 0x58 + 112 + 52, 28)

    def section(off: int, name: bytes, vsize: int, va: int, rawsize: int, rawptr: int, chars: int) -> None:
        data[off : off + len(name)] = name
        struct.pack_into("<I", data, off + 8, vsize)
        struct.pack_into("<I", data, off + 12, va)
        struct.pack_into("<I", data, off + 16, rawsize)
        struct.pack_into("<I", data, off + 20, rawptr)
        struct.pack_into("<I", data, off + 36, chars)

    section(0x148, b".text", 0x200, 0x1000, 0x200, 0x200, 0x60000020)
    section(0x170, b".debug", 0x100, 0x2000, 0x100, 0x400, 0x40000040)
    section(0x198, b".rdata", 0x400, 0x3000, 0x400, 0x500, 0x40000040)
    pdb_path = f"C:\\build\\lantern\\{pdb_name}".encode("ascii")
    rec_len = 24 + len(pdb_path) + 1
    struct.pack_into("<I", data, 0x50C, 2)
    struct.pack_into("<I", data, 0x510, rec_len)
    struct.pack_into("<I", data, 0x514, 0x3100)
    struct.pack_into("<I", data, 0x518, 0x600)
    data[0x600:0x604] = b"RSDS"
    for i in range(16):
        data[0x604 + i] = i
    struct.pack_into("<I", data, 0x614, 1)
    data[0x618 : 0x618 + len(pdb_path)] = pdb_path
    data[0x618 + len(pdb_path)] = 0
    struct.pack_into("<I", data, 0x924, 4)
    return bytes(data)


def build_macho_debug() -> bytes:
    """Thin 64-bit little-endian Mach-O with DWARF sections and a symbol table."""
    header_size = 32
    seg_header = 72
    sect_size = 80
    nlist_size = 16
    segments = [
        ("__TEXT", [("__text", 64, False)]),
        ("__DWARF", [("__debug_info", 96, False), ("__debug_line", 48, False)]),
    ]
    nsyms, strsize = 2, 32
    cmd_sizes = [seg_header + len(sects) * sect_size for _, sects in segments]
    cmd_sizes.append(24)  # LC_SYMTAB
    ncmds = len(cmd_sizes)
    sizeofcmds = sum(cmd_sizes)
    data_start = header_size + sizeofcmds
    if data_start % 16:
        data_start += 16 - (data_start % 16)

    cursor = data_start
    places = []
    ranges = []
    for _, sections in segments:
        seg_places = []
        min_off = None
        max_end = 0
        for _, size, _zf in sections:
            off = cursor
            cursor += size
            seg_places.append(off)
            min_off = off if min_off is None else min(min_off, off)
            max_end = max(max_end, off + size)
        places.append(seg_places)
        ranges.append((min_off or 0, (max_end - min_off) if min_off is not None else 0))
    symoff = cursor
    cursor += nsyms * nlist_size
    stroff = cursor
    cursor += strsize
    out = bytearray(cursor)
    out[0:4] = bytes([0xCF, 0xFA, 0xED, 0xFE])
    struct.pack_into("<IIIIII", out, 4, 0x01000007, 3, 2, ncmds, sizeofcmds, 0)
    struct.pack_into("<I", out, 28, 0)

    def put_name(buf: bytearray, off: int, name: str) -> None:
        raw = name.encode("ascii")
        buf[off : off + len(raw)] = raw

    off = header_size
    for si, (segname, sections) in enumerate(segments):
        struct.pack_into("<II", out, off, 0x19, cmd_sizes[si])
        put_name(out, off + 8, segname)
        fileoff, filesize = ranges[si]
        struct.pack_into("<QQ", out, off + 40, fileoff, filesize)
        struct.pack_into("<I", out, off + 64, len(sections))
        so = off + seg_header
        for ci, (sectname, size, _zf) in enumerate(sections):
            put_name(out, so, sectname)
            put_name(out, so + 16, segname)
            struct.pack_into("<Q", out, so + 40, size)
            struct.pack_into("<I", out, so + 48, places[si][ci])
            so += sect_size
        off += cmd_sizes[si]
    struct.pack_into("<IIIIII", out, off, 0x2, 24, symoff, nsyms, stroff, strsize)
    return bytes(out)


def _proto_varint(value: int) -> bytes:
    out = bytearray()
    while value > 127:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def _proto_bytes(number: int, payload: bytes) -> bytes:
    return bytes([(number << 3) | 2]) + _proto_varint(len(payload)) + payload


def _proto_attr(name: str, raw: str | None, bit: int | None, namespace: str) -> bytes:
    parts = [_proto_bytes(1, namespace.encode("utf-8")), _proto_bytes(2, name.encode("utf-8"))]
    if raw is not None:
        parts.append(_proto_bytes(3, raw.encode("utf-8")))
    if bit is not None:
        # AAPT2 primitive: field 7 holds a message whose field 8 is the boolean.
        primitive = bytes([0x40]) + _proto_varint(bit)
        parts.append(_proto_bytes(6, _proto_bytes(7, primitive)))
    return _proto_bytes(4, b"".join(parts))


def bundle_manifest_debuggable() -> bytes:
    """Minimal AAPT2 XmlNode protobuf with android:debuggable=true."""
    android = "http://schemas.android.com/apk/res/android"
    application = _proto_bytes(
        1,
        _proto_bytes(3, b"application") + _proto_attr("debuggable", "true", 1, android),
    )
    manifest = (
        _proto_bytes(3, b"manifest")
        + _proto_attr("package", "org.nrea.lantern", None, "")
        + _proto_bytes(5, application)
    )
    return _proto_bytes(1, manifest)


def write_zip(path: Path, entries: dict[str, str | bytes]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            payload = content.encode("utf-8") if isinstance(content, str) else content
            info = zipfile.ZipInfo(name)
            info.date_time = (2026, 1, 1, 0, 0, 0)
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, payload)


def compile_linux_elf(src: Path, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    repo = ROOT.parent
    cmd = [
        "gcc",
        "-O2",
        "-g",
        f"-ffile-prefix-map={repo}=.",
        f"-fdebug-prefix-map={repo}=.",
        "-o",
        str(dest),
        str(src),
    ]
    subprocess.run(cmd, check=True)
    dest.chmod(dest.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def compile_rust_debug(src: Path, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    repo = ROOT.parent
    cmd = [
        "rustc",
        "-g",
        f"--remap-path-prefix={repo}=.",
        "--remap-path-prefix=/rustc/=rustc/",
        "-o",
        str(dest),
        str(src),
    ]
    subprocess.run(cmd, check=True)


def source_map(file_name: str, source_name: str, source: str) -> str:
    escaped = source.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
    return (
        "{\n"
        '  "version": 3,\n'
        f'  "file": "{file_name}",\n'
        '  "sourceRoot": "",\n'
        f'  "sources": ["{source_name}"],\n'
        f'  "sourcesContent": ["{escaped}"],\n'
        '  "names": [],\n'
        '  "mappings": "AAAA"\n'
        "}\n"
    )


def build_unity() -> None:
    rel = ROOT / "unity" / "release"
    write(rel / "LanternQuest.dat", "lantern-quest-runtime-pack\n")
    write(rel / "LanternQuest_Data" / "boot.config", "gfx-enable-gfx-jobs=1\n")
    write(rel / "LanternQuest_Data" / "Managed" / "Assembly-CSharp.dll.txt", "synthetic managed placeholder\n")
    write(rel / "debug" / "LanternQuest.pdb", "synthetic unity pdb placeholder\n")
    write(
        rel / "src" / "LanternPricing.cs",
        "// Synthetic Unity pricing table. Not a real product.\n"
        "public static class LanternPricing {\n"
        "  public static int Quote(int lanterns) { return lanterns * 250; }\n"
        "}\n",
    )
    write(
        rel / "config" / "dev.json",
        '{\n  "environment": "development",\n  "demoMarker": "' + MARKER + '"\n}\n',
    )
    write(
        rel / "docs" / "design-notes.md",
        "# Internal design notes\n\nKeep lantern pricing server-side before shipping.\n",
    )
    write(
        rel / "logic" / "unlock.nrea",
        "fn unlock_gate(lanterns) {\n  if lanterns >= 3 {\n    return 1\n  }\n  return 0\n}\n",
    )
    write(rel / "LanternQuest.exe", build_synthetic_pe("LanternQuest.pdb"))


def build_unreal() -> None:
    rel = ROOT / "unreal" / "release"
    write(rel / "LanternGame" / "Content" / "Data" / "Balance.json", '{"lanterns":3}\n')
    write(rel / "LanternGame" / "Config" / "DefaultGame.ini", "[/Script/Engine.Game]\nName=LanternGame\n")
    write(rel / "LanternGame" / "Config" / "DefaultEditor.ini", "[Editor]\nShowLogs=true\n")
    write(
        rel / "LanternGame" / "Source" / "LanternGame" / "Pricing.cpp",
        "// Synthetic Unreal pricing helper.\nint LanternQuote(int n) { return n * 250; }\n",
    )
    write(rel / "LanternGame" / "Binaries" / "Win64" / "LanternGame.pdb", "synthetic unreal pdb\n")
    write(rel / "docs" / "design-notes.md", "# Internal notes\n\nDo not ship editor config.\n")
    write(
        rel / "logic" / "unlock.nrea",
        "fn unlock_gate(chapter) {\n  if chapter >= 2 {\n    return 1\n  }\n  return 0\n}\n",
    )
    pak = build_unreal_pak(
        [
            ("Content/Data/Balance.json", b'{"lanterns":3}\n'),
            ("Config/DefaultEditor.ini", b"[Editor]\nShowLogs=true\n"),
            ("Source/LanternGame/Pricing.cpp", b"int LanternQuote(int n) { return n * 250; }\n"),
            ("docs/design-notes.md", b"# Internal notes\n"),
        ]
    )
    write(rel / "LanternGame" / "Content" / "Paks" / "LanternGame-Windows.pak", pak)


def build_godot() -> None:
    rel = ROOT / "godot" / "release"
    write(rel / "lantern.dat", "godot-runtime-placeholder\n")
    write(rel / "config" / "dev.json", '{\n  "environment": "development"\n}\n')
    write(rel / "docs" / "design-notes.md", "# Internal notes\n\nStrip scripts from the exported PCK.\n")
    write(
        rel / "logic" / "unlock.nrea",
        "fn unlock_gate(relics) {\n  if relics >= 4 {\n    return 1\n  }\n  return 0\n}\n",
    )
    pck = build_godot_pck(
        [
            ("res://project.godot", b'config_version=5\n[application]\nconfig/name="Lantern Godot"\n'),
            ("res://scripts/LanternPricing.gd", b"extends Node\nfunc quote(n):\n\treturn n * 250\n"),
            ("res://config/dev.json", b'{"environment":"development"}\n'),
            ("res://docs/design-notes.md", b"# Internal notes\n"),
            ("res://debug/game.pdb", b"synthetic godot pdb\n"),
        ]
    )
    write(rel / "lantern.pck", pck)


def build_electron() -> None:
    rel = ROOT / "electron" / "release"
    write(
        rel / "resources" / "app" / "package.json",
        '{\n  "name": "lantern-electron",\n  "main": "main.js"\n}\n',
    )
    write(
        rel / "resources" / "app" / "main.js",
        "// Synthetic Electron main process.\nconsole.log('lantern-electron');\n",
    )
    src = "export function quote(n) { return n * 250; }\n"
    write(rel / "resources" / "app" / "src" / "pricing.ts", src)
    write(
        rel / "resources" / "app" / "app.js.map",
        source_map("app.js", "src/pricing.ts", src),
    )
    write(rel / "resources" / "app" / "config" / "dev.json", '{\n  "environment": "development"\n}\n')
    write(rel / "docs" / "design-notes.md", "# Internal notes\n\nDo not ship source maps.\n")
    write(
        rel / "logic" / "unlock.nrea",
        "fn unlock_gate(flag) {\n  if flag == 1 {\n    return 1\n  }\n  return 0\n}\n",
    )
    write(rel / "lantern.dat", "electron-runtime-placeholder\n")


def build_wasm() -> None:
    rel = ROOT / "wasm" / "release"
    write(rel / "index.html", "<!doctype html><title>Lantern WASM</title><script src='loader.js'></script>\n")
    write(rel / "loader.js", "WebAssembly.instantiateStreaming(fetch('score.wasm'));\n")
    write(rel / "score.wasm", wasm_with_name_section("score_gate", 7))
    src = "export function scoreGate(n) { return n === 7 ? 1 : 0; }\n"
    write(rel / "src" / "score.ts", src)
    write(rel / "score.js.map", source_map("score.js", "src/score.ts", src))
    write(rel / "config" / "dev.json", '{\n  "environment": "development"\n}\n')
    write(rel / "docs" / "design-notes.md", "# Internal notes\n\nWASM is not a secrecy boundary.\n")
    write(
        rel / "logic" / "score.nrea",
        "fn score_gate(score) {\n  if score == 7 {\n    return 1\n  }\n  return 0\n}\n",
    )


def build_rust() -> None:
    src = ROOT / "rust" / "src" / "main.rs"
    write(
        src,
        "fn quote(lanterns: i32) -> i32 { lanterns * 250 }\n"
        "fn main() {\n"
        "    let args: Vec<String> = std::env::args().collect();\n"
        "    if args.iter().any(|a| a == \"--self-test\") {\n"
        "        assert_eq!(quote(4), 1000);\n"
        "        println!(\"PASS\");\n"
        "        return;\n"
        "    }\n"
        "    println!(\"lantern-cli quote={}\", quote(4));\n"
        "}\n",
    )
    rel = ROOT / "rust" / "release"
    write(rel / "src" / "main.rs", src.read_text(encoding="utf-8"))
    write(rel / "config" / "dev.json", '{\n  "environment": "development"\n}\n')
    write(rel / "docs" / "design-notes.md", "# Internal notes\n\nShip the stripped binary only.\n")
    write(rel / "lantern.dat", "rust-runtime-placeholder\n")
    write(
        rel / "logic" / "unlock.nrea",
        "fn unlock_gate(code) {\n  if code == 42 {\n    return 1\n  }\n  return 0\n}\n",
    )
    compile_rust_debug(src, rel / "lantern-cli.elf")


def build_dotnet() -> None:
    rel = ROOT / "dotnet" / "release"
    write(rel / "HarborQuote.runtimeconfig.json", '{\n  "runtimeOptions": { "tfm": "net8.0" }\n}\n')
    write(rel / "HarborQuote.deps.json", '{\n  "runtimeTarget": { "name": ".NETCoreApp,Version=v8.0" }\n}\n')
    write(rel / "HarborQuote.dll.txt", "synthetic managed assembly placeholder\n")
    write(rel / "HarborQuote.pdb", "synthetic dotnet pdb placeholder\n")
    write(
        rel / "appsettings.Development.json",
        '{\n  "Logging": { "LogLevel": { "Default": "Debug" } }\n}\n',
    )
    write(
        rel / "src" / "QuoteEngine.cs",
        "public static class QuoteEngine { public static int Quote(int n) => n * 250; }\n",
    )
    write(rel / "docs" / "dev-notes.md", "# Internal notes\n\nDo not ship Development settings.\n")
    write(rel / "harbor.dat", "dotnet-runtime-placeholder\n")
    write(
        rel / "logic" / "unlock.nrea",
        "fn unlock_gate(plan) {\n  if plan >= 2 {\n    return 1\n  }\n  return 0\n}\n",
    )


def build_javascript() -> None:
    rel = ROOT / "javascript" / "release"
    src = "export function quote(n, member) { return member ? n * 200 : n * 250; }\n"
    write(rel / "index.html", "<!doctype html><script src='app.js'></script>\n")
    write(rel / "app.js", "function quote(n, member){ return member ? n * 200 : n * 250; }\n")
    write(rel / "src" / "app.ts", src)
    write(rel / "app.js.map", source_map("app.js", "src/app.ts", src))
    write(rel / "config" / "dev.json", '{\n  "environment": "development"\n}\n')
    write(rel / "docs" / "design-notes.md", "# Internal notes\n\nRemove source maps from the CDN upload.\n")
    write(
        rel / "logic" / "rules.js",
        "// nrea-vm\nfunction grantBonus(score) {\n  if (score > 50) {\n    return 5;\n  }\n  return 0;\n}\n",
    )


def build_android() -> None:
    unpacked = ROOT / "android" / "release"
    write(
        unpacked / "AndroidManifest.xml",
        '<manifest><application android:debuggable="true" android:label="Lantern"/></manifest>\n',
    )
    write(unpacked / "assets" / "www" / "app.js", "function quote(n){ return n * 250; }\n")
    src = "export function quote(n) { return n * 250; }\n"
    write(unpacked / "assets" / "src" / "Pricing.java", "public class Pricing { public static int quote(int n) { return n * 250; } }\n")
    write(unpacked / "assets" / "www" / "app.js.map", source_map("app.js", "src/app.ts", src))
    write(unpacked / "config" / "dev.json", '{\n  "environment": "development"\n}\n')
    write(unpacked / "docs" / "design-notes.md", "# Internal notes\n\nDisable debuggable before Play upload.\n")
    write(unpacked / "lantern.dat", "android-runtime-placeholder\n")
    write(
        unpacked / "logic" / "unlock.nrea",
        "fn unlock_gate(level) {\n  if level >= 5 {\n    return 1\n  }\n  return 0\n}\n",
    )
    apk_entries = {
        "AndroidManifest.xml": (unpacked / "AndroidManifest.xml").read_text(encoding="utf-8"),
        "assets/www/app.js": (unpacked / "assets" / "www" / "app.js").read_text(encoding="utf-8"),
        "assets/www/app.js.map": (unpacked / "assets" / "www" / "app.js.map").read_text(encoding="utf-8"),
        "assets/src/Pricing.java": (unpacked / "assets" / "src" / "Pricing.java").read_text(encoding="utf-8"),
        "config/dev.json": (unpacked / "config" / "dev.json").read_text(encoding="utf-8"),
        "docs/design-notes.md": (unpacked / "docs" / "design-notes.md").read_text(encoding="utf-8"),
    }
    write_zip(ROOT / "android" / "release-apk" / "lantern.apk", apk_entries)
    # AAB manifests live under base/manifest/, not at the archive root.
    aab_entries = {
        "base/manifest/AndroidManifest.xml": bundle_manifest_debuggable(),
        "base/assets/www/app.js": apk_entries["assets/www/app.js"],
        "base/assets/www/app.js.map": apk_entries["assets/www/app.js.map"],
        "base/assets/src/Pricing.java": apk_entries["assets/src/Pricing.java"],
        "base/config/dev.json": apk_entries["config/dev.json"],
        "base/docs/design-notes.md": apk_entries["docs/design-notes.md"],
    }
    write_zip(ROOT / "android" / "release-apk" / "lantern.aab", aab_entries)


def build_native_linux() -> None:
    src = ROOT / "native-linux" / "src" / "lantern.c"
    write(
        src,
        "#include <stdio.h>\n"
        "#include <string.h>\n"
        "static int quote(int lanterns) { return lanterns * 250; }\n"
        "int main(int argc, char **argv) {\n"
        "  if (argc > 1 && strcmp(argv[1], \"--self-test\") == 0) {\n"
        "    if (quote(4) != 1000) return 1;\n"
        "    puts(\"PASS\");\n"
        "    return 0;\n"
        "  }\n"
        "  printf(\"lantern-linux quote=%d\\n\", quote(4));\n"
        "  return 0;\n"
        "}\n",
    )
    rel = ROOT / "native-linux" / "release"
    write(rel / "src" / "lantern.c", src.read_text(encoding="utf-8"))
    write(rel / "debug" / "lantern-linux.debug", "synthetic split debug placeholder\n")
    write(rel / "docs" / "design-notes.md", "# Internal notes\n\nStrip DWARF before shipping.\n")
    write(rel / "lantern.dat", "linux-runtime-placeholder\n")
    write(
        rel / "logic" / "unlock.nrea",
        "fn unlock_gate(code) {\n  if code == 9 {\n    return 1\n  }\n  return 0\n}\n",
    )
    compile_linux_elf(src, rel / "lantern-linux.elf")
    subprocess.run([str(rel / "lantern-linux.elf"), "--self-test"], check=True)


def build_native_windows() -> None:
    rel = ROOT / "native-windows" / "release"
    write(rel / "lantern-windows.exe", build_synthetic_pe("lantern-windows.pdb"))
    write(rel / "debug" / "lantern-windows.pdb", "synthetic windows pdb placeholder\n")
    write(rel / "src" / "lantern.c", "int quote(int n) { return n * 250; }\n")
    write(rel / "docs" / "design-notes.md", "# Internal notes\n\nDo not ship the PDB.\n")
    write(rel / "lantern.dat", "windows-runtime-placeholder\n")
    write(
        rel / "logic" / "unlock.nrea",
        "fn unlock_gate(code) {\n  if code == 11 {\n    return 1\n  }\n  return 0\n}\n",
    )


def build_native_macos() -> None:
    rel = ROOT / "native-macos" / "release"
    write(rel / "Lantern.app" / "Contents" / "MacOS" / "Lantern", build_macho_debug())
    write(
        rel / "Lantern.app" / "Contents" / "Info.plist",
        "<plist><dict><key>CFBundleName</key><string>Lantern</string></dict></plist>\n",
    )
    write(
        rel / "Lantern.app.dSYM" / "Contents" / "Resources" / "DWARF" / "Lantern",
        "synthetic dSYM placeholder\n",
    )
    write(rel / "src" / "lantern.c", "int quote(int n) { return n * 250; }\n")
    write(rel / "docs" / "design-notes.md", "# Internal notes\n\nKeep dSYM files private.\n")
    write(rel / "lantern.dat", "macos-runtime-placeholder\n")
    write(
        rel / "logic" / "unlock.nrea",
        "fn unlock_gate(code) {\n  if code == 13 {\n    return 1\n  }\n  return 0\n}\n",
    )
    entitlements = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<plist><dict>\n"
        "  <key>get-task-allow</key>\n"
        "  <true/>\n"
        "</dict></plist>\n"
    )
    write(rel / "Lantern.app" / "Contents" / "debug.entitlements", entitlements)


def main() -> None:
    os.chdir(ROOT)
    build_unity()
    build_unreal()
    build_godot()
    build_electron()
    build_wasm()
    build_rust()
    build_dotnet()
    build_javascript()
    build_android()
    build_native_linux()
    build_native_windows()
    build_native_macos()
    print("built original example release artifacts")


if __name__ == "__main__":
    main()
