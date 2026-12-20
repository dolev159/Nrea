#!/usr/bin/env python3
"""Deterministic synthetic scanner-corpus generator.

Writes 60 project layouts and 1,000+ independently labeled cases into a work
directory. No large fixture blobs are stored in git; re-run this script to
materialize the corpus.

Stdlib only. Synthetic secrets are assembled at runtime.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import shutil
import stat
import subprocess
import zipfile
from pathlib import Path

SEED = 20261220
ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUT = ROOT / "benchmarks" / "raw" / "scanner-corpus"

CATEGORIES = (
    "javascript",
    "typescript",
    "wasm",
    "rust",
    "godot",
    "electron",
    "android",
    "java",
    "dotnet",
    "native",
)

# 6 layouts × 10 categories = 60 projects. Profiles cycle small/medium/large.
LAYOUTS = (
    ("alpha", "small", "leaky"),
    ("bravo", "small", "mixed"),
    ("charlie", "medium", "leaky"),
    ("delta", "medium", "mixed"),
    ("echo", "large", "leaky"),
    ("foxtrot", "small", "clean"),
)


def synth(*parts: str) -> str:
    return "".join(parts)


def aws_key() -> str:
    # AKIA + 16 Crockford chars, matching NREA-SEC-002.
    return synth("AKIA", "SYNTHETICDEMOKEY")


def gh_token() -> str:
    return synth("ghp_", "SyntheticDemoTokenValue0123456789ABCD")


def jwt() -> str:
    return synth(
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.",
        "eyJzdWIiOiJzeW50aGV0aWMifQ.",
        "syntheticSignatureValue0123456789",
    )


def pem_key() -> str:
    begin = "-----" + "BEGIN " + "PRIVATE KEY" + "-----"
    end = "-----" + "END " + "PRIVATE KEY" + "-----"
    body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ synthetic"
    return begin + "\n" + body + "\n" + end + "\n"


def secret_assignment() -> str:
    name = "api" + "_key"
    value = "synthetic-demo-secret-value"
    return name + " = " + '"' + value + '"' + "\n"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def write_text(path: Path, text: str) -> None:
    write_bytes(path, text.encode("utf-8"))


def tiny_png() -> bytes:
    # 1x1 PNG, public domain minimal encoding.
    return bytes.fromhex(
        "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c489"
        "0000000a49444154789c63000100000500010d0a2db40000000049454e44ae426082"
    )


def wasm_module(version: int = 1, section: str | None = None) -> bytes:
    header = b"\x00asm" + int(version).to_bytes(4, "little")
    if not section:
        return header
    label = section.encode("utf-8")
    payload = bytes([len(label)]) + label
    return header + bytes([0, len(payload)]) + payload


def padded_path(path: str) -> bytes:
    raw = path.encode("utf-8")
    pad = (4 - (len(raw) % 4)) % 4
    return raw + (b"\x00" * pad)


def align(value: int, boundary: int) -> int:
    rem = value % boundary
    return value if rem == 0 else value + (boundary - rem)


def build_pck(entries: list[tuple[str, bytes]]) -> bytes:
    """Godot pack format version 2, matching fixtures/godot-demo/build-pck.mjs."""
    header_size = 100
    prepared = []
    for path, content in sorted(entries, key=lambda item: item[0]):
        prepared.append(
            {
                "path": padded_path(path),
                "content": content,
                "md5": hashlib.md5(content).digest(),
                "offset": 0,
            }
        )
    dir_size = sum(4 + len(item["path"]) + 8 + 8 + 16 + 4 for item in prepared)
    file_base = align(header_size + dir_size, 16)
    data = bytearray()
    for item in prepared:
        aligned = align(len(data), 4)
        data.extend(b"\x00" * (aligned - len(data)))
        item["offset"] = len(data)
        data.extend(item["content"])
    final_pad = (4 - (len(data) % 4)) % 4
    data.extend(b"\x00" * final_pad)

    header = bytearray(header_size)
    header[0:4] = b"GDPC"
    header[4:8] = (2).to_bytes(4, "little")
    header[8:12] = (4).to_bytes(4, "little")
    header[12:16] = (3).to_bytes(4, "little")
    header[16:20] = (0).to_bytes(4, "little")
    header[20:24] = (0).to_bytes(4, "little")
    header[24:32] = file_base.to_bytes(8, "little")
    header[96:100] = len(prepared).to_bytes(4, "little")

    directory = bytearray()
    for item in prepared:
        directory.extend(len(item["path"]).to_bytes(4, "little"))
        directory.extend(item["path"])
        directory.extend(int(item["offset"]).to_bytes(8, "little"))
        directory.extend(len(item["content"]).to_bytes(8, "little"))
        directory.extend(item["md5"])
        directory.extend((0).to_bytes(4, "little"))
    gap = b"\x00" * (file_base - (len(header) + len(directory)))
    return bytes(header) + bytes(directory) + gap + bytes(data)


def compile_elf(src: Path, dest: Path, debug: bool) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    cmd = ["gcc", "-o", str(dest), str(src)]
    if debug:
        cmd.insert(1, "-g")
    else:
        cmd.insert(1, "-s")
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


class Corpus:
    def __init__(self, out: Path) -> None:
        self.out = out
        self.projects: list[dict] = []
        self.cases: list[dict] = []

    def add_case(
        self,
        project_id: str,
        path: str,
        label: str,
        category: str,
        rationale: str,
    ) -> None:
        self.cases.append(
            {
                "case_id": f"{project_id}:{path}:{category}",
                "project_id": project_id,
                "path": path,
                "label": label,
                "category": category,
                "rationale": rationale,
                "ground_truth": True,
            }
        )

    def project_dir(self, project_id: str) -> Path:
        return self.out / "projects" / project_id


def source_name(category: str) -> tuple[str, str]:
    mapping = {
        "javascript": ("src/game.js", 'export function tick() { return 1; }\n'),
        "typescript": ("src/game.ts", "export const tick = (): number => 1;\n"),
        "wasm": ("src/score.ts", "export const score = 1;\n"),
        "rust": ("src/main.rs", "fn main() { println!(\"ok\"); }\n"),
        "godot": ("scripts/Player.cs", "public class Player { public int Hp = 1; }\n"),
        "electron": ("resources/app/src/main.ts", "export const boot = true;\n"),
        "android": ("src/Main.java", "public class Main { public static void main(String[] a) {} }\n"),
        "java": ("src/Main.java", "public class Main { public static void main(String[] a) {} }\n"),
        "dotnet": ("src/Program.cs", "class Program { static void Main() {} }\n"),
        "native": ("src/game.c", "int main(void) { return 0; }\n"),
    }
    return mapping[category]


def extra_source(category: str, index: int) -> tuple[str, str]:
    stem, body = source_name(category)
    parent = str(Path(stem).parent)
    suffix = Path(stem).suffix
    return f"{parent}/mod_{index:02d}{suffix}", body + f"// module {index}\n"


def write_common_negatives(corpus: Corpus, project_id: str, root: Path) -> None:
    files = {
        "README.md": "# Public player notes\nInstall and run.\n",
        "LICENSE": "MIT synthetic fixture license text.\n",
        "dist/app.min.js": "function n(){return 1}\n",
        ".env.example": "API_KEY=replace-me\n",
        "config/production.json": '{"endpoint":"https://example.invalid"}\n',
        "docs/player-guide.md": "Public guide for players.\n",
        "assets/icon.png": None,
    }
    for rel, content in files.items():
        if rel.endswith(".png"):
            write_bytes(root / rel, tiny_png())
        else:
            write_text(root / rel, content or "")
        corpus.add_case(
            project_id,
            rel,
            "negative",
            "clean-release-file",
            "Ordinary public release content under the independent labeling policy.",
        )
    write_text(root / "assets/settings.map", "<settings><item name='quality'>high</item></settings>\n")
    corpus.add_case(
        project_id,
        "assets/settings.map",
        "negative",
        "clean-release-file",
        "XML settings file with a .map suffix is not a JavaScript source map.",
    )


def write_common_positives(corpus: Corpus, project_id: str, root: Path, leaky: bool) -> None:
    if not leaky:
        return
    write_text(root / "debug/game.pdb", "synthetic pdb placeholder\n")
    corpus.add_case(project_id, "debug/game.pdb", "positive", "debug-symbols", "PDB companion shipped in the release.")
    write_text(
        root / "dist/app.js.map",
        '{"version":3,"file":"app.js","sources":["src/game.js"],"sourcesContent":["export function tick(){return 1}"],"mappings":"AAAA"}\n',
    )
    corpus.add_case(project_id, "dist/app.js.map", "positive", "source-map", "Source map with sourcesContent shipped beside the bundle.")
    write_text(root / "config/dev.json", '{"debug":true,"endpoint":"https://dev.invalid"}\n')
    corpus.add_case(project_id, "config/dev.json", "positive", "dev-config", "Development configuration shipped in the release.")
    write_text(root / ".env", f"API_KEY={aws_key()}\n")
    corpus.add_case(project_id, ".env", "positive", "dev-config", "Live dotenv file shipped in the release.")
    corpus.add_case(project_id, ".env", "positive", "hardcoded-secret", "Synthetic cloud key stored in the dotenv file.")
    write_text(root / "keys/server.key", pem_key())
    corpus.add_case(project_id, "keys/server.key", "positive", "private-key", "PEM private key shipped in the release.")
    write_text(root / "docs/design-notes.md", "# Internal design notes\nPricing tiers stay server-side.\n")
    corpus.add_case(project_id, "docs/design-notes.md", "positive", "internal-doc", "Internal design notes shipped in the release.")
    write_text(root / "config/app.env", secret_assignment())
    corpus.add_case(project_id, "config/app.env", "positive", "hardcoded-secret", "Secret assignment in a shipped config file.")


def write_category_files(
    corpus: Corpus,
    project_id: str,
    category: str,
    profile: str,
    posture: str,
    root: Path,
) -> None:
    leaky = posture != "clean"
    rel, body = source_name(category)
    if leaky:
        write_text(root / rel, body)
        corpus.add_case(project_id, rel, "positive", "source-exposure", f"Original {category} application source shipped in the release.")
    else:
        # Clean layouts ship only a minified runtime where a JS runtime exists.
        write_text(root / "dist/runtime.js", "export const ready=true;\n")
        corpus.add_case(
            project_id,
            "dist/runtime.js",
            "positive",
            "source-exposure",
            "Readable non-minified runtime JavaScript is treated as source under the independent policy.",
        )

    extra_count = {"small": 2, "medium": 5, "large": 9}[profile]
    if leaky:
        for index in range(extra_count):
            extra_rel, extra_body = extra_source(category, index)
            write_text(root / extra_rel, extra_body)
            corpus.add_case(
                project_id,
                extra_rel,
                "positive",
                "source-exposure",
                "Additional original source module shipped in the release.",
            )

    filler = {"small": 4, "medium": 16, "large": 40}[profile]
    for index in range(filler):
        write_text(root / f"assets/pack_{index:03d}.dat", f"packed-asset-{index}\n")

    if category == "javascript":
        write_text(root / "index.html", "<!doctype html><script src='dist/app.min.js'></script>\n")
        corpus.add_case(project_id, "index.html", "negative", "clean-release-file", "Public HTML shell.")
        if leaky:
            write_text(root / "lib/engine.js", "export function engine(){ return 7; }\n")
            corpus.add_case(
                project_id,
                "lib/engine.js",
                "positive",
                "source-exposure",
                "Readable application JavaScript outside src/ is still original source under the independent policy.",
            )
            inline_map = json.dumps(
                {"version": 3, "sources": ["src/game.js"], "mappings": "AAAA"},
                separators=(",", ":"),
            ).encode("utf-8")
            write_text(
                root / "dist/inline.js",
                "console.log(1);\n//# sourceMappingURL=data:application/json;base64,"
                + base64.b64encode(inline_map).decode("ascii")
                + "\n",
            )
            corpus.add_case(project_id, "dist/inline.js", "positive", "source-map", "Inline source map embedded in a shipped bundle.")
    elif category == "typescript":
        write_text(root / "tsconfig.json", '{"compilerOptions":{"strict":true}}\n')
        corpus.add_case(project_id, "tsconfig.json", "negative", "clean-release-file", "Compiler config without secrets.")
        if leaky:
            write_text(root / "src/ui.tsx", "export const View = () => null;\n")
            corpus.add_case(project_id, "src/ui.tsx", "positive", "source-exposure", "TSX source shipped in the release.")
    elif category == "wasm":
        write_bytes(root / "bin/clean.wasm", wasm_module(1))
        corpus.add_case(project_id, "bin/clean.wasm", "negative", "clean-release-file", "Core v1 WASM with no name or debug custom sections.")
        if leaky:
            write_bytes(root / "bin/named.wasm", wasm_module(1, "name"))
            corpus.add_case(project_id, "bin/named.wasm", "positive", "wasm-metadata", "Core v1 WASM still carrying a name custom section.")
            write_bytes(root / "bin/debug.wasm", wasm_module(1, ".debug_info"))
            corpus.add_case(project_id, "bin/debug.wasm", "positive", "wasm-metadata", "Core v1 WASM still carrying a DWARF custom section.")
        if project_id.endswith("bravo") or project_id.endswith("foxtrot") or "wasm-echo" in project_id:
            write_bytes(root / "bin/legacy-v13.wasm", wasm_module(13))
            corpus.add_case(
                project_id,
                "bin/legacy-v13.wasm",
                "unsupported",
                "unsupported-format",
                "WebAssembly version 13 is not a core v1 module; same class as the MDN simple.wasm case.",
            )
        if project_id.endswith("delta"):
            write_bytes(root / "bin/truncated.wasm", b"\x00asm\x01\x00")
            corpus.add_case(
                project_id,
                "bin/truncated.wasm",
                "unsupported",
                "unsupported-format",
                "Truncated WASM header cannot be inspected as a complete module.",
            )
    elif category == "rust":
        write_text(root / "Cargo.toml", "[package]\nname='demo'\nversion='0.1.0'\n")
        corpus.add_case(project_id, "Cargo.toml", "negative", "clean-release-file", "Package metadata without secrets.")
        if leaky:
            write_text(root / "src/lib.rs", "pub fn add(a:i32,b:i32)->i32{a+b}\n")
            corpus.add_case(project_id, "src/lib.rs", "positive", "source-exposure", "Rust library source shipped in the release.")
    elif category == "godot":
        write_text(root / "scripts/Main.gd", "extends Node\nfunc _ready():\n\tpass\n")
        if leaky:
            corpus.add_case(project_id, "scripts/Main.gd", "positive", "source-exposure", "Godot script source shipped loose in the export directory.")
            pck = build_pck(
                [
                    ("res://scripts/PricingEngine.gd", b"extends Node\nfunc quote():\n\treturn 1\n"),
                    ("res://project.godot", b"config_version=5\n"),
                    ("res://docs/design-notes.md", b"# Internal notes\n"),
                    ("res://assets/icon.svg", b"<svg xmlns='http://www.w3.org/2000/svg'></svg>\n"),
                ]
            )
            write_bytes(root / "game.pck", pck)
            corpus.add_case(project_id, "game.pck!scripts/PricingEngine.gd", "positive", "archive-source", "Godot script stored inside the shipped PCK.")
            corpus.add_case(project_id, "game.pck!project.godot", "positive", "dev-config", "Godot project configuration stored inside the shipped PCK.")
            corpus.add_case(project_id, "game.pck!docs/design-notes.md", "positive", "internal-doc", "Internal notes stored inside the shipped PCK.")
            corpus.add_case(project_id, "game.pck!assets/icon.svg", "negative", "clean-release-file", "Public SVG asset stored inside the PCK.")
        else:
            # Keep the loose .gd on clean godot trees as a labeled positive gap candidate.
            corpus.add_case(project_id, "scripts/Main.gd", "positive", "source-exposure", "Godot script source shipped loose in the export directory.")
            pck = build_pck([("res://assets/icon.svg", b"<svg xmlns='http://www.w3.org/2000/svg'></svg>\n")])
            write_bytes(root / "game.pck", pck)
            corpus.add_case(project_id, "game.pck!assets/icon.svg", "negative", "clean-release-file", "Public SVG asset stored inside the PCK.")
    elif category == "electron":
        write_text(root / "resources/app/package.json", '{"name":"demo","main":"main.js"}\n')
        corpus.add_case(project_id, "resources/app/package.json", "negative", "clean-release-file", "Electron package manifest without inspector flags.")
        write_text(root / "resources/app/main.js", "const {app}=require('electron');\napp.whenReady();\n")
        corpus.add_case(
            project_id,
            "resources/app/main.js",
            "positive",
            "source-exposure",
            "Readable Electron main-process JavaScript is original source under the independent policy.",
        )
        if leaky:
            write_text(
                root / "resources/app/debug.js",
                "app.commandLine.appendSwitch('remote-debugging-port', '9222');\n",
            )
            corpus.add_case(project_id, "resources/app/debug.js", "positive", "debug-posture", "Shipped Electron code enables remote debugging.")
            corpus.add_case(
                project_id,
                "resources/app/debug.js",
                "positive",
                "source-exposure",
                "Readable Electron debug helper is original source under the independent policy.",
            )
    elif category == "android":
        if leaky:
            write_text(
                root / "AndroidManifest.xml",
                '<manifest><application android:debuggable="true"></application></manifest>\n',
            )
            corpus.add_case(project_id, "AndroidManifest.xml", "positive", "debug-posture", "Release manifest leaves the app debuggable.")
        else:
            write_text(
                root / "AndroidManifest.xml",
                '<manifest><application android:debuggable="false"></application></manifest>\n',
            )
            corpus.add_case(project_id, "AndroidManifest.xml", "negative", "clean-release-file", "Release manifest disables debugging.")
        write_text(root / "assets/www/index.html", "<html></html>\n")
        corpus.add_case(project_id, "assets/www/index.html", "negative", "clean-release-file", "Public hybrid shell.")
        if leaky:
            write_text(root / "assets/www/app.js", "function boot(){ return 1; }\n")
            corpus.add_case(
                project_id,
                "assets/www/app.js",
                "positive",
                "source-exposure",
                "Readable hybrid JavaScript shipped in Android assets.",
            )
    elif category == "java":
        jar_path = root / "app.jar"
        jar_path.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(jar_path, "w") as archive:
            archive.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
            archive.writestr("com/example/App.class", b"\xca\xfe\xba\xbe synthetic")
            if leaky:
                archive.writestr("com/example/App.java", "package com.example; public class App {}\n")
                archive.writestr("application-dev.properties", "debug=true\n")
        if leaky:
            corpus.add_case(project_id, "app.jar!com/example/App.java", "positive", "archive-source", "Java source stored inside the shipped JAR.")
            corpus.add_case(project_id, "app.jar!application-dev.properties", "positive", "dev-config", "Development properties stored inside the shipped JAR.")
        else:
            corpus.add_case(project_id, "app.jar", "negative", "clean-release-file", "JAR without packed sources or development members.")
        write_text(root / "pom.xml", "<project></project>\n")
        corpus.add_case(project_id, "pom.xml", "negative", "clean-release-file", "Build metadata without secrets.")
    elif category == "dotnet":
        write_text(root / "runtimeconfig.json", '{"runtimeOptions":{"tfm":"net8.0"}}\n')
        corpus.add_case(project_id, "runtimeconfig.json", "negative", "clean-release-file", "Runtime config without secrets.")
        if leaky:
            write_text(root / "appsettings.Development.json", '{"Logging":{"LogLevel":{"Default":"Debug"}}}\n')
            corpus.add_case(project_id, "appsettings.Development.json", "positive", "dev-config", ".NET development settings shipped in the release.")
            write_text(root / "src/QuoteEngine.cs", "class QuoteEngine { public int Quote() => 1; }\n")
            corpus.add_case(project_id, "src/QuoteEngine.cs", "positive", "source-exposure", "C# source shipped in the release.")
    elif category == "native":
        write_text(root / "src/game.c", "int score(void) { return 7; }\nint main(void) { return score() == 7 ? 0 : 1; }\n")
        if leaky:
            write_text(root / "src/game.h", "int score(void);\n")
            corpus.add_case(project_id, "src/game.h", "positive", "source-exposure", "C header shipped in the release.")
        compile_elf(root / "src/game.c", root / "bin/game-debug.elf", debug=True)
        compile_elf(root / "src/game.c", root / "bin/game-stripped.elf", debug=False)
        os.chmod(root / "bin/game-stripped.elf", stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
        if leaky:
            os.chmod(root / "bin/game-debug.elf", stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
            corpus.add_case(project_id, "bin/game-debug.elf", "positive", "debug-symbols", "Native ELF compiled with debug sections and symbols.")
        else:
            (root / "bin/game-debug.elf").unlink()
            (root / "src/game.c").unlink()
        corpus.add_case(project_id, "bin/game-stripped.elf", "negative", "clean-release-file", "Stripped native ELF without debug sections.")

    if leaky and posture == "mixed":
        write_text(root / "config/tokens.json", json.dumps({"token": gh_token(), "jwt": jwt()}) + "\n")
        corpus.add_case(project_id, "config/tokens.json", "positive", "hardcoded-secret", "Synthetic source-control token and JWT in a shipped JSON file.")

    # Guarantee extra labeled negatives on large trees.
    if profile == "large":
        for index in range(6):
            rel_path = f"assets/locale_{index}.txt"
            write_text(root / rel_path, f" public locale string {index}\n")
            corpus.add_case(project_id, rel_path, "negative", "clean-release-file", "Public localization string.")


def project_specs() -> list[dict]:
    specs = []
    for category in CATEGORIES:
        for layout, profile, posture in LAYOUTS:
            specs.append(
                {
                    "project_id": f"{category}-{layout}",
                    "category": category,
                    "profile": profile,
                    "posture": posture,
                    "layout": layout,
                }
            )
    return specs


def generate(out: Path) -> dict:
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    corpus = Corpus(out)
    specs = project_specs()
    for spec in specs:
        project_id = spec["project_id"]
        root = corpus.project_dir(project_id)
        root.mkdir(parents=True)
        write_common_negatives(corpus, project_id, root)
        write_common_positives(corpus, project_id, root, leaky=spec["posture"] != "clean")
        write_category_files(
            corpus,
            project_id,
            spec["category"],
            spec["profile"],
            spec["posture"],
            root,
        )
        files = [p for p in root.rglob("*") if p.is_file()]
        corpus.projects.append(
            {
                **spec,
                "file_count": len(files),
                "total_bytes": sum(p.stat().st_size for p in files),
            }
        )

    labeled_ids = [case["case_id"] for case in corpus.cases]
    if len(labeled_ids) != len(set(labeled_ids)):
        raise SystemExit("duplicate case_id values in generated labels")
    positives = sum(1 for case in corpus.cases if case["label"] == "positive")
    negatives = sum(1 for case in corpus.cases if case["label"] == "negative")
    unsupported = sum(1 for case in corpus.cases if case["label"] == "unsupported")
    manifest = {
        "schema": "nrea-scanner-corpus-manifest/v1",
        "seed": SEED,
        "generator": "benchmarks/scanner-corpus/generate.py",
        "project_count": len(corpus.projects),
        "category_count": len({item["category"] for item in corpus.projects}),
        "labeled_cases": len(corpus.cases),
        "positive_cases": positives,
        "negative_cases": negatives,
        "unsupported_cases": unsupported,
        "projects": corpus.projects,
        "limitations": [
            "Synthetic first-party layouts, not independent third-party labels.",
            "Native images are Linux ELF files produced by the host gcc.",
            "Godot PCK files are deterministic format-v2 packs, not editor exports.",
            "Android/Electron/Java/.NET trees are release-directory layouts, not store packages.",
        ],
    }
    labels = {
        "schema": "nrea-scanner-corpus-labels/v1",
        "seed": SEED,
        "policy": "benchmarks/scanner-corpus/labeling-policy.md",
        "cases": corpus.cases,
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (out / "labels.json").write_text(json.dumps(labels, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if manifest["project_count"] < 50:
        raise SystemExit("corpus must contain at least 50 projects")
    if manifest["labeled_cases"] < 1000:
        raise SystemExit(f"corpus must contain at least 1000 labeled cases, got {manifest['labeled_cases']}")
    if manifest["category_count"] < 10:
        raise SystemExit("corpus must span at least 10 technology categories")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args()
    manifest = generate(args.out)
    print(
        f"generated {manifest['project_count']} projects, "
        f"{manifest['labeled_cases']} labeled cases "
        f"({manifest['positive_cases']} positive / {manifest['negative_cases']} negative / "
        f"{manifest['unsupported_cases']} unsupported) -> {args.out}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
