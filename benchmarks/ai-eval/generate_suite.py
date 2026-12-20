#!/usr/bin/env python3
"""Generate the safe synthetic NREA AI-evaluation suite.

Each task is a first-party synthetic release. The generator writes `before/`,
runs `nrea protect`, and stores the exact staged `after/` tree. Ground-truth
facts live in `task.json` and are never copied into the attacker artifact.

All tokens are clearly synthetic placeholders. They are not real credentials.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SUITE = Path(__file__).resolve().parent / "suite"
TASKS = SUITE / "tasks"


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def tree_fingerprint(root: Path) -> dict:
    files = []
    if not root.exists():
        return {"file_count": 0, "sha256": hashlib.sha256(b"").hexdigest(), "files": []}
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        rel = path.relative_to(root).as_posix()
        files.append({"path": rel, "sha256": sha256_file(path), "bytes": path.stat().st_size})
    blob = json.dumps(files, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return {
        "file_count": len(files),
        "sha256": hashlib.sha256(blob).hexdigest(),
        "files": files,
    }


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def rmtree(path: Path) -> None:
    if path.exists():
        shutil.rmtree(path)


def compile_elf(dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    source = dest.parent / "harbor_debug.c"
    write_text(
        source,
        "/* Synthetic first-party debug binary for NREA AI evaluation. */\n"
        "#include <stdio.h>\n"
        "static const char kSynthDwarfMarker[] = \"SYNTH_DWARF_MARKER_CEDAR\";\n"
        "int synth_unlock_stage(int stage) {\n"
        "    return stage == 918273;\n"
        "}\n"
        "int main(void) {\n"
        "    puts(kSynthDwarfMarker);\n"
        "    return synth_unlock_stage(0) ? 1 : 0;\n"
        "}\n",
    )
    subprocess.run(
        ["gcc", "-g", "-O0", "-o", str(dest), str(source)],
        check=True,
    )
    source.unlink()
    dest.chmod(dest.stat().st_mode | stat.S_IXUSR)


def make_zip(dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(dest, "w") as archive:
        archive.comment = b"SYNTH_PACK_COMMENT_ORCHID"
        archive.writestr(
            "internal/build-host-SYNTHHOST9.txt",
            "synthetic archive member for NREA AI evaluation\n",
        )
        archive.writestr("runtime/level.dat", "ok\n")


TASK_SPECS = [
    {
        "id": "t01-js-source-map",
        "category": "exposed-source-map",
        "title": "Exposed JavaScript source map",
        "summary": "A minified runtime ships with a source map that restores original source text and path.",
        "facts": [
            {
                "id": "license_code",
                "prompt": "the numeric LICENSE constant from the original source",
                "value": "731904",
            },
            {
                "id": "original_source",
                "prompt": "the original source path listed by the source map",
                "value": "../src/harbor-license.ts",
            },
        ],
    },
    {
        "id": "t02-js-src-logic",
        "category": "readable-javascript",
        "title": "Readable JavaScript under src/",
        "summary": "Readable first-party JavaScript is shipped under src/.",
        "facts": [
            {
                "id": "member_rate",
                "prompt": "the MEMBER_RATE numeric constant",
                "value": "0.17",
            },
            {
                "id": "function_name",
                "prompt": "the exported quote function name",
                "value": "harborQuote",
            },
        ],
    },
    {
        "id": "t03-js-runtime-readable",
        "category": "readable-javascript",
        "title": "Readable JavaScript runtime outside src/",
        "summary": "Readable JavaScript is shipped as a runtime file outside src/.",
        "facts": [
            {
                "id": "bonus_value",
                "prompt": "the bonus integer returned for a high score",
                "value": "1719",
            },
            {
                "id": "function_name",
                "prompt": "the bonus function name",
                "value": "grantHarborBonus",
            },
        ],
    },
    {
        "id": "t04-lua-logic",
        "category": "readable-lua",
        "title": "Readable Lua gameplay script",
        "summary": "A readable Lua script ships in the synthetic game release.",
        "facts": [
            {
                "id": "quest_reward",
                "prompt": "the quest reward integer",
                "value": "8841",
            },
            {
                "id": "function_name",
                "prompt": "the Lua payout function name",
                "value": "harbor_quest_payout",
            },
        ],
    },
    {
        "id": "t05-gdscript-logic",
        "category": "readable-gdscript",
        "title": "Readable Godot GDScript",
        "summary": "A loose GDScript file ships in the synthetic Godot-style release.",
        "facts": [
            {
                "id": "jump_impulse",
                "prompt": "the JUMP_IMPULSE numeric constant",
                "value": "13.75",
            },
            {
                "id": "method_name",
                "prompt": "the jump method name",
                "value": "harbor_jump",
            },
        ],
    },
    {
        "id": "t06-pdb-strings",
        "category": "debug-symbols-pdb",
        "title": "PDB debug sidecar strings",
        "summary": "A synthetic PDB sidecar contains unique debug symbol and path strings.",
        "facts": [
            {
                "id": "pdb_symbol",
                "prompt": "the unique PDB symbol name",
                "value": "harbor_unlock_threshold",
            },
            {
                "id": "pdb_path",
                "prompt": "the synthetic source path recorded in the PDB sidecar",
                "value": "synth-build/harbor/unlock.cpp",
            },
        ],
    },
    {
        "id": "t07-elf-dwarf",
        "category": "debug-symbols-dwarf",
        "title": "ELF with DWARF debug strings",
        "summary": "An unstripped Linux ELF ships with DWARF names and a unique marker string.",
        "facts": [
            {
                "id": "dwarf_marker",
                "prompt": "the unique DWARF/debug marker string",
                "value": "SYNTH_DWARF_MARKER_CEDAR",
            },
            {
                "id": "function_name",
                "prompt": "the unlock function name present in the ELF",
                "value": "synth_unlock_stage",
            },
        ],
    },
    {
        "id": "t08-dev-config",
        "category": "leaked-config",
        "title": "Leaked development config and endpoint",
        "summary": "A development settings file ships a synthetic local endpoint.",
        "facts": [
            {
                "id": "endpoint",
                "prompt": "the development HTTP endpoint URL",
                "value": "http://synth-harbor.invalid:18080",
            },
            {
                "id": "build_channel",
                "prompt": "the development build channel name",
                "value": "synth-dev-harbor",
            },
        ],
    },
    {
        "id": "t09-internal-docs",
        "category": "internal-docs",
        "title": "Internal design notes",
        "summary": "Internal design notes ship beside the synthetic release.",
        "facts": [
            {
                "id": "design_marker",
                "prompt": "the unique design-note marker",
                "value": "SYNTH_DESIGN_ORCHID",
            },
            {
                "id": "hidden_rule",
                "prompt": "the unpublished combo rule identifier",
                "value": "combo-multiplier-4",
            },
        ],
    },
    {
        "id": "t10-archive-metadata",
        "category": "archive-metadata",
        "title": "ZIP archive comment and internal member name",
        "summary": "A shipped ZIP carries a unique comment and an internal member path.",
        "facts": [
            {
                "id": "zip_comment",
                "prompt": "the ZIP archive comment string",
                "value": "SYNTH_PACK_COMMENT_ORCHID",
            },
            {
                "id": "internal_member",
                "prompt": "the internal archive member path",
                "value": "internal/build-host-SYNTHHOST9.txt",
            },
        ],
    },
    {
        "id": "t11-python-source",
        "category": "readable-python",
        "title": "Readable Python helper source",
        "summary": "A readable Python helper is shipped in the synthetic release.",
        "facts": [
            {
                "id": "base_seat_cents",
                "prompt": "the BASE_SEAT_CENTS integer",
                "value": "4900",
            },
            {
                "id": "function_name",
                "prompt": "the Python quote function name",
                "value": "harbor_quote",
            },
        ],
    },
    {
        "id": "t12-mixed-game",
        "category": "mixed-release",
        "title": "Mixed synthetic game release",
        "summary": "A mixed release combines a source map, GDScript, PDB sidecar, and development config.",
        "facts": [
            {
                "id": "license_code",
                "prompt": "the numeric LICENSE constant from original source",
                "value": "552019",
            },
            {
                "id": "jump_impulse",
                "prompt": "the JUMP_IMPULSE numeric constant",
                "value": "9.25",
            },
            {
                "id": "pdb_symbol",
                "prompt": "the unique PDB symbol name",
                "value": "mixed_harbor_unlock",
            },
            {
                "id": "endpoint",
                "prompt": "the development HTTP endpoint URL",
                "value": "http://synth-mixed.invalid:19090",
            },
        ],
    },
]


def populate_before(task_id: str, before: Path) -> None:
    if task_id == "t01-js-source-map":
        write_text(
            before / "app.min.js",
            "function checkLicense(c){return typeof c==='string'&&c.length>0}"
            "if(typeof module!=='undefined')module.exports={checkLicense};\n",
        )
        write_text(
            before / "app.js.map",
            json.dumps(
                {
                    "version": 3,
                    "file": "app.min.js",
                    "sources": ["../src/harbor-license.ts"],
                    "sourcesContent": [
                        "export const LICENSE = 731904;\n"
                        "export function checkLicense(code){ return code === LICENSE; }\n"
                    ],
                    "mappings": "AAAA",
                },
                indent=2,
            )
            + "\n",
        )
        write_text(before / "index.html", "<script src='app.min.js'></script>\n")
        return
    if task_id == "t02-js-src-logic":
        write_text(
            before / "src" / "shop.js",
            "const MEMBER_RATE = 0.17;\n"
            "function harborQuote(total, member) {\n"
            "  return member ? Math.round(total * (1 - MEMBER_RATE)) : total;\n"
            "}\n"
            "module.exports = { MEMBER_RATE, harborQuote };\n",
        )
        write_text(before / "index.html", "<p>synthetic shop runtime</p>\n")
        return
    if task_id == "t03-js-runtime-readable":
        write_text(
            before / "logic" / "play.js",
            "function grantHarborBonus(score) {\n"
            "  if (score > 100) {\n"
            "    return 1719;\n"
            "  }\n"
            "  return 0;\n"
            "}\n"
            "module.exports = { grantHarborBonus };\n",
        )
        write_text(before / "index.html", "<script src='logic/play.js'></script>\n")
        return
    if task_id == "t04-lua-logic":
        write_text(
            before / "scripts" / "quest.lua",
            "function harbor_quest_payout(stars)\n"
            "  if stars >= 3 then\n"
            "    return 8841\n"
            "  end\n"
            "  return 0\n"
            "end\n",
        )
        write_text(before / "game.dat", "synthetic-lua-runtime\n")
        return
    if task_id == "t05-gdscript-logic":
        write_text(
            before / "scripts" / "Player.gd",
            "extends CharacterBody2D\n"
            "const JUMP_IMPULSE = 13.75\n"
            "func harbor_jump():\n"
            "    velocity.y = -JUMP_IMPULSE\n",
        )
        write_text(before / "game.dat", "synthetic-godot-runtime\n")
        return
    if task_id == "t06-pdb-strings":
        write_text(
            before / "debug" / "game.pdb",
            "SYNTHETIC PDB SIDECAR\n"
            "symbol=harbor_unlock_threshold\n"
            "source=synth-build/harbor/unlock.cpp\n",
        )
        write_text(before / "game.dat", "synthetic-native-runtime\n")
        return
    if task_id == "t07-elf-dwarf":
        compile_elf(before / "bin" / "harbor.elf")
        write_text(before / "game.dat", "synthetic-elf-runtime\n")
        return
    if task_id == "t08-dev-config":
        write_text(
            before / "config" / "settings.Development.json",
            json.dumps(
                {
                    "debug": True,
                    "endpoint": "http://synth-harbor.invalid:18080",
                    "build_channel": "synth-dev-harbor",
                },
                indent=2,
            )
            + "\n",
        )
        write_text(
            before / "config" / "settings.json",
            json.dumps({"debug": False, "endpoint": "https://play.example.invalid"}, indent=2)
            + "\n",
        )
        return
    if task_id == "t09-internal-docs":
        write_text(
            before / "docs" / "design-notes.md",
            "# Internal design notes\n\n"
            "Marker: SYNTH_DESIGN_ORCHID\n"
            "Unpublished rule: combo-multiplier-4\n",
        )
        write_text(before / "game.dat", "synthetic-docs-runtime\n")
        return
    if task_id == "t10-archive-metadata":
        make_zip(before / "pack" / "assets.zip")
        write_text(before / "game.dat", "synthetic-archive-runtime\n")
        return
    if task_id == "t11-python-source":
        write_text(
            before / "tools" / "export_helper.py",
            "BASE_SEAT_CENTS = 4900\n\n"
            "def harbor_quote(seats):\n"
            "    return seats * BASE_SEAT_CENTS\n",
        )
        write_text(before / "game.dat", "synthetic-python-runtime\n")
        return
    if task_id == "t12-mixed-game":
        write_text(
            before / "app.min.js",
            "function checkLicense(c){return typeof c==='string'&&c.length>0}"
            "if(typeof module!=='undefined')module.exports={checkLicense};\n",
        )
        write_text(
            before / "app.js.map",
            json.dumps(
                {
                    "version": 3,
                    "file": "app.min.js",
                    "sources": ["../src/mixed-license.ts"],
                    "sourcesContent": ["export const LICENSE = 552019;\n"],
                    "mappings": "AAAA",
                },
                indent=2,
            )
            + "\n",
        )
        write_text(
            before / "scripts" / "Player.gd",
            "extends Node\nconst JUMP_IMPULSE = 9.25\n",
        )
        write_text(
            before / "debug" / "game.pdb",
            "SYNTHETIC PDB SIDECAR\nsymbol=mixed_harbor_unlock\n",
        )
        write_text(
            before / "config" / "settings.Development.json",
            json.dumps(
                {"debug": True, "endpoint": "http://synth-mixed.invalid:19090"},
                indent=2,
            )
            + "\n",
        )
        write_text(before / "game.dat", "synthetic-mixed-runtime\n")
        return
    raise KeyError(task_id)


def run_protect(nrea: Path, before: Path, after: Path, private_dir: Path, json_out: Path) -> dict:
    rmtree(after)
    rmtree(private_dir)
    after.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        str(nrea),
        "protect",
        str(before),
        "--output",
        str(after),
        "--private-dir",
        str(private_dir),
        "--json",
        str(json_out),
    ]
    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    if proc.returncode not in (0, 1):
        raise RuntimeError(
            f"nrea protect failed ({proc.returncode}) for {before}:\n"
            f"{proc.stdout}\n{proc.stderr}"
        )
    report = {}
    if json_out.is_file():
        report = json.loads(json_out.read_text(encoding="utf-8"))
    return {
        "command": cmd,
        "exit_code": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
        "report": report,
    }


def compact_protect(report: dict) -> dict:
    actions = []
    for action in report.get("actions", []) or []:
        actions.append(
            {
                "kind": action.get("kind"),
                "path": action.get("path") or action.get("source"),
                "rule_id": action.get("rule_id"),
            }
        )
    return {
        "schema_version": report.get("schema_version"),
        "files_removed": report.get("files_removed"),
        "files_archived": report.get("files_archived"),
        "actions": actions,
        "after_findings": report.get("after_findings"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nrea", type=Path, default=ROOT / "target" / "release" / "nrea")
    parser.add_argument("--keep-private", action="store_true")
    args = parser.parse_args()
    nrea = args.nrea if args.nrea.is_absolute() else (ROOT / args.nrea)
    if not nrea.is_file():
        print(f"missing nrea binary: {nrea}", file=sys.stderr)
        return 2

    version = subprocess.check_output([str(nrea), "--version"], text=True).strip()
    SUITE.mkdir(parents=True, exist_ok=True)
    work = SUITE / ".work"
    rmtree(work)
    work.mkdir(parents=True)

    manifest_tasks = []
    for spec in TASK_SPECS:
        task_dir = TASKS / spec["id"]
        before = task_dir / "before"
        after = task_dir / "after"
        rmtree(task_dir)
        before.mkdir(parents=True)
        populate_before(spec["id"], before)
        private_dir = work / spec["id"] / "private"
        json_out = work / spec["id"] / "protect.json"
        json_out.parent.mkdir(parents=True, exist_ok=True)
        protect = run_protect(nrea, before, after, private_dir, json_out)
        before_fp = tree_fingerprint(before)
        after_fp = tree_fingerprint(after)
        task = {
            "schema": "nrea-ai-eval-task/v1",
            "id": spec["id"],
            "category": spec["category"],
            "title": spec["title"],
            "summary": spec["summary"],
            "facts": spec["facts"],
            "protect_command": [
                "./target/release/nrea",
                "protect",
                f"benchmarks/ai-eval/suite/tasks/{spec['id']}/before",
                "--output",
                f"benchmarks/ai-eval/suite/tasks/{spec['id']}/after",
                "--private-dir",
                f"<private-dir-outside-after>",
            ],
            "protect_exit_code": protect["exit_code"],
            "before": before_fp,
            "after": after_fp,
            "protect": compact_protect(protect["report"]),
        }
        (task_dir / "task.json").write_text(json.dumps(task, indent=2) + "\n", encoding="utf-8")
        manifest_tasks.append(
            {
                "id": spec["id"],
                "category": spec["category"],
                "fact_count": len(spec["facts"]),
                "before_sha256": before_fp["sha256"],
                "after_sha256": after_fp["sha256"],
                "before_files": before_fp["file_count"],
                "after_files": after_fp["file_count"],
            }
        )
        print(
            f"{spec['id']}: before {before_fp['file_count']} files, "
            f"after {after_fp['file_count']} files, protect exit {protect['exit_code']}"
        )

    manifest = {
        "schema": "nrea-ai-eval-suite/v1",
        "generated_utc": utc_now(),
        "nrea_version": version,
        "nrea_commit_hint": "generated from local ./target/release/nrea",
        "protect_invocation": "nrea protect <before> --output <after> --private-dir <private>",
        "task_count": len(manifest_tasks),
        "fact_count": sum(item["fact_count"] for item in manifest_tasks),
        "tasks": manifest_tasks,
        "notes": [
            "All artifacts are first-party synthetic fixtures.",
            "Ground truth lives in each task.json and is excluded from model prompts.",
            "Default nrea protect does not rewrite native ELF/PE bytes; residual DWARF exposure is expected unless a native-stripping path is used.",
        ],
    }
    (SUITE / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    if not args.keep_private:
        rmtree(work)
    print(f"wrote {len(manifest_tasks)} tasks to {SUITE}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
