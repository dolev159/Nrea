#!/usr/bin/env python3
"""NREA vs BLA on real public open-source builds.

Downloads pinned public artifacts (native, Electron, Godot, Unity, WASM),
runs `nrea scan` and BLA `inspect-release`/`lint` on the same extracted trees,
and writes a compact JSON + Markdown summary. Raw tool dumps stay in the
output directory and are not required in git.

This measures exposure detection only. It is not an obfuscation or
reverse-engineering cost comparison. No LLM calls are made.

Usage:
  python scripts/compare_bla_public.py --nrea target/release/nrea \\
      --bla-cli /path/to/bla-agents/dist/cli.js \\
      --out benchmarks/results/nrea-vs-bla-public
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

ARTIFACTS = [
    {
        "id": "native-bat",
        "kind": "native",
        "title": "sharkdp/bat v0.27.0 linux x86_64 release",
        "url": "https://github.com/sharkdp/bat/releases/download/v0.27.0/bat-v0.27.0-x86_64-unknown-linux-gnu.tar.gz",
        "archive": "bat.tar.gz",
    },
    {
        "id": "electron-motrix",
        "kind": "electron",
        "title": "agalwood/Motrix 2.7.1 linux amd64 deb",
        "url": "https://github.com/agalwood/Motrix/releases/download/v2.7.1/Motrix_2.7.1_amd64.deb",
        "archive": "motrix.deb",
    },
    {
        "id": "godot-dodge",
        "kind": "godot",
        "title": "godotengine/godot-demo-projects 4.7 dodge-the-creeps PCK (text scripts)",
        "url": "https://github.com/godotengine/godot-demo-projects/releases/download/4.7-6ad6167/2d_dodge_the_creeps.zip",
        "archive": "dodge.zip",
        "godot_editor_url": "https://github.com/godotengine/godot/releases/download/4.7-stable/Godot_v4.7-stable_linux.x86_64.zip",
        "godot_editor_archive": "godot.zip",
    },
    {
        "id": "unity-underworld",
        "kind": "unity",
        "title": "PQMarine/UnderworldRevisited 0.32.0 linux64 player",
        "url": "https://github.com/PQMarine/UnderworldRevisited/releases/download/v0.32.0/UnderworldRevisited-0.32.0-linux64.tar.gz",
        "archive": "unity-uw.tar.gz",
    },
    {
        "id": "wasm-game-of-life",
        "kind": "wasm",
        "title": "bokuweb/rust-wasm-game-of-life web release subset",
        "url": "https://github.com/bokuweb/rust-wasm-game-of-life/archive/refs/heads/master.zip",
        "archive": "wasm-gol.zip",
    },
]


def download(url: str, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists() and dest.stat().st_size > 0:
        return
    subprocess.run(["curl", "-fL", "--retry", "3", "-o", str(dest), url], check=True)


def extract_deb(deb: Path, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    if shutil.which("dpkg-deb"):
        subprocess.run(["dpkg-deb", "-x", str(deb), str(dest)], check=True)
        return
    work = dest / "_deb"
    work.mkdir(exist_ok=True)
    subprocess.run(["ar", "x", str(deb)], cwd=work, check=True)
    data = next(work.glob("data.tar.*"))
    subprocess.run(["tar", "-xf", str(data), "-C", str(dest)], check=True)


def extract_archive(archive: Path, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    name = archive.name
    if name.endswith(".deb"):
        extract_deb(archive, dest)
    elif name.endswith(".zip"):
        with zipfile.ZipFile(archive) as zf:
            zf.extractall(dest)
    elif name.endswith(".tar.gz") or name.endswith(".tgz"):
        with tarfile.open(archive, "r:gz") as tf:
            tf.extractall(dest)
    else:
        raise SystemExit(f"unsupported archive: {archive}")


def find_scan_root(extracted: Path) -> Path:
    children = [p for p in extracted.iterdir() if p.name != "_deb"]
    if len(children) == 1 and children[0].is_dir():
        return children[0]
    return extracted


def export_godot_pck(cache: Path, spec: dict) -> Path:
    editor_zip = cache / spec["godot_editor_archive"]
    download(spec["godot_editor_url"], editor_zip)
    editor_dir = cache / "godot-editor"
    if editor_dir.exists():
        shutil.rmtree(editor_dir)
    extract_archive(editor_zip, editor_dir)
    editors = list(editor_dir.rglob("Godot_v*-stable_linux.x86_64"))
    if not editors:
        raise SystemExit("Godot editor binary not found after extract")
    editor = editors[0]
    editor.chmod(editor.stat().st_mode | 0o111)

    src_zip = cache / spec["archive"]
    download(spec["url"], src_zip)
    src_dir = cache / "godot-src"
    if src_dir.exists():
        shutil.rmtree(src_dir)
    extract_archive(src_zip, src_dir)
    projects = list(src_dir.rglob("project.godot"))
    if not projects:
        raise SystemExit("Godot project.godot not found")
    project = projects[0].parent
    (project / "export_presets.cfg").write_text(
        "\n".join(
            [
                "[preset.0]",
                'name="Linux"',
                'platform="Linux"',
                "runnable=true",
                'export_filter="all_resources"',
                'export_path="dodge.pck"',
                "encrypt_pck=false",
                "script_export_mode=0",
                "",
                "[preset.0.options]",
                'binary_format/architecture="x86_64"',
                "binary_format/embed_pck=false",
                "",
            ]
        ),
        encoding="utf-8",
    )
    out_dir = cache / "godot-export"
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)
    pck = out_dir / "dodge.pck"
    proc = subprocess.run(
        [str(editor), "--headless", "--path", str(project), "--export-pack", "Linux", str(pck)],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0 or not pck.is_file():
        raise SystemExit(f"Godot PCK export failed: {proc.stderr[-800:]}")
    return out_dir


def run_tool(cmd: list[str], timeout: int = 180) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def parse_json_blob(text: str) -> dict:
    start = text.find("{")
    if start < 0:
        return {}
    try:
        return json.loads(text[start:])
    except json.JSONDecodeError:
        return {}


def nrea_findings(report: dict) -> list[dict]:
    out = []
    for finding in report.get("findings", []):
        if finding.get("origin") not in (None, "builtin-scanner"):
            continue
        out.append(
            {
                "rule_id": finding.get("rule_id"),
                "path": finding.get("path"),
                "severity": finding.get("severity"),
                "title": finding.get("title"),
            }
        )
    return out


def _truncated(finding: dict) -> bool:
    evidence = finding.get("evidence") or []
    ids = " ".join(str(item.get("id", "")) for item in evidence if isinstance(item, dict))
    advice = str(finding.get("oneLineAdvice") or "")
    return "truncated" in ids or "incomplete" in advice.lower() or "cut-off" in advice.lower()


def bla_findings(inspect: dict, lint: dict) -> list[dict]:
    out = []
    if isinstance(inspect, dict):
        for finding in inspect.get("findings", []) or []:
            path = finding.get("file") or finding.get("relativePath") or finding.get("path")
            out.append({"tool": "inspect-release", "kind": finding.get("kind") or finding.get("id"), "path": path})
    if isinstance(lint, dict):
        for finding in lint.get("findings", []) or []:
            if _truncated(finding):
                continue
            path = finding.get("relativePath") or finding.get("path") or finding.get("file")
            out.append({"tool": "lint", "kind": finding.get("gate") or finding.get("id"), "path": path})
    return out


def bla_paths(inspect: dict, lint: dict) -> set[str]:
    return {str(item["path"]).replace("\\", "/") for item in bla_findings(inspect, lint) if item.get("path")}


def path_mentioned(path: str, bla: set[str]) -> bool:
    needle = path.replace("\\", "/")
    for item in bla:
        if needle == item or needle.endswith("/" + item) or item.endswith("/" + needle) or needle in item or item in needle:
            return True
    return False


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--nrea", required=True)
    ap.add_argument("--bla-cli", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--cache", default=str(Path(tempfile.gettempdir()) / "nrea-public-corpus"))
    ap.add_argument("--skip-download", action="store_true")
    args = ap.parse_args()

    nrea = str(Path(args.nrea).resolve())
    bla = str(Path(args.bla_cli).resolve())
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    cache = Path(args.cache)
    cache.mkdir(parents=True, exist_ok=True)

    summary = {
        "measurement": "MEASURED",
        "note": (
            "Unlabelled public builds. A finding is counted when the tool reports it. "
            "NREA-only rows are exposure findings whose path BLA did not report on the same tree. "
        "NREA-INT-001 (missing NREA manifest) is excluded because BLA does not check NREA manifests. "
        "BLA lint walk-truncation warnings are excluded from the BLA finding count."
        ),
        "artifacts": [],
    }

    for spec in ARTIFACTS:
        if spec["kind"] == "godot":
            if not args.skip_download:
                download(spec["url"], cache / spec["archive"])
                download(spec["godot_editor_url"], cache / spec["godot_editor_archive"])
            root = export_godot_pck(cache, spec)
        else:
            archive = cache / spec["archive"]
            if not args.skip_download:
                download(spec["url"], archive)
            extracted = cache / f"extract-{spec['id']}"
            if extracted.exists():
                shutil.rmtree(extracted)
            extract_archive(archive, extracted)
            root = find_scan_root(extracted)
            if spec["kind"] == "wasm":
                staged = cache / "wasm-web-release"
                if staged.exists():
                    shutil.rmtree(staged)
                staged.mkdir(parents=True)
                for rel in ("index.html", "lifegame.js", "wasm/rust-wasm-start.js", "wasm/rust-wasm-start.wasm"):
                    src = root / rel
                    if src.is_file():
                        dest = staged / rel
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(src, dest)
                root = staged

        art_out = out / spec["id"]
        art_out.mkdir(parents=True, exist_ok=True)

        nrea_json = art_out / "nrea-scan.json"
        nrea_proc = run_tool([nrea, "--no-config", "scan", str(root), "--json", str(nrea_json)], timeout=300)
        nrea_report = json.loads(nrea_json.read_text(encoding="utf-8")) if nrea_json.exists() else {}

        inspect_proc = run_tool(["node", bla, "inspect-release", str(root), "--json"], timeout=300)
        inspect = parse_json_blob(inspect_proc.stdout)
        (art_out / "bla-inspect.json").write_text(json.dumps(inspect, indent=2) + "\n", encoding="utf-8")

        lint_proc = run_tool(["node", bla, "lint", str(root), "--json"], timeout=300)
        lint = parse_json_blob(lint_proc.stdout)
        (art_out / "bla-lint.json").write_text(json.dumps(lint, indent=2) + "\n", encoding="utf-8")

        nrea_hits = [hit for hit in nrea_findings(nrea_report) if hit.get("rule_id") != "NREA-INT-001"]
        bla_hits = bla_findings(inspect, lint)
        bla_hit_paths = bla_paths(inspect, lint)
        nrea_only = [hit for hit in nrea_hits if hit.get("path") and not path_mentioned(str(hit["path"]), bla_hit_paths)]
        summary["artifacts"].append(
            {
                "id": spec["id"],
                "kind": spec["kind"],
                "title": spec["title"],
                "url": spec["url"],
                "root": root.name,
                "nrea_exit": nrea_proc.returncode,
                "nrea_complete": (nrea_report.get("completeness") or {}).get("complete"),
                "nrea_findings": len(nrea_hits),
                "bla_findings": len(bla_hits),
                "nrea_only": nrea_only[:40],
                "nrea_only_count": len(nrea_only),
                "nrea_rules": sorted({hit["rule_id"] for hit in nrea_hits if hit.get("rule_id")}),
                "bla_kinds": sorted({str(hit.get("kind")) for hit in bla_hits if hit.get("kind")}),
                "bla_inspect_status": inspect.get("status"),
                "bla_lint_status": lint.get("status"),
            }
        )
        print(
            f"{spec['id']}: nrea={len(nrea_hits)} bla={len(bla_hits)} nrea_only={len(nrea_only)}"
        )

    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    lines = [
        "# NREA vs BLA on public builds (MEASURED)",
        "",
        summary["note"],
        "",
        "| Artifact | Kind | NREA findings | BLA findings | NREA-only |",
        "|---|---|---|---|---|",
    ]
    for art in summary["artifacts"]:
        lines.append(
            f"| {art['title']} | {art['kind']} | {art['nrea_findings']} | {art['bla_findings']} | {art['nrea_only_count']} |"
        )
    lines.append("")
    lines.append("## Findings NREA reported that BLA did not")
    lines.append("")
    for art in summary["artifacts"]:
        lines.append(f"### {art['title']}")
        if not art["nrea_only"]:
            lines.append("None in the first 40 recorded rows.")
        for hit in art["nrea_only"]:
            lines.append(f"- `{hit['rule_id']}` `{hit['path']}` — {hit['title']}")
        lines.append("")
    (out / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {out / 'summary.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
