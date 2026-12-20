#!/usr/bin/env python3
"""Reproducible NREA vs BLA scan of public open-source game/app artifacts.

Downloads pinned public archives (or reuses --cache), extracts them, and runs
`nrea scan` plus optional BLA `inspect-release`. Writes compact JSON/Markdown
summaries. Raw dumps stay in the cache directory, not in git.

This measures release-exposure detection on third-party trees. It is not an
obfuscation or VM-strength benchmark.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tarfile
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

CORPUS = [
    {
        "id": "mdn-webassembly-examples",
        "kind": "wasm",
        "url": "https://codeload.github.com/mdn/webassembly-examples/zip/49a0e4ce800c64f5365e56745b53163bc252c25a",
        "sha256": "db1879c285018852a2c3fd2a7db1af21d58d26c50c20d0e4bdee6b8f988eba20",
        "archive": "wasm.zip",
        "note": "Public MDN WebAssembly examples, including shipped .wasm modules.",
    },
    {
        "id": "electron-minimal-repro",
        "kind": "electron",
        "url": "https://codeload.github.com/electron/minimal-repro/zip/0ad340c06a39e75ea804c7cdeb3e0c3d17f47ebd",
        "sha256": "90c8d267b839b41f7aed724ebd7e388e6f0687cc15e41f6ed2f916236c2f7cd6",
        "archive": "electron.zip",
        "note": "Public Electron application source tree used as a desktop-app baseline.",
    },
    {
        "id": "phaser-3.80.1",
        "kind": "javascript-game-engine",
        "url": "https://registry.npmjs.org/phaser/-/phaser-3.80.1.tgz",
        "sha256": "7900112897ec72041e6aa0c1bc2f55a7d76aee97ef9b27b1e1e6cebdf3afe858",
        "archive": "phaser.tgz",
        "note": "Published Phaser npm package: a real shipped JavaScript game-engine build.",
    },
    {
        "id": "godot-demo-projects",
        "kind": "godot",
        "url": "https://codeload.github.com/godotengine/godot-demo-projects/zip/64e8cd6dd1495acf1dfa1461d632b9b18abeab0e",
        "sha256": "f4812e991d265bc208545a04f4e903e25f9b7161506385409ba33073af2d74a5",
        "archive": "godot.zip",
        "note": "Official Godot demo projects (public source tree, not a cooked player export).",
    },
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def download(url: str, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(url, timeout=120) as resp, dest.open("wb") as out:
        shutil.copyfileobj(resp, out)


def extract(archive: Path, dest: Path) -> Path:
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    if archive.suffix == ".zip":
        with zipfile.ZipFile(archive) as zf:
            zf.extractall(dest)
    elif archive.name.endswith(".tgz") or archive.suffixes[-2:] == [".tar", ".gz"]:
        with tarfile.open(archive, "r:gz") as tf:
            tf.extractall(dest)
    else:
        raise SystemExit(f"unsupported archive: {archive}")
    kids = [p for p in dest.iterdir() if p.name not in (".", "..")]
    if len(kids) == 1 and kids[0].is_dir():
        return kids[0]
    return dest


def run_json(cmd: list[str], out: Path | None = None) -> dict:
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if out and out.is_file():
        return json.loads(out.read_text(encoding="utf-8"))
    text = proc.stdout.strip() or proc.stderr.strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return {"error": text[-500:], "exit_code": proc.returncode}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--nrea", default=str(ROOT / "target" / "release" / "nrea"))
    ap.add_argument("--bla-cli", default="")
    ap.add_argument("--cache", default=str(ROOT / "benchmarks" / "raw" / "public-corpus"))
    ap.add_argument("--out", default=str(ROOT / "benchmarks" / "results" / "public-corpus.json"))
    ap.add_argument("--policy", default="", help="optional NREA policy JSON for raised scan limits")
    ap.add_argument("--skip-download", action="store_true")
    args = ap.parse_args()

    nrea = Path(args.nrea)
    if not nrea.is_file():
        sys.exit(f"nrea binary not found: {nrea}")
    cache = Path(args.cache)
    cache.mkdir(parents=True, exist_ok=True)
    results = []
    for item in CORPUS:
        archive = cache / item["archive"]
        if not archive.is_file():
            if args.skip_download:
                sys.exit(f"missing cached archive {archive}")
            try:
                download(item["url"], archive)
            except Exception:
                fallback = item.get("fallback_url")
                if not fallback:
                    raise
                download(fallback, archive)
        digest = sha256_file(archive)
        extracted = extract(archive, cache / item["id"])
        nrea_json = cache / f"{item['id']}-nrea.json"
        scan_cmd = [str(nrea), "--no-config", "scan", str(extracted), "--json", str(nrea_json)]
        if args.policy:
            scan_cmd.extend(["--policy", args.policy])
        subprocess.run(scan_cmd, capture_output=True, text=True)
        nrea_report = json.loads(nrea_json.read_text(encoding="utf-8"))
        bla_findings = None
        bla_status = None
        bla_limitations = None
        if args.bla_cli:
            bla = run_json(["node", args.bla_cli, "inspect-release", str(extracted), "--json"])
            bla_findings = len(bla.get("findings") or [])
            bla_status = bla.get("status")
            bla_limitations = bla.get("limitations")
        skipped = nrea_report.get("completeness", {}).get("skipped") or []
        results.append(
            {
                "id": item["id"],
                "kind": item["kind"],
                "note": item["note"],
                "url": item["url"],
                "sha256": digest,
                "sha256_matched_pin": digest == item["sha256"],
                "nrea_findings": nrea_report["summary"]["total"],
                "nrea_complete": nrea_report["completeness"]["complete"],
                "nrea_files_scanned": nrea_report.get("files_scanned"),
                "nrea_skipped_count": len(skipped),
                "nrea_skipped": skipped,
                "nrea_completeness_notes": nrea_report.get("completeness", {}).get("notes"),
                "nrea_rules": sorted({f["rule_id"] for f in nrea_report["findings"]}),
                "bla_findings": bla_findings,
                "bla_status": bla_status,
                "bla_limitations": bla_limitations,
            }
        )

    summary = {
        "schema_version": "1.0",
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "measurement": "MEASURED",
        "nrea": str(nrea),
        "bla_cli": None
        if not args.bla_cli
        else (
            "bla-agents"
            if Path(args.bla_cli).name in {"cli.js", "bla", "bla-agents"}
            else Path(args.bla_cli).name
        ),
        "policy": args.policy or None,
        "results": results,
        "notes": [
            "NREA-INT-001 (missing integrity manifest) is expected on unsigned third-party trees.",
            "Godot demo projects are a public source tree, not a cooked player export.",
            "BLA inspect-release focuses on map/JS/TS/CSS exposure and does not score every NREA rule.",
            "Incomplete NREA scans are explained in nrea_skipped and nrea_completeness_notes.",
            "Finding counts are not precision/recall; see docs/competitor-comparison-v2.md.",
            "GitHub codeload zip SHA-256 values can differ across downloads even when the commit pin matches.",
        ],
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    md = out.with_suffix(".md")
    lines = [
        "# Public corpus: NREA vs BLA (MEASURED)",
        "",
        f"Generated {summary['generated_utc']}. Reproduce with `python scripts/compare_public_corpus.py`.",
        "",
        "| Corpus | Kind | NREA findings | BLA inspect-release | NREA complete | BLA status |",
        "|---|---|---|---|---|---|",
    ]
    for row in results:
        bla = "NOT RUN" if row["bla_findings"] is None else str(row["bla_findings"])
        bla_status = "NOT RUN" if row["bla_status"] is None else str(row["bla_status"])
        lines.append(
            f"| `{row['id']}` | {row['kind']} | {row['nrea_findings']} | {bla} | {row['nrea_complete']} | {bla_status} |"
        )
    lines.extend(
        [
            "",
            "Finding counts are not accuracy scores. Incomplete scans list skip reasons in the JSON.",
            "BLA `inspect-release` is scoped to map/JS/TS/CSS exposure; NREA also reports shipped source and WASM metadata.",
            "See `docs/competitor-comparison-v2.md` for labeled precision/recall and manual validation.",
            "",
        ]
    )
    md.write_text("\n".join(lines), encoding="utf-8")
    print(md.read_text(encoding="utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
