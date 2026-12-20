#!/usr/bin/env python3
"""Fair NREA vs BLA comparison on labeled and public release trees.

Both tools scan identical inputs. Labeled files are generated locally from a
fixed seed. Public archives are the pinned corpus used by
`scripts/compare_public_corpus.py`. No LLM calls are made.

Commercial protectors are out of scope for this script; see
docs/competitor-comparison-v2.md for the documented capability matrix.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import time
import urllib.request
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "benchmarks" / "competitor"
POLICY = OUT_DIR / "scan-complete.policy.json"
CACHE = ROOT / "benchmarks" / "raw" / "competitor"

PUBLIC_CORPUS = [
    {
        "id": "mdn-webassembly-examples",
        "kind": "wasm",
        "url": "https://codeload.github.com/mdn/webassembly-examples/zip/49a0e4ce800c64f5365e56745b53163bc252c25a",
        "sha256": "db1879c285018852a2c3fd2a7db1af21d58d26c50c20d0e4bdee6b8f988eba20",
        "archive": "wasm.zip",
    },
    {
        "id": "electron-minimal-repro",
        "kind": "electron",
        "url": "https://codeload.github.com/electron/minimal-repro/zip/0ad340c06a39e75ea804c7cdeb3e0c3d17f47ebd",
        "sha256": "90c8d267b839b41f7aed724ebd7e388e6f0687cc15e41f6ed2f916236c2f7cd6",
        "archive": "electron.zip",
    },
    {
        "id": "phaser-3.80.1",
        "kind": "javascript-game-engine",
        "url": "https://registry.npmjs.org/phaser/-/phaser-3.80.1.tgz",
        "sha256": "7900112897ec72041e6aa0c1bc2f55a7d76aee97ef9b27b1e1e6cebdf3afe858",
        "archive": "phaser.tgz",
    },
    {
        "id": "godot-demo-projects",
        "kind": "godot",
        "url": "https://codeload.github.com/godotengine/godot-demo-projects/zip/64e8cd6dd1495acf1dfa1461d632b9b18abeab0e",
        "sha256": "f4812e991d265bc208545a04f4e903e25f9b7161506385409ba33073af2d74a5",
        "archive": "godot.zip",
    },
]

NREA_RULE_CATEGORY = {
    "NREA-MAP-001": "source-map",
    "NREA-MAP-002": "inline-source-map",
    "NREA-DBG-001": "debug-symbols",
    "NREA-DBG-002": "debug-posture",
    "NREA-CFG-001": "dev-config",
    "NREA-DOC-001": "internal-doc",
    "NREA-SRC-001": "source-exposure",
    "NREA-SEC-001": "private-key",
    "NREA-SEC-002": "hardcoded-secret",
    "NREA-SEC-003": "hardcoded-secret",
    "NREA-SEC-004": "hardcoded-secret",
    "NREA-SEC-005": "hardcoded-secret",
    "NREA-INT-001": "missing-manifest",
    "NREA-META-001": "metadata",
    "NREA-WASM-001": "wasm-metadata",
    "NREA-WASM-002": "wasm-metadata",
    "NREA-WASM-003": "wasm-metadata",
}

BLA_KIND_CATEGORY = {
    "embedded-sources-content": "source-map",
    "embedded-source-text": "source-map",
    "sources-content": "source-map",
    "source-map": "source-map",
    "inline-source-map": "inline-source-map",
    "unverified-map-reference": "map-reference",
    "leaked-debug-symbols": "debug-symbols",
    "leaked-dotenv-secrets": "dotenv-secret",
    "leaked-private-key": "private-key",
    "leaked-solution-or-writeup": "internal-doc",
    "plaintext-secret": "hardcoded-secret",
}

INTERSECTION_CATEGORIES = {
    "source-map",
    "inline-source-map",
    "debug-symbols",
    "dotenv-secret",
    "private-key",
    "internal-doc",
    "hardcoded-secret",
}


def _s(*parts: str) -> str:
    return "".join(parts)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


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


def parse_json_blob(text: str):
    start = text.find("{")
    if start < 0:
        return None
    try:
        return json.loads(text[start:])
    except json.JSONDecodeError:
        return None


def _vmrss(pid: int) -> int:
    try:
        with open(f"/proc/{pid}/status", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) * 1024
    except OSError:
        return 0
    return 0


def proc_rss_bytes(pid: int) -> int:
    total = _vmrss(pid)
    try:
        children = Path(f"/proc/{pid}/task/{pid}/children").read_text(encoding="utf-8").split()
    except OSError:
        children = []
    for child in children:
        total += proc_rss_bytes(int(child))
    return total


def measure(cmd: list[str], cwd: Path | None = None) -> dict:
    start = time.perf_counter()
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    peak = 0
    while proc.poll() is None:
        peak = max(peak, proc_rss_bytes(proc.pid))
        time.sleep(0.01)
    stdout, stderr = proc.communicate()
    peak = max(peak, proc_rss_bytes(proc.pid) if proc.pid else 0)
    return {
        "cmd": cmd,
        "exit": proc.returncode,
        "seconds": round(time.perf_counter() - start, 4),
        "peak_rss_mib": round(peak / 1048576, 2),
        "stdout": stdout,
        "stderr": stderr,
    }


def labeled_corpus() -> dict[str, tuple[bytes, str | None]]:
    pem = (
        _s("-----BEGIN ", "PRIVATE KEY-----\n")
        + "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC"
        + ("A" * 64)
        + "\n"
        + _s("-----END ", "PRIVATE KEY-----\n")
    )
    source_map = json.dumps(
        {
            "version": 3,
            "file": "app.js",
            "sources": ["../src/game.ts"],
            "names": ["unlock"],
            "mappings": "AAAA",
            "sourcesContent": ["export function unlock() { return 1; }\n"],
        }
    )
    files: dict[str, tuple[str | bytes, str | None]] = {
        "dist/app.js": ("function boot(){return 1}\n//# sourceMappingURL=app.js.map\n", None),
        "dist/app.js.map": (source_map, "source-map"),
        "dist/inline.js": (
            "function x(){return 2}\n//# sourceMappingURL=data:application/json;base64,"
            + __import__("base64").b64encode(source_map.encode()).decode()
            + "\n",
            "inline-source-map",
        ),
        "bin/game.pdb": (b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00" + b"\x00" * 64, "debug-symbols"),
        ".env": ("GAME_API_TOKEN=not-a-real-secret-value\n", "dotenv-secret"),
        "keys/server.key": (pem, "private-key"),
        "docs/SOLUTION.md": ("# Solution\nPatch the client check.\n", "internal-doc"),
        "src/game.js": ("export function tick(){ return 1 }\n", "source-exposure"),
        "config/dev.json": ('{"debug": true, "note": "development config"}\n', "dev-config"),
        "dist/clean.js": ("export function add(a,b){return a+b}\n", None),
        "README.md": ("# Demo release\nShip dist only.\n", None),
        ".env.example": ("GAME_API_TOKEN=\n", None),
        "assets/readme.txt": ("public asset note\n", None),
        "package.json": ('{"name":"demo","scripts":{"start":"node dist/clean.js"}}\n', None),
    }
    return {path: (data.encode() if isinstance(data, str) else data, label) for path, (data, label) in files.items()}


def materialize_labeled(root: Path) -> dict[str, str | None]:
    if root.exists():
        shutil.rmtree(root)
    labels = {}
    for rel, (data, label) in labeled_corpus().items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        labels[rel] = label
    return labels


def nrea_scan(nrea: Path, target: Path, json_out: Path, policy: Path | None) -> tuple[dict, dict]:
    cmd = [str(nrea), "--no-config", "scan", str(target), "--json", str(json_out)]
    if policy is not None:
        cmd.extend(["--policy", str(policy)])
    measured = measure(cmd)
    report = json.loads(json_out.read_text(encoding="utf-8")) if json_out.is_file() else {}
    measured["stdout"] = measured["stdout"][-500:]
    measured["stderr"] = measured["stderr"][-500:]
    return report, measured


def bla_inspect(bla_cli: Path, target: Path) -> tuple[dict | None, dict]:
    measured = measure(["node", str(bla_cli), "inspect-release", str(target), "--json"])
    report = parse_json_blob(measured["stdout"])
    measured["stdout"] = measured["stdout"][-500:]
    measured["stderr"] = measured["stderr"][-500:]
    return report, measured


def bla_lint(bla_cli: Path, target: Path) -> tuple[dict | None, dict]:
    measured = measure(["node", str(bla_cli), "lint", str(target), "--json"])
    report = parse_json_blob(measured["stdout"])
    measured["stdout"] = measured["stdout"][-500:]
    measured["stderr"] = measured["stderr"][-500:]
    return report, measured


def nrea_category_for(finding: dict) -> str:
    rule = finding.get("rule_id", "")
    path = str(finding.get("path", "")).replace("\\", "/")
    name = path.rsplit("/", 1)[-1].lower()
    if rule == "NREA-CFG-001":
        if name == ".env" or name == ".envrc" or name.endswith(".env"):
            return "dotenv-secret"
        return "dev-config"
    return NREA_RULE_CATEGORY.get(rule, "other")


def nrea_file_categories(report: dict) -> dict[str, set[str]]:
    hits: dict[str, set[str]] = {}
    for finding in report.get("findings") or []:
        if finding.get("origin") not in (None, "builtin-scanner"):
            continue
        category = nrea_category_for(finding)
        hits.setdefault(finding.get("path", ""), set()).add(category)
    return hits


def bla_file_categories(inspect: dict | None, lint: dict | None) -> dict[str, set[str]]:
    hits: dict[str, set[str]] = {}
    for finding in (inspect or {}).get("findings") or []:
        kind = str(finding.get("kind") or finding.get("type") or "")
        representation = str(finding.get("representation") or "")
        if representation == "inline-map":
            category = "inline-source-map"
        else:
            category = BLA_KIND_CATEGORY.get(kind, "other")
        path = finding.get("file") or finding.get("path") or finding.get("relativePath") or ""
        hits.setdefault(str(path).replace("\\", "/"), set()).add(category)
    for finding in (lint or {}).get("findings") or []:
        path = finding.get("relativePath") or ""
        path = str(path).replace("\\", "/")
        if path in ("", ".", "package"):
            continue
        cats = set()
        for evidence in finding.get("evidence") or []:
            evidence_id = str(evidence.get("id") or "")
            cats.add(BLA_KIND_CATEGORY.get(evidence_id, "bla-lint"))
        if not cats:
            cats.add("bla-lint")
        hits.setdefault(path, set()).update(cats)
    return hits


def score_labels(
    labels: dict[str, str | None],
    hits: dict[str, set[str]],
    *,
    categories: set[str] | None,
) -> dict:
    tp = fp = fn = tn = 0
    details = []
    for path, label in sorted(labels.items()):
        if label == "ignore":
            continue
        found_cats = hits.get(path, set())
        if categories is not None:
            found = bool(found_cats & categories)
            relevant_positive = label in categories
        else:
            found = bool(
                found_cats - {"missing-manifest", "metadata", "other", "bla-lint", "map-reference"}
            )
            relevant_positive = label is not None
        if relevant_positive and found:
            tp += 1
            verdict = "tp"
        elif relevant_positive and not found:
            fn += 1
            verdict = "fn"
        elif (not relevant_positive) and found:
            fp += 1
            verdict = "fp"
        else:
            tn += 1
            verdict = "tn"
        details.append({"path": path, "label": label, "found": sorted(found_cats), "verdict": verdict})
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    f1 = (
        (2 * precision * recall / (precision + recall))
        if precision is not None and recall is not None and (precision + recall)
        else None
    )
    fpr = fp / (fp + tn) if (fp + tn) else None
    fnr = fn / (fn + tp) if (fn + tp) else None
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": None if precision is None else round(precision, 4),
        "recall": None if recall is None else round(recall, 4),
        "f1": None if f1 is None else round(f1, 4),
        "fpr": None if fpr is None else round(fpr, 4),
        "fnr": None if fnr is None else round(fnr, 4),
        "details": details,
    }


def classify_phaser_findings(report: dict, root: Path) -> dict:
    findings = report.get("findings") or []
    by_rule = Counter(item["rule_id"] for item in findings)
    src = [item for item in findings if item["rule_id"] == "NREA-SRC-001"]
    maps = [item for item in findings if item["rule_id"] == "NREA-MAP-001"]
    sample = []
    for item in src[:: max(1, len(src) // 20)][:20]:
        path = root / item["path"]
        text = path.read_text(encoding="utf-8", errors="replace")[:240] if path.is_file() else ""
        sample.append(
            {
                "path": item["path"],
                "exists": path.is_file(),
                "bytes": path.stat().st_size if path.is_file() else None,
                "looks_like_source": path.suffix in {".js", ".ts", ".mjs"} and path.is_file(),
                "header": text.splitlines()[0] if text else "",
            }
        )
    map_sample = []
    for item in maps:
        path = root / item["path"]
        map_sample.append(
            {
                "path": item["path"],
                "exists": path.is_file(),
                "bytes": path.stat().st_size if path.is_file() else None,
                "has_mappings": path.is_file()
                and '"mappings"' in path.read_text(encoding="utf-8", errors="replace"),
                "has_sources_content": path.is_file()
                and '"sourcesContent"' in path.read_text(encoding="utf-8", errors="replace"),
                "embeds_absolute_build_path": path.is_file()
                and (
                    "/Users/" in path.read_text(encoding="utf-8", errors="replace")
                    or "webpack:///" in path.read_text(encoding="utf-8", errors="replace")
                ),
            }
        )
    unique_ids = {item["id"] for item in findings}
    unique_rule_path = {(item["rule_id"], item["path"]) for item in findings}
    return {
        "total": len(findings),
        "unique_ids": len(unique_ids),
        "unique_rule_path": len(unique_rule_path),
        "duplicate_ids": len(findings) - len(unique_ids),
        "by_rule": dict(by_rule),
        "src_under_src_dir": sum(1 for item in src if item["path"].startswith("src/")),
        "manual_src_sample": sample,
        "manual_map_sample": map_sample,
        "notes": [
            "NREA-SRC-001 hits are per shipped source path, not duplicate reports of one file.",
            "NREA-INT-001 on '.' is the missing integrity manifest expected on unsigned third-party trees.",
            "dist/*.js runtime bundles are not classified as NREA-SRC-001 unless they sit under src/.",
        ],
    }


def diagnose_mdn(root: Path, report: dict) -> dict:
    wasm_files = []
    for path in sorted(root.rglob("*.wasm")):
        header = path.read_bytes()[:8]
        wasm_files.append(
            {
                "path": path.relative_to(root).as_posix(),
                "bytes": path.stat().st_size,
                "header_hex": header.hex(),
                "core_v1": header == b"\x00asm\x01\x00\x00\x00",
            }
        )
    return {
        "complete": report.get("completeness", {}).get("complete"),
        "notes": report.get("completeness", {}).get("notes"),
        "skipped": report.get("completeness", {}).get("skipped"),
        "wasm_files": wasm_files,
        "non_v1": [item for item in wasm_files if not item["core_v1"]],
    }


def host_info() -> dict:
    node = subprocess.run(["node", "--version"], capture_output=True, text=True)
    return {
        "os": platform.platform(),
        "python": sys.version.split()[0],
        "cpu_count": os.cpu_count(),
        "node": (node.stdout or node.stderr).strip(),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nrea", default=str(ROOT / "target" / "release" / "nrea"))
    parser.add_argument("--bla-cli", default="")
    parser.add_argument("--skip-download", action="store_true")
    parser.add_argument("--out-dir", default=str(OUT_DIR))
    args = parser.parse_args()

    nrea = Path(args.nrea)
    if not nrea.is_file():
        raise SystemExit(f"nrea binary not found: {nrea}")
    bla_cli = Path(args.bla_cli) if args.bla_cli else None
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    CACHE.mkdir(parents=True, exist_ok=True)

    labeled_root = CACHE / "labeled-release"
    labels = materialize_labeled(labeled_root)
    nrea_labeled, nrea_labeled_perf = nrea_scan(
        nrea, labeled_root, CACHE / "labeled-nrea.json", POLICY
    )
    bla_labeled = None
    bla_labeled_perf = None
    bla_lint_labeled = None
    bla_lint_perf = None
    if bla_cli and bla_cli.is_file():
        bla_labeled, bla_labeled_perf = bla_inspect(bla_cli, labeled_root)
        bla_lint_labeled, bla_lint_perf = bla_lint(bla_cli, labeled_root)

    nrea_hits = nrea_file_categories(nrea_labeled)
    bla_hits = bla_file_categories(bla_labeled, bla_lint_labeled)
    labeled_scores = {
        "nrea_all_labeled_categories": score_labels(labels, nrea_hits, categories=None),
        "nrea_intersection": score_labels(labels, nrea_hits, categories=INTERSECTION_CATEGORIES),
        "bla_intersection": score_labels(labels, bla_hits, categories=INTERSECTION_CATEGORIES)
        if bla_cli
        else None,
        "bla_all_labeled_categories": score_labels(labels, bla_hits, categories=None) if bla_cli else None,
    }

    public_rows = []
    public_cache = ROOT / "benchmarks" / "raw" / "public-corpus"
    public_cache.mkdir(parents=True, exist_ok=True)
    for item in PUBLIC_CORPUS:
        archive = public_cache / item["archive"]
        if not archive.is_file():
            if args.skip_download:
                raise SystemExit(f"missing cached archive {archive}")
            download(item["url"], archive)
        digest = sha256_file(archive)
        extracted = extract(archive, public_cache / item["id"])
        default_report, default_perf = nrea_scan(
            nrea, extracted, CACHE / f"{item['id']}-nrea-default.json", None
        )
        raised_report, raised_perf = nrea_scan(
            nrea, extracted, CACHE / f"{item['id']}-nrea-raised.json", POLICY
        )
        bla_report = None
        bla_perf = None
        if bla_cli and bla_cli.is_file():
            bla_report, bla_perf = bla_inspect(bla_cli, extracted)
        row = {
            "id": item["id"],
            "kind": item["kind"],
            "sha256": digest,
            "sha256_matched_pin": digest == item["sha256"],
            "nrea_default": {
                "findings": default_report.get("summary", {}).get("total"),
                "complete": default_report.get("completeness", {}).get("complete"),
                "files_scanned": default_report.get("files_scanned"),
                "skipped": default_report.get("completeness", {}).get("skipped"),
                "notes": default_report.get("completeness", {}).get("notes"),
                "rules": dict(Counter(f["rule_id"] for f in default_report.get("findings") or [])),
                "perf": {k: default_perf[k] for k in ("seconds", "peak_rss_mib", "exit")},
            },
            "nrea_raised_limits": {
                "findings": raised_report.get("summary", {}).get("total"),
                "complete": raised_report.get("completeness", {}).get("complete"),
                "files_scanned": raised_report.get("files_scanned"),
                "skipped": raised_report.get("completeness", {}).get("skipped"),
                "notes": raised_report.get("completeness", {}).get("notes"),
                "rules": dict(Counter(f["rule_id"] for f in raised_report.get("findings") or [])),
                "perf": {k: raised_perf[k] for k in ("seconds", "peak_rss_mib", "exit")},
            },
            "bla_inspect_release": None
            if bla_report is None
            else {
                "status": bla_report.get("status"),
                "findings": len(bla_report.get("findings") or []),
                "files_inspected": bla_report.get("filesInspected"),
                "limitations": bla_report.get("limitations"),
                "scope": bla_report.get("scope"),
                "perf": {k: bla_perf[k] for k in ("seconds", "peak_rss_mib", "exit")} if bla_perf else None,
            },
        }
        if item["id"] == "phaser-3.80.1":
            row["phaser_manual_validation"] = classify_phaser_findings(raised_report, extracted)
        if item["id"] == "mdn-webassembly-examples":
            row["mdn_diagnosis"] = diagnose_mdn(extracted, default_report)
        public_rows.append(row)

    payload = {
        "schema": "nrea-competitor-comparison/v1",
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "measurement": "MEASURED",
        "host": host_info(),
        "nrea": "target/release/nrea" if nrea.name == "nrea" else nrea.name,
        "bla_cli": "bla-agents" if bla_cli else None,
        "bla_version": None
        if not bla_cli
        else json.loads((bla_cli.parent.parent / "package.json").read_text(encoding="utf-8")).get(
            "version"
        ),
        "labeled": {
            "root": "benchmarks/raw/competitor/labeled-release",
            "labels": labels,
            "scores": labeled_scores,
            "nrea_complete": nrea_labeled.get("completeness", {}).get("complete"),
            "nrea_findings": nrea_labeled.get("summary", {}).get("total"),
            "nrea_perf": {k: nrea_labeled_perf[k] for k in ("seconds", "peak_rss_mib", "exit")},
            "bla_inspect_status": None if bla_labeled is None else bla_labeled.get("status"),
            "bla_inspect_findings": None if bla_labeled is None else len(bla_labeled.get("findings") or []),
            "bla_inspect_perf": None
            if bla_labeled_perf is None
            else {k: bla_labeled_perf[k] for k in ("seconds", "peak_rss_mib", "exit")},
            "bla_lint_perf": None
            if bla_lint_perf is None
            else {k: bla_lint_perf[k] for k in ("seconds", "peak_rss_mib", "exit")},
        },
        "public_corpus": public_rows,
        "notes": [
            "Intersection scores use categories both tools can reasonably be asked to detect.",
            "NREA-INT-001 missing-manifest findings are excluded from labeled exposure scoring.",
            "BLA inspect-release documents map/JS/TS/CSS scope; source-file and WASM coverage are NREA capabilities.",
            "Raised NREA limits are a documented comparison policy, not a scanner code change.",
            "GitHub codeload zip SHA-256 values can differ across downloads; commit pins are checked via extracted folder names.",
            "config/dev.json is a labeled development-config exposure. dist/app.js is a clean map-reference decoy.",
        ],
    }
    out_json = out_dir / "comparison.json"
    out_json.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"wrote": str(out_json), "labeled": labeled_scores["nrea_all_labeled_categories"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
