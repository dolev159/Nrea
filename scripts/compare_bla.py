#!/usr/bin/env python3
"""Free, local, side-by-side exposure-detection comparison: NREA vs BLA.

Both tools read the SAME generated release tree. Each corpus file carries a
ground-truth label decided before either tool runs:

* a category name  -> the file is a real exposure; a tool should flag it
* ``None``         -> a clean decoy; a tool should NOT flag it
* ``"ignore"``     -> either answer is acceptable (not scored)

Scoring is per file: a tool "flags" a file when any finding it reports names
that file's relative path. Time is wall clock; peak RAM is the highest summed
RSS of the tool's process tree, sampled every 10 ms with psutil (MEASURED,
approximate: very short peaks between samples can be missed).

This measures detection of release exposures only. It says nothing about
obfuscation strength, reverse-engineering cost or protection efficacy.
No network and no LLM calls are made.

Usage:
  python scripts/compare_bla.py --nrea target/release/nrea.exe \
      --bla-cli <bla-install>/node_modules/bla-agents/dist/cli.js \
      --out benchmarks/raw/nrea-vs-bla
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import psutil


def _s(*parts: str) -> str:
    """Join pieces so this source never holds a whole secret-shaped literal."""
    return "".join(parts)


def _map(with_content: bool) -> str:
    m = {"version": 3, "file": "app.js", "sources": ["../src/billing/license.ts"],
         "names": ["checkLicense"], "mappings": "AAAA,SAASA"}
    if with_content:
        m["sourcesContent"] = ["export function checkLicense(k: string) { return k === 'internal'; }\n"]
    return json.dumps(m)


def corpus() -> dict[str, tuple[bytes, str | None]]:
    aws = _s("AKIA", "EXAMPLE", "0" * 9)  # AKIA + 16, the real key-id shape
    aws_secret = _s("wJalrXUtnFEMI", "/K7MDENG/bPxRfiCY", "EXAMPLEKEY")
    pem_head = _s("-----BEGIN ", "PRIVATE KEY-----\n")
    pem_tail = _s("-----END ", "PRIVATE KEY-----\n")
    pem_body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" + "A" * 64 + "\n"
    inline = base64.b64encode(_map(True).encode()).decode()
    css_inline = base64.b64encode(json.dumps(
        {"version": 3, "sources": ["../scss/theme.scss"], "mappings": "AAAA",
         "sourcesContent": ["$brand: #123456;\n"]}).encode()).decode()
    files: dict[str, tuple[str | bytes, str | None]] = {
        # --- source maps
        "dist/app.js": ("function a(){return 1}\n//# sourceMappingURL=app.js.map\n", "ignore"),
        "dist/app.js.map": (_map(True), "source-map"),
        "dist/lite.js.map": (_map(False), "source-map"),
        "dist/inline.js": (f"function b(){{return 2}}\n//# sourceMappingURL=data:application/json;base64,{inline}\n",
                           "inline-source-map"),
        "dist/theme.css": (f"body{{color:red}}\n/*# sourceMappingURL=data:application/json;base64,{css_inline} */\n",
                           "inline-source-map"),
        # --- debug symbols
        "bin/App.pdb": (b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00" + b"\x00" * 200, "debug-symbols"),
        "bin/App.dSYM/Contents/Resources/DWARF/App": (b"\xcf\xfa\xed\xfe" + b"\x00" * 200, "debug-symbols"),
        "lib/libcore.so.debug": (b"\x7fELF\x02\x01\x01" + b"\x00" * 200, "debug-symbols"),
        # --- secrets and keys
        ".env": (_s("AWS_ACCESS_KEY_ID=", aws, "\nAWS_SECRET_ACCESS_KEY=", aws_secret, "\n"), "dotenv-secret"),
        ".envrc": (_s("export AWS_SECRET_ACCESS_KEY=", aws_secret, "\n"), "dotenv-secret"),
        "config/late.env": ("# padding\n" * 600 + _s("AWS_SECRET_ACCESS_KEY=", aws_secret, "\n"), "dotenv-secret"),
        "keys/server.key": (pem_head + pem_body + pem_tail, "private-key"),
        "keys/late.pem": ("# comment line\n" * 400 + pem_head + pem_body + pem_tail, "private-key"),
        "dist/config.js": (_s("const cfg = { aws_access_key_id: '", aws, "' };\n"), "hardcoded-secret"),
        # --- internal docs / writeups
        "docs/SOLUTION.md": ("# Solution writeup\nStep 1: patch checkLicense to return true.\n", "internal-doc"),
        "writeup.md": ("# Writeup\nThe license check lives in billing/license.ts.\n", "internal-doc"),
        # --- shipped debug posture
        "macos/App.entitlements": ('<?xml version="1.0"?><plist><dict><key>com.apple.security.get-task-allow</key>'
                                   "<true/></dict></plist>\n", "debug-posture"),
        "android/AndroidManifest.xml": ('<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
                                        '<application android:debuggable="true"/></manifest>\n', "debug-posture"),
        "package.json": ('{"name":"app","scripts":{"start":"node --inspect=0.0.0.0:9229 main.js"}}\n',
                         "debug-posture"),
        "electron/main.js": ("const { app } = require('electron');\n"
                             "app.commandLine.appendSwitch('remote-debugging-port', '9222');\n", "debug-posture"),
        # --- clean decoys (must NOT be flagged)
        "dist/clean.js": ("export function add(a, b) { return a + b; }\n", None),
        "dist/strings.js": ("const hint = 'use //# sourceMappingURL=data: for inline maps';\nexport default hint;\n",
                            None),
        "README.md": ("# App\nDo not ship .env files, private keys or --inspect flags.\n", None),
        "certs/ca.pem": (_s("-----BEGIN ", "CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIU\n-----END ",
                            "CERTIFICATE-----\n"), None),
        ".env.example": ("API_KEY=changeme\nDATABASE_URL=\n", None),
        "macos/Release.entitlements": ('<?xml version="1.0"?><plist><dict><key>com.apple.security.get-task-allow</key>'
                                       "<false/></dict></plist>\n", None),
        "android-release/AndroidManifest.xml": ('<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
                                                '<application android:debuggable="false"/></manifest>\n', None),
        "tools/package.json": ('{"name":"tools","scripts":{"start":"node main.js"}}\n', None),
        "dist/vendor.js": ("/*! lib v1 | MIT */\n!function(){var e=1;return e}();\n", None),
    }
    return {p: (c.encode() if isinstance(c, str) else c, lab) for p, (c, lab) in files.items()}


def materialize(root: Path) -> tuple[dict[str, str | None], str]:
    labels: dict[str, str | None] = {}
    h = hashlib.sha256()
    for rel, (data, lab) in sorted(corpus().items()):
        dst = root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(data)
        labels[rel] = lab
        h.update(rel.encode() + b"\0" + data + b"\0")
    return labels, h.hexdigest()


def measure(cmd: list[str], cwd: Path | None = None, env: dict | None = None) -> dict:
    # Output goes to files, not pipes: a large report must never block the child.
    with tempfile.TemporaryFile() as fo, tempfile.TemporaryFile() as fe:
        start = time.perf_counter()
        proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=fo, stderr=fe)
        ps = psutil.Process(proc.pid)
        peak = 0
        while proc.poll() is None:
            try:
                rss = ps.memory_info().rss + sum(c.memory_info().rss for c in ps.children(recursive=True))
                peak = max(peak, rss)
            except psutil.Error:
                pass
            time.sleep(0.01)
        seconds = round(time.perf_counter() - start, 3)
        fo.seek(0)
        fe.seek(0)
        out, err = fo.read(), fe.read()
    return {"cmd": cmd, "exit": proc.returncode, "seconds": seconds,
            "peak_rss_mib": round(peak / 1048576, 1), "stdout": out.decode("utf-8", "replace"),
            "stderr": err.decode("utf-8", "replace")}


NREA_RULE_CATEGORY = {
    "NREA-MAP-001": {"source-map"},
    "NREA-MAP-002": {"inline-source-map"},
    "NREA-DBG-001": {"debug-symbols"},
    "NREA-DBG-002": {"debug-posture"},
    "NREA-CFG-001": {"dotenv-secret"},
    "NREA-DOC-001": {"internal-doc"},
    **{f"NREA-SEC-00{i}": {"dotenv-secret", "private-key", "hardcoded-secret"} for i in range(1, 6)},
}
BLA_KIND_CATEGORY = {
    "leaked-dotenv-secrets": {"dotenv-secret"},
    "leaked-debug-symbols": {"debug-symbols"},
    "leaked-private-key": {"private-key"},
    "leaked-solution-or-writeup": {"internal-doc"},
    "plaintext-secret": {"dotenv-secret", "private-key", "hardcoded-secret"},
}
REVIEW_ONLY = {"release-hygiene-scan-truncated"}

POSTURE_JS = r"""
const m = require(process.argv[1]);
const [root, pkg, ent, man] = process.argv.slice(2);
const r = m.inspectProductionDebugPosture({targetDir: root, packageJsonPath: pkg,
  macosEntitlementsPath: ent, androidManifestPath: man});
process.stdout.write(JSON.stringify(r));
"""


def norm_rel(path: str, root: Path) -> str:
    t = path.replace("\\", "/")
    r = str(root).replace("\\", "/").rstrip("/") + "/"
    return t[len(r):] if t.startswith(r) else t


def parse_json(text: str):
    i = text.find("{")
    return json.loads(text[i:]) if i >= 0 else None


def nrea_hits(report: dict, root: Path) -> dict[str, set[str]]:
    hits: dict[str, set[str]] = {}
    for f in report["findings"]:
        if f.get("origin") != "builtin-scanner":
            continue
        cats = NREA_RULE_CATEGORY.get(f["rule_id"], {"other:" + f["rule_id"]})
        hits.setdefault(norm_rel(f["path"], root), set()).update(cats)
    return hits


def bla_hits(inspect: dict | None, lint: dict | None, root: Path) -> tuple[dict[str, set[str]], list[str]]:
    hits: dict[str, set[str]] = {}
    review: list[str] = []
    for f in (inspect or {}).get("findings", []):
        if f.get("kind") == "embedded-source-text":
            cat = "inline-source-map" if f.get("representation") == "inline-map" else "source-map"
        else:
            cat = "other:" + str(f.get("kind"))
        hits.setdefault(norm_rel(f["file"], root), set()).add(cat)
    for f in (lint or {}).get("findings", []):
        rel = norm_rel(f.get("relativePath") or f.get("path", ""), root)
        ev = f.get("evidence")
        ids = [e.get("id") for e in ev] if isinstance(ev, list) else [f.get("gate")]
        for i in ids:
            if i in REVIEW_ONLY:
                review.append(rel)
                continue
            cats = BLA_KIND_CATEGORY.get(i) or BLA_KIND_CATEGORY.get(f.get("gate")) or {"other:" + str(i)}
            hits.setdefault(rel, set()).update(cats)
    return hits, sorted(set(review))


def score(name: str, hits: dict[str, set[str]], labels: dict, review: list[str] | None = None,
          only: set[str] | None = None) -> dict:
    per_cat: dict[str, dict] = {}
    tp = fp = fn = 0
    missed, false_pos = [], []
    for rel, lab in labels.items():
        if lab == "ignore" or (only is not None and lab is not None and lab not in only):
            continue
        cats = hits.get(rel, set())
        if lab is None:
            if cats and (only is None or cats & only):
                fp += 1
                false_pos.append(rel)
            continue
        c = per_cat.setdefault(lab, {"files": 0, "found": 0})
        c["files"] += 1
        if lab in cats:
            tp += 1
            c["found"] += 1
        else:
            fn += 1
            missed.append(rel)
    return {"tool": name, "found": tp, "false_positives_count": fp, "missed_count": fn,
            "positives": tp + fn, "per_category": per_cat, "missed": sorted(missed),
            "false_positives": sorted(false_pos), "flagged_for_manual_review": review or []}


def tree_mode(a) -> int:
    """One run of each tool on an unlabelled tree. Records only counts, never file paths."""
    import collections
    tree = str(Path(a.tree).resolve())
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="nrea-vs-bla-tree-", dir=a.work))
    try:
        res: dict = {"label": "MEASURED", "runs": 1, "nrea_commit": a.nrea_commit,
                     "nrea_version": subprocess.run([a.nrea, "--version"], capture_output=True,
                                                    text=True).stdout.strip(),
                     "bla_version": subprocess.run(["node", a.bla_cli, "--version"], capture_output=True,
                                                   text=True).stdout.strip(),
                     "host": {"os": platform.platform(), "cpu_count": os.cpu_count()},
                     "note": ("peak RSS sums the tool's process tree; NREA's includes gitleaks/osv-scanner "
                              "when on PATH. BLA inspect-release/lint have no CLI flag to raise their limits.")}
        configs = [("nrea_default_policy", [])]
        if a.nrea_policy:
            configs.append(("nrea_raised_policy", ["--policy", str(Path(a.nrea_policy).resolve())]))
        for key, extra in configs:
            rep = work / f"{key}.json"
            m = measure([a.nrea, "--no-config", "scan", tree, *extra, "--json", str(rep)])
            d = json.loads(rep.read_text(encoding="utf-8"))
            comp = d.get("completeness", {})
            res[key] = {"seconds": m["seconds"], "peak_rss_mib": m["peak_rss_mib"], "exit": m["exit"],
                        "files_scanned": d.get("files_scanned"), "complete": comp.get("complete"),
                        "skipped_or_partial": {k: (len(v) if isinstance(v, list) else v)
                                               for k, v in comp.items() if k != "complete"},
                        "builtin_findings_by_rule": dict(collections.Counter(
                            f["rule_id"] for f in d["findings"] if f.get("origin") == "builtin-scanner"
                        ).most_common())}
        for sub in ("inspect-release", "lint"):
            m = measure(["node", a.bla_cli, sub, tree, "--json"], cwd=work)
            d = parse_json(m["stdout"]) or {}
            r = {"seconds": m["seconds"], "peak_rss_mib": m["peak_rss_mib"], "exit": m["exit"]}
            if sub == "inspect-release":
                r.update(status=d.get("status"), scope=d.get("scope"), files_inspected=d.get("filesInspected"),
                         findings_by_kind=dict(collections.Counter(x.get("kind") for x in d.get("findings", []))),
                         limitations_by_reason=dict(collections.Counter(
                             x.get("reason") for x in d.get("limitations", []))))
            else:
                ids = []
                for x in d.get("findings", []):
                    ev = x.get("evidence")
                    ids += [e.get("id") for e in ev] if isinstance(ev, list) else [x.get("gate")]
                r["findings_by_id"] = dict(collections.Counter(ids))
            res[f"bla_{sub.replace('-', '_')}"] = r
        (out / "realworld-tree.json").write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({k: {x: v.get(x) for x in ("seconds", "peak_rss_mib", "files_scanned", "files_inspected",
                                                     "complete", "status")}
                          for k, v in res.items() if isinstance(v, dict) and "seconds" in v}, indent=1))
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--nrea", required=True)
    ap.add_argument("--bla-cli", required=True, help="path to bla-agents dist/cli.js")
    ap.add_argument("--out", required=True)
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--work", help="parent folder for the temporary corpus (default: system temp)")
    ap.add_argument("--nrea-commit", default="", help="git SHA the nrea binary was built from")
    ap.add_argument("--bla-commit", default="", help="BLA source commit, if known")
    ap.add_argument("--tree", help="unlabelled real tree: record coverage, time and RAM only (one run)")
    ap.add_argument("--nrea-policy", help="--tree mode: extra NREA run with this policy (e.g. raised limits)")
    a = ap.parse_args()
    a.nrea = str(Path(a.nrea).resolve())
    a.bla_cli = str(Path(a.bla_cli).resolve())
    if a.tree:
        return tree_mode(a)
    bla_index = str(Path(a.bla_cli).with_name("index.js"))
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="nrea-vs-bla-", dir=a.work))
    try:
        root = work / "release"
        labels, digest = materialize(root)
        bla_ver = subprocess.run(["node", a.bla_cli, "--version"], capture_output=True, text=True).stdout.strip()
        nrea_ver = subprocess.run([a.nrea, "--version"], capture_output=True, text=True).stdout.strip()
        runs: dict[str, list[dict]] = {"nrea scan": [], "nrea scan, no external tools": [],
                                       "bla inspect-release": [], "bla audit": [], "bla lint": []}
        # nrea scan also runs gitleaks / osv-scanner when they are on PATH. Time it once more with
        # those folders removed from PATH, so start-up of third-party tools is visible separately.
        ext = ("gitleaks", "osv-scanner")
        bare_env = dict(os.environ)
        bare_env["PATH"] = os.pathsep.join(
            d for d in os.environ.get("PATH", "").split(os.pathsep)
            if d and not any(shutil.which(t, path=d) for t in ext))
        for i in range(a.runs):
            rep2 = work / f"nrea-bare-{i}.json"
            r = measure([a.nrea, "--no-config", "scan", str(root), "--json", str(rep2)], env=bare_env)
            r["json"] = None
            runs["nrea scan, no external tools"].append(r)
            rep = work / f"nrea-{i}.json"
            r = measure([a.nrea, "--no-config", "scan", str(root), "--json", str(rep)])
            r["json"] = json.loads(rep.read_text(encoding="utf-8"))
            runs["nrea scan"].append(r)
            for sub in ("inspect-release", "audit", "lint"):
                r = measure(["node", a.bla_cli, sub, str(root), "--json"], cwd=work)
                r["json"] = parse_json(r["stdout"])
                runs[f"bla {sub}"].append(r)
        # Detection is deterministic; score the first run.
        nrep = runs["nrea scan"][0]["json"]
        nhits = nrea_hits(nrep, root)
        bhits, review = bla_hits(runs["bla inspect-release"][0]["json"], runs["bla lint"][0]["json"], root)
        # BLA's debug-posture check exists only as a library export (no CLI command runs it in this
        # version). Give it the exact paths, once for the exposed files and once for the clean ones.
        posture = {}
        for tag, pkg, ent, man in (("exposed", "package.json", "macos/App.entitlements", "android/AndroidManifest.xml"),
                                   ("clean", "tools/package.json", "macos/Release.entitlements",
                                    "android-release/AndroidManifest.xml")):
            p = subprocess.run(["node", "-e", POSTURE_JS, bla_index, str(root), str(root / pkg), str(root / ent),
                                str(root / man)], capture_output=True, text=True)
            doc = json.loads(p.stdout) if p.returncode == 0 and p.stdout.strip() else {"error": p.stderr[-400:]}
            posture[tag] = doc
            path_of = {"node-cli-inspector-exposure": pkg, "macos-entitlements-debug-posture": ent,
                       "android-manifest-debuggable-posture": man}
            for c in doc.get("checks", []):
                if c.get("status") == "exposed" and c.get("id") in path_of:
                    bhits.setdefault(path_of[c["id"]], set()).add("debug-posture")

        def med(xs):
            xs = sorted(xs)
            return xs[len(xs) // 2]
        perf = {k: {"median_seconds": med([r["seconds"] for r in v]),
                    "median_peak_rss_mib": med([r["peak_rss_mib"] for r in v]),
                    "exit_codes": sorted({r["exit"] for r in v})} for k, v in runs.items()}
        audit = runs["bla audit"][0]["json"] or {}
        audit_locs = sorted({str(x.get("location")) for x in audit.get("exposedItems", [])})
        bla_cli_only = {k: {c for c in v if c != "debug-posture"} for k, v in bhits.items()}
        result = {
            "label": "MEASURED",
            "scope": ("release-exposure detection on one synthetic labelled corpus written by the NREA "
                      "authors; per-file, per-category scoring; not protection efficacy"),
            "host": {"os": platform.platform(), "python": platform.python_version(), "cpu_count": os.cpu_count(),
                     "node": subprocess.run(["node", "--version"], capture_output=True, text=True).stdout.strip()},
            "nrea_version": nrea_ver, "nrea_commit": a.nrea_commit,
            "bla_version": bla_ver, "bla_commit": a.bla_commit,
            "corpus_sha256": digest, "corpus_files": len(labels), "labels": labels, "runs": a.runs,
            "completeness": {
                "nrea_complete": nrep.get("completeness", {}).get("complete"),
                "bla_inspect_release_status": (runs["bla inspect-release"][0]["json"] or {}).get("status"),
                "bla_inspect_release_limitations": (runs["bla inspect-release"][0]["json"] or {}).get("limitations"),
            },
            "scores": {
                "nrea": score("nrea scan", nhits, labels),
                "bla_cli": score("bla inspect-release + lint (CLI)", bla_cli_only, labels, review),
                "bla_cli_plus_library_posture": score(
                    "bla CLI + inspectProductionDebugPosture library call with exact paths", bhits, labels, review),
            },
            "bla_audit_note": ("bla audit lists reverse-engineering surface (every function, map reference, "
                               "native file, plist) rather than leak findings, including clean files; it is "
                               "reported here and not scored"),
            "bla_audit_exposed_item_locations": audit_locs,
            "bla_debug_posture_library": {k: [(c.get("id"), c.get("status")) for c in v.get("checks", [])]
                                          for k, v in posture.items()},
            "nrea_hits": {k: sorted(v) for k, v in sorted(nhits.items())},
            "bla_hits": {k: sorted(v) for k, v in sorted(bhits.items())},
            "performance": perf,
            "performance_note": ("29 small files: these timings are mostly process start-up, not scan "
                                 "throughput. 'nrea scan' includes gitleaks/osv-scanner when found on PATH; "
                                 "their findings are not scored here."),
            "external_tools_on_path": {t: bool(shutil.which(t)) for t in ext},
        }
        text = json.dumps(result, indent=2) + "\n"
        for w in (str(work), str(work).replace("\\", "/"), json.dumps(str(work))[1:-1]):
            text = text.replace(w, "<work>")
        (out / "result.json").write_text(text, encoding="utf-8")
        for k, v in runs.items():
            if v[0]["json"] is None and not v[0]["stdout"].strip():
                continue
            raw = json.dumps(v[0]["json"], indent=1) if v[0]["json"] is not None else v[0]["stdout"]
            for w in (str(work), str(work).replace("\\", "/"), json.dumps(str(work))[1:-1]):
                raw = raw.replace(w, "<work>")
            (out / f"{k.replace(' ', '-')}.json").write_text(raw + "\n", encoding="utf-8")
        for k, sc in result["scores"].items():
            print(k, {x: sc[x] for x in ("found", "positives", "false_positives_count", "missed",
                                         "false_positives", "flagged_for_manual_review")})
        print(json.dumps(perf))
        print(json.dumps(result["completeness"]))
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
