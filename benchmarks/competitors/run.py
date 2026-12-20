#!/usr/bin/env python3
"""Fair competitor measurements on identical synthetic inputs.

Pinned tools only. Secret scanners are scored on secret categories.
SCA tools are recorded as coverage observations, not exposure F1.
Commercial protectors are not executed.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "benchmarks"))
from measure_cmd import run_measured  # noqa: E402

WORK = ROOT / "benchmarks" / "raw" / "competitors"
JSON_OUT = ROOT / "benchmarks" / "results" / "competitors-summary.json"
MD_OUT = ROOT / "benchmarks" / "results" / "competitors-summary.md"
BLA_CLI = Path("/tmp/nrea-tools/bla/node_modules/bla-agents/dist/cli.js")
GITLEAKS = Path("/home/ubuntu/.local/bin/gitleaks")
TRUFFLEHOG = Path("/home/ubuntu/.local/bin/trufflehog")
SYFT = Path("/home/ubuntu/.local/bin/syft")
TRIVY = Path("/home/ubuntu/.local/bin/trivy")

NREA_SECRET_RULES = {"NREA-SEC-001", "NREA-SEC-002", "NREA-SEC-003", "NREA-SEC-004", "NREA-SEC-005"}
NREA_INTERSECTION = {
    "NREA-MAP-001",
    "NREA-MAP-002",
    "NREA-DBG-001",
    "NREA-CFG-001",
    "NREA-SEC-001",
    "NREA-SEC-002",
    "NREA-SEC-003",
    "NREA-SEC-004",
    "NREA-SEC-005",
    "NREA-DOC-001",
}
NREA_LABEL_RULES = {
    "source-map": {"NREA-MAP-001"},
    "inline-source-map": {"NREA-MAP-002"},
    "debug-symbols": {"NREA-DBG-001", "NREA-NATIVE-001", "NREA-NATIVE-002", "NREA-NATIVE-003", "NREA-NATIVE-004", "NREA-NATIVE-005"},
    "dotenv-secret": {"NREA-CFG-001", "NREA-SEC-001", "NREA-SEC-002", "NREA-SEC-003", "NREA-SEC-004", "NREA-SEC-005"},
    "private-key": {"NREA-SEC-001"},
    "internal-doc": {"NREA-DOC-001"},
    "source-exposure": {"NREA-SRC-001"},
    "dev-config": {"NREA-CFG-001"},
    "hardcoded-secret": NREA_SECRET_RULES,
}


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def synth(*parts: str) -> str:
    return "".join(parts)


def parse_json_blob(text: str):
    start = text.find("{")
    if start < 0:
        start = text.find("[")
    if start < 0:
        return None
    try:
        return json.loads(text[start:])
    except json.JSONDecodeError:
        return None


def measure(cmd: list[str], cwd: Path | None = None, timeout: int = 120) -> dict:
    measured = run_measured(cmd, cwd=cwd, timeout=timeout, stdin_devnull=True)
    measured["seconds"] = round(measured["seconds"], 6)
    return measured


def resolve_tool(pinned: Path, binary_name: str) -> Path:
    if pinned.is_file():
        return pinned
    found = shutil.which(binary_name)
    if found:
        return Path(found)
    local = Path.home() / ".local" / "bin" / binary_name
    if local.is_file():
        return local
    return pinned


def resolve_bla() -> Path:
    if BLA_CLI.is_file():
        return BLA_CLI
    candidates = [
        ROOT / "node_modules" / "bla-agents" / "dist" / "cli.js",
        Path("/tmp/nrea-tools/bla/node_modules/bla-agents/dist/cli.js"),
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return BLA_CLI


def render_markdown(summary: dict) -> str:
    versions = summary.get("versions") or {}
    results = summary.get("results") or {}
    commercial = summary.get("commercial") or {}
    lines = [
        "# Competitor comparison results",
        "",
        f"Generated: `{summary.get('generated_utc')}`  ",
        f"Measurement: **{summary.get('measurement')}**  ",
        f"NREA: `{versions.get('nrea', 'unknown')}`",
        "",
        "Scores below are from the author-written labeled tree. They are not",
        "independent real-world accuracy. Secret scanners are scored only on",
        "secret categories. Syft and Trivy are coverage observations.",
        "",
        "## Tool versions",
        "",
        "| Tool | Version | Status |",
        "|---|---|---|",
    ]
    for name in ("nrea", "bla", "gitleaks", "trufflehog", "syft", "trivy"):
        status = (results.get(name) or {}).get("status", "NOT_MEASURED")
        lines.append(f"| {name} | `{versions.get(name, 'n/a')}` | {status} |")
    lines.extend(["", "## Labeled-tree scores", ""])
    nrea = results.get("nrea") or {}
    if nrea:
        for label, key in (
            ("NREA path-level all-labeled", "all_labeled"),
            ("NREA category-aware", "category_aware"),
            ("NREA intersection", "intersection"),
            ("NREA secrets", "secrets"),
        ):
            score = nrea.get(key) or {}
            lines.append(
                f"- {label}: TP {score.get('tp')} / FP {score.get('fp')} / FN {score.get('fn')} / "
                f"TN {score.get('tn')} / F1 {score.get('f1')} / {nrea.get('seconds')} s"
            )
    bla = results.get("bla") or {}
    if bla.get("status") != "NOT_MEASURED":
        for label, key in (("BLA all-labeled", "all_labeled"), ("BLA intersection", "intersection")):
            score = bla.get(key) or {}
            lines.append(
                f"- {label}: TP {score.get('tp')} / FP {score.get('fp')} / FN {score.get('fn')} / "
                f"TN {score.get('tn')} / F1 {score.get('f1')}"
            )
    else:
        lines.append(f"- BLA: NOT_MEASURED ({bla.get('reason')})")
    for name in ("gitleaks", "trufflehog"):
        row = results.get(name) or {}
        if row.get("status") == "NOT_MEASURED":
            lines.append(f"- {name}: NOT_MEASURED ({row.get('reason')})")
            continue
        score = row.get("secrets") or {}
        lines.append(
            f"- {name} secrets: TP {score.get('tp')} / FP {score.get('fp')} / FN {score.get('fn')} / "
            f"TN {score.get('tn')} / F1 {score.get('f1')} / {row.get('seconds')} s"
        )
    for name in ("syft", "trivy"):
        row = results.get(name) or {}
        lines.append(
            f"- {name}: status {row.get('status', 'NOT_MEASURED')}; exposure F1 "
            f"{row.get('exposure_f1', 'NOT_MEASURED')}"
        )
    coverage = summary.get("coverage_sample") or []
    if coverage:
        lines.extend(
            [
                "",
                "## Coverage sample (finding counts, not accuracy)",
                "",
                "| Project | NREA findings | NREA complete | NREA s | BLA findings | BLA status | BLA s |",
                "|---|---:|---|---:|---:|---|---:|",
            ]
        )
        for row in coverage:
            lines.append(
                "| `{id}` | {nf} | {nc} | {ns} | {bf} | {bs} | {bsec} |".format(
                    id=row.get("project_id"),
                    nf=row.get("nrea_findings"),
                    nc=row.get("nrea_complete"),
                    ns=row.get("nrea_seconds"),
                    bf=row.get("bla_findings"),
                    bs=row.get("bla_inspect_status"),
                    bsec=row.get("bla_seconds"),
                )
            )
    lines.extend(["", "## Commercial protectors", ""])
    for name in ("vmprotect", "themida", "preemptive"):
        row = commercial.get(name) or {}
        lines.append(f"- {name}: **{row.get('status', 'NOT_MEASURED')}** — {row.get('reason')}")
    lines.extend(
        [
            "",
            "## Reproduce",
            "",
            "```sh",
            "cargo build --release --locked --bin nrea",
            "python3 benchmarks/competitors/run.py --nrea ./target/release/nrea",
            "```",
            "",
        ]
    )
    return "\n".join(lines) + "\n"


def tool_version(cmd: list[str]) -> str:
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    text = (proc.stdout or proc.stderr).strip()
    if not text:
        return "unknown"
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.lower().startswith("version:"):
            return stripped.split(":", 1)[1].strip()
    return text.splitlines()[0]


def materialize(root: Path) -> dict[str, str | None]:
    if root.exists():
        shutil.rmtree(root)
    pem = (
        ("-----" + "BEGIN " + "PRIVATE KEY" + "-----")
        + "\n"
        + "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ synthetic"
        + "\n"
        + ("-----" + "END " + "PRIVATE KEY" + "-----")
        + "\n"
    )
    source_map = json.dumps(
        {
            "version": 3,
            "file": "app.js",
            "sources": ["../src/game.js"],
            "mappings": "AAAA",
            "sourcesContent": ["export function unlock(){return 1}\n"],
        }
    )
    aws = synth("AKIA", "SYNTHETICDEMOKEY")
    files: dict[str, tuple[str, str | None]] = {
        "dist/app.js": ("function boot(){return 1}\n//# sourceMappingURL=app.js.map\n", None),
        "dist/app.js.map": (source_map, "source-map"),
        "dist/inline.js": (
            "function x(){return 2}\n//# sourceMappingURL=data:application/json;base64,"
            + __import__("base64").b64encode(source_map.encode()).decode()
            + "\n",
            "inline-source-map",
        ),
        "bin/game.pdb": ("Microsoft C/C++ MSF 7.00 synthetic pdb\n", "debug-symbols"),
        ".env": (f"GAME_API_TOKEN={aws}\n", "dotenv-secret"),
        "keys/server.key": (pem, "private-key"),
        "docs/SOLUTION.md": ("# Solution\nPatch the client check.\n", "internal-doc"),
        "docs/design-notes.md": ("# Internal design notes\n", "internal-doc"),
        "src/game.js": ("export function tick(){ return 1 }\n", "source-exposure"),
        "config/dev.json": ('{"debug": true}\n', "dev-config"),
        "config/secrets.json": (json.dumps({"api_key": "synthetic-demo-secret-value"}) + "\n", "hardcoded-secret"),
        "dist/clean.js": ("export function add(a,b){return a+b}\n", None),
        "README.md": ("# Demo release\n", None),
        ".env.example": ("GAME_API_TOKEN=\n", None),
        "assets/readme.txt": ("public asset note\n", None),
        "package.json": ('{"name":"demo","version":"1.0.0","scripts":{"start":"node dist/clean.js"}}\n', None),
        "package-lock.json": (
            json.dumps(
                {
                    "name": "demo",
                    "lockfileVersion": 3,
                    "packages": {"": {"name": "demo", "version": "1.0.0"}},
                }
            )
            + "\n",
            None,
        ),
    }
    labels = {}
    for rel, (text, label) in files.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
        labels[rel] = label
    return labels


def score_paths(labels: dict[str, str | None], hit_paths: set[str], categories: set[str] | None) -> dict:
    tp = fp = fn = tn = 0
    details = []
    for path, label in sorted(labels.items()):
        relevant = label is not None and (categories is None or label in categories)
        found = path in hit_paths
        if relevant:
            verdict = "tp" if found else "fn"
        else:
            # Clean files and out-of-scope positives for this category slice.
            if label is None:
                verdict = "fp" if found else "tn"
            else:
                # Labeled positive outside this tool's scored categories: ignore for this slice.
                details.append({"path": path, "label": label, "found": found, "verdict": "out-of-slice"})
                continue
        if verdict == "tp":
            tp += 1
        elif verdict == "fp":
            fp += 1
        elif verdict == "fn":
            fn += 1
        else:
            tn += 1
        details.append({"path": path, "label": label, "found": found, "verdict": verdict})
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = None
    if precision is not None and recall is not None and precision + recall:
        f1 = 2 * precision * recall / (precision + recall)
    fpr = fp / (fp + tn) if (fp + tn) else None
    fnr = fn / (fn + tp) if (fn + tp) else None
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": None if precision is None else round(precision, 6),
        "recall": None if recall is None else round(recall, 6),
        "f1": None if f1 is None else round(f1, 6),
        "fpr": None if fpr is None else round(fpr, 6),
        "fnr": None if fnr is None else round(fnr, 6),
        "details": details,
    }


def nrea_category_hits(report: dict) -> dict[str, set[str]]:
    by_path: dict[str, set[str]] = {}
    for finding in report.get("findings") or []:
        if finding.get("rule_id") == "NREA-INT-001":
            continue
        path = str(finding.get("path", ""))
        if path and path != ".":
            by_path.setdefault(path, set()).add(str(finding.get("rule_id")))
    return by_path


def score_nrea_category_aware(labels: dict[str, str | None], report: dict) -> dict:
    hits = nrea_category_hits(report)
    tp = fp = fn = tn = 0
    details = []
    for path, label in sorted(labels.items()):
        rules = hits.get(path, set())
        if label is None:
            verdict = "fp" if rules else "tn"
        else:
            allowed = NREA_LABEL_RULES.get(label, set())
            verdict = "tp" if rules & allowed else "fn"
        if verdict == "tp":
            tp += 1
        elif verdict == "fp":
            fp += 1
        elif verdict == "fn":
            fn += 1
        else:
            tn += 1
        details.append({"path": path, "label": label, "rules": sorted(rules), "verdict": verdict})
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = None
    if precision is not None and recall is not None and precision + recall:
        f1 = 2 * precision * recall / (precision + recall)
    fpr = fp / (fp + tn) if (fp + tn) else None
    fnr = fn / (fn + tp) if (fn + tp) else None
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": None if precision is None else round(precision, 6),
        "recall": None if recall is None else round(recall, 6),
        "f1": None if f1 is None else round(f1, 6),
        "fpr": None if fpr is None else round(fpr, 6),
        "fnr": None if fnr is None else round(fnr, 6),
        "details": details,
        "note": "A hit counts only when the NREA rule category matches the independent label. Filename-only advisories such as NREA-ASSET-001 do not convert a secret miss into a true positive.",
    }


def nrea_hits(report: dict, rules: set[str] | None = None) -> set[str]:
    paths = set()
    for finding in report.get("findings") or []:
        if finding.get("rule_id") == "NREA-INT-001":
            continue
        if rules is not None and finding.get("rule_id") not in rules:
            continue
        path = str(finding.get("path", ""))
        if path and path != ".":
            paths.add(path)
    return paths


def normalize_hit(path: str, root: Path) -> str:
    text = str(path).replace("\\", "/")
    root_text = str(root).replace("\\", "/").rstrip("/")
    if text.startswith(root_text + "/"):
        return text[len(root_text) + 1 :]
    candidate = Path(text)
    if candidate.is_absolute():
        try:
            return str(candidate.relative_to(root))
        except ValueError:
            return candidate.name
    if text.startswith("./"):
        text = text[2:]
    marker = root.name + "/"
    if marker in text:
        return text.split(marker, 1)[1]
    return text


def bla_paths(inspect_report, lint_report) -> set[str]:
    paths = set()
    for report in (inspect_report, lint_report):
        if not isinstance(report, dict):
            continue
        rows = report.get("findings")
        if not isinstance(rows, list):
            continue
        for row in rows:
            if not isinstance(row, dict):
                continue
            # inspect-release map-reference advisories are recorded, not scored as hits.
            if row.get("kind") == "unverified-map-reference":
                continue
            path = row.get("relativePath") or row.get("file") or row.get("path") or row.get("target")
            if path:
                paths.add(str(path))
    return paths


def gitleaks_paths(report) -> set[str]:
    paths = set()
    if isinstance(report, list):
        for row in report:
            if isinstance(row, dict) and row.get("File"):
                paths.add(str(row["File"]))
    return paths


def trufflehog_paths(stdout: str) -> set[str]:
    paths = set()
    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        meta = row.get("SourceMetadata") or {}
        data = meta.get("Data") or {}
        fs = data.get("Filesystem") or {}
        path = fs.get("file") or row.get("SourceName")
        if path:
            paths.add(str(path))
    return paths


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nrea", type=Path, default=ROOT / "target" / "release" / "nrea")
    parser.add_argument("--json-out", type=Path, default=JSON_OUT)
    parser.add_argument("--md-out", type=Path, default=MD_OUT)
    args = parser.parse_args()
    bla_cli = resolve_bla()
    gitleaks = resolve_tool(GITLEAKS, "gitleaks")
    trufflehog = resolve_tool(TRUFFLEHOG, "trufflehog")
    syft = resolve_tool(SYFT, "syft")
    trivy = resolve_tool(TRIVY, "trivy")
    WORK.mkdir(parents=True, exist_ok=True)
    labeled = WORK / "labeled-release"
    labels = materialize(labeled)

    tools = {
        "nrea": {"path": str(args.nrea), "installed": args.nrea.is_file()},
        "bla": {"path": str(bla_cli), "installed": bla_cli.is_file()},
        "gitleaks": {"path": str(gitleaks), "installed": gitleaks.is_file()},
        "trufflehog": {"path": str(trufflehog), "installed": trufflehog.is_file()},
        "syft": {"path": str(syft), "installed": syft.is_file()},
        "trivy": {"path": str(trivy), "installed": trivy.is_file()},
    }
    versions = {}
    if tools["nrea"]["installed"]:
        versions["nrea"] = tool_version([str(args.nrea), "--version"])
    if tools["bla"]["installed"]:
        bla_pkg = bla_cli.parents[1] / "package.json"
        if bla_pkg.is_file():
            versions["bla"] = json.loads(bla_pkg.read_text(encoding="utf-8")).get("version", "unknown")
        else:
            versions["bla"] = "unknown"
    if tools["gitleaks"]["installed"]:
        versions["gitleaks"] = tool_version([str(gitleaks), "version"])
    if tools["trufflehog"]["installed"]:
        versions["trufflehog"] = tool_version([str(trufflehog), "--version"])
    if tools["syft"]["installed"]:
        versions["syft"] = tool_version([str(syft), "version"])
    if tools["trivy"]["installed"]:
        versions["trivy"] = tool_version([str(trivy), "--version"])

    results = {}
    # NREA
    nrea_json = WORK / "nrea-scan.json"
    nrea_run = measure([str(args.nrea), "--no-config", "scan", str(labeled), "--json", str(nrea_json)])
    nrea_report = json.loads(nrea_json.read_text(encoding="utf-8")) if nrea_json.is_file() else {}
    results["nrea"] = {
        "status": nrea_run["status"],
        "seconds": nrea_run["seconds"],
        "peak_rss_kb": nrea_run["peak_rss_kb"],
        "complete": (nrea_report.get("completeness") or {}).get("complete"),
        "raw_findings": len(nrea_report.get("findings") or []),
        "all_labeled": score_paths(labels, nrea_hits(nrea_report), None),
        "category_aware": score_nrea_category_aware(labels, nrea_report),
        "secrets_json_rules": sorted(
            {
                finding.get("rule_id")
                for finding in (nrea_report.get("findings") or [])
                if finding.get("path") == "config/secrets.json"
            }
        ),
        "secrets_json_note": "Path-level all-labeled scoring counts any non-INT finding. On this tree NREA hit config/secrets.json as NREA-ASSET-001 because the filename matches a sensitive-asset glob; NREA-SEC-004 did not match the JSON assignment form.",
        "intersection": score_paths(
            labels,
            nrea_hits(nrea_report, NREA_INTERSECTION),
            {"source-map", "inline-source-map", "debug-symbols", "dotenv-secret", "private-key", "internal-doc", "hardcoded-secret"},
        ),
        "secrets": score_paths(
            labels,
            nrea_hits(nrea_report, NREA_SECRET_RULES | {"NREA-CFG-001"}),
            {"dotenv-secret", "private-key", "hardcoded-secret"},
        ),
    }

    if tools["bla"]["installed"]:
        inspect = measure(["node", str(bla_cli), "inspect-release", str(labeled), "--json"])
        lint = measure(["node", str(bla_cli), "lint", str(labeled), "--json"])
        inspect_report = parse_json_blob(inspect["stdout"])
        lint_report = parse_json_blob(lint["stdout"])
        hits = bla_paths(inspect_report, lint_report)
        # Normalize absolute paths to relative.
        rel_hits = {normalize_hit(path, labeled) for path in hits}
        results["bla"] = {
            "status": "EVALUATED" if inspect["status"] == "EVALUATED" else inspect["status"],
            "inspect_seconds": inspect["seconds"],
            "lint_seconds": lint["seconds"],
            "inspect_peak_rss_kb": inspect["peak_rss_kb"],
            "lint_exit": lint["exit"],
            "hit_paths": sorted(rel_hits),
            "inspect_parsed": inspect_report is not None,
            "lint_parsed": lint_report is not None,
            "all_labeled": score_paths(labels, rel_hits, None),
            "intersection": score_paths(
                labels,
                rel_hits,
                {"source-map", "inline-source-map", "debug-symbols", "dotenv-secret", "private-key", "internal-doc", "hardcoded-secret"},
            ),
        }
        (WORK / "bla-inspect.json").write_text(json.dumps(inspect_report, indent=2) + "\n" if inspect_report else inspect["stdout"], encoding="utf-8")
        (WORK / "bla-lint.json").write_text(json.dumps(lint_report, indent=2) + "\n" if lint_report else lint["stdout"], encoding="utf-8")
    else:
        results["bla"] = {"status": "NOT_MEASURED", "reason": "bla-agents CLI not installed"}

    secret_categories = {"dotenv-secret", "private-key", "hardcoded-secret"}
    if tools["gitleaks"]["installed"]:
        report_path = WORK / "gitleaks.json"
        run = measure(
            [
                str(gitleaks),
                "detect",
                "--no-git",
                "--redact",
                "--source",
                str(labeled),
                "--report-format",
                "json",
                "--report-path",
                str(report_path),
            ]
        )
        report = json.loads(report_path.read_text(encoding="utf-8")) if report_path.is_file() else []
        hits = {normalize_hit(path, labeled) for path in gitleaks_paths(report)}
        results["gitleaks"] = {
            "status": run["status"],
            "seconds": run["seconds"],
            "peak_rss_kb": run["peak_rss_kb"],
            "exit": run["exit"],
            "raw_findings": len(report) if isinstance(report, list) else None,
            "hit_paths": sorted(hits),
            "secrets": score_paths(labels, hits, secret_categories),
            "scope": "secret-scanner; not scored on maps, source, or debug symbols",
        }
    else:
        results["gitleaks"] = {"status": "NOT_MEASURED", "reason": "gitleaks not installed"}

    if tools["trufflehog"]["installed"]:
        run = measure(
            [str(trufflehog), "filesystem", str(labeled), "--json", "--no-update", "--no-verification"],
            timeout=180,
        )
        hits = {normalize_hit(path, labeled) for path in trufflehog_paths(run["stdout"])}
        results["trufflehog"] = {
            "status": run["status"],
            "seconds": run["seconds"],
            "peak_rss_kb": run["peak_rss_kb"],
            "exit": run["exit"],
            "hit_paths": sorted(hits),
            "secrets": score_paths(labels, hits, secret_categories),
            "scope": "secret-scanner; not scored on maps, source, or debug symbols",
        }
    else:
        results["trufflehog"] = {"status": "NOT_MEASURED", "reason": "trufflehog not installed"}

    if tools["syft"]["installed"]:
        run = measure([str(syft), "scan", f"dir:{labeled}", "-o", "json"], timeout=180)
        parsed = parse_json_blob(run["stdout"])
        results["syft"] = {
            "status": run["status"],
            "seconds": run["seconds"],
            "peak_rss_kb": run["peak_rss_kb"],
            "component_count": len((parsed or {}).get("artifacts") or []) if isinstance(parsed, dict) else None,
            "scope": "SCA/SBOM; not an exposure-detection competitor on this labeled tree",
            "exposure_f1": "NOT_MEASURED",
        }
    else:
        results["syft"] = {"status": "NOT_MEASURED"}

    if tools["trivy"]["installed"]:
        run = measure(
            [str(trivy), "fs", "--quiet", "--format", "json", str(labeled)],
            timeout=180,
        )
        parsed = parse_json_blob(run["stdout"])
        results["trivy"] = {
            "status": run["status"],
            "seconds": run["seconds"],
            "peak_rss_kb": run["peak_rss_kb"],
            "result_count": len((parsed or {}).get("Results") or []) if isinstance(parsed, dict) else None,
            "scope": "vulnerability/SCA scanner; not an exposure-detection competitor on this labeled tree",
            "exposure_f1": "NOT_MEASURED",
        }
    else:
        results["trivy"] = {"status": "NOT_MEASURED"}

    # Scanner-corpus coverage sample: finding counts only, not accuracy.
    coverage = []
    corpus_root = ROOT / "benchmarks" / "raw" / "scanner-corpus" / "projects"
    sample_ids = [
        "javascript-alpha",
        "typescript-charlie",
        "wasm-bravo",
        "godot-alpha",
        "native-alpha",
        "electron-alpha",
    ]
    if corpus_root.is_dir():
        for project_id in sample_ids:
            target = corpus_root / project_id
            if not target.is_dir():
                continue
            nrea_out = WORK / f"coverage-{project_id}-nrea.json"
            nrea_m = measure([str(args.nrea), "--no-config", "scan", str(target), "--json", str(nrea_out)])
            nrea_rep = json.loads(nrea_out.read_text(encoding="utf-8")) if nrea_out.is_file() else {}
            row = {
                "project_id": project_id,
                "nrea_findings": len(nrea_rep.get("findings") or []),
                "nrea_complete": (nrea_rep.get("completeness") or {}).get("complete"),
                "nrea_seconds": nrea_m["seconds"],
            }
            if tools["bla"]["installed"]:
                bla_m = measure(["node", str(bla_cli), "inspect-release", str(target), "--json"])
                bla_rep = parse_json_blob(bla_m["stdout"]) or {}
                row["bla_inspect_status"] = bla_rep.get("status") if isinstance(bla_rep, dict) else None
                row["bla_seconds"] = bla_m["seconds"]
                findings = bla_rep.get("findings") if isinstance(bla_rep, dict) else None
                row["bla_findings"] = len(findings) if isinstance(findings, list) else None
            coverage.append(row)

    summary = {
        "schema": "nrea-competitor-summary/v1",
        "generated_utc": utc_now(),
        "measurement": "MEASURED",
        "host": {"os": platform.platform(), "python": sys.version.split()[0], "cpu_count": os.cpu_count()},
        "versions": versions,
        "tools": tools,
        "labeled_tree": {
            "files": len(labels),
            "positives": sum(1 for value in labels.values() if value),
            "negatives": sum(1 for value in labels.values() if value is None),
            "labels": labels,
            "note": "Author-written synthetic tree. Scores are not independent real-world accuracy.",
        },
        "results": results,
        "coverage_sample": coverage,
        "commercial": {
            "vmprotect": {
                "status": "NOT_MEASURED",
                "reason": "NOT_MEASURED (no license): VMProtect is a commercial native protector and was not installed or executed on this VM.",
            },
            "themida": {
                "status": "NOT_MEASURED",
                "reason": "NOT_MEASURED (no license): Themida is a commercial native protector and was not installed or executed on this VM.",
            },
            "preemptive": {
                "status": "NOT_MEASURED",
                "reason": "NOT_MEASURED (no license): PreEmptive Dotfuscator is a commercial .NET obfuscator and was not installed or executed on this VM.",
            },
        },
        "limitations": [
            "Labeled tree is small and author-written.",
            "BLA, Gitleaks, and TruffleHog are different products; shared-category scores are the fair slice.",
            "Syft and Trivy inventory or scan vulnerabilities; exposure F1 is NOT_MEASURED for those tools.",
            "Commercial protectors were not installed.",
            "Finding counts on coverage samples are not precision or recall.",
            "NREA path-level all-labeled scoring can count a filename advisory as a hit; category-aware scoring is the stricter NREA slice.",
            "Peak RSS is wait4/rusage ru_maxrss from a tiny helper process, because wait4 from the Python parent can inherit the parent high-water mark.",
        ],
    }
    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    args.json_out.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    args.md_out.write_text(render_markdown(summary), encoding="utf-8")
    print(json.dumps({key: {k: results[key].get(k) for k in ("status", "all_labeled", "intersection", "secrets") if k in results[key]} for key in results}, indent=2)[:4000])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
