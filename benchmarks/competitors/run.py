#!/usr/bin/env python3
"""Fair 6-tool competitor measurements on identical labeled inputs.

NREA, BLA, Gitleaks, TruffleHog, Syft, and Trivy are executed as real CLI
binaries. Secret scanners are scored only on secret categories. Exposure
tools are scored on maps, symbols, source, keys, and related release
hygiene. SBOM tools are scored on CycloneDX validity, component count, and
speed. Capabilities a product does not claim are OUT_OF_SCOPE, not zero.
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
SIX_JSON = ROOT / "benchmarks" / "results" / "competitor-6tool-summary.json"
SIX_MD = ROOT / "benchmarks" / "results" / "competitor-6tool-summary.md"
UNSEEN_LABELS = ROOT / "benchmarks" / "unseen-public" / "labels.json"
UNSEEN_MANIFEST = ROOT / "benchmarks" / "unseen-public" / "manifest.json"
UNSEEN_WORK = Path("/tmp/nrea-unseen-public")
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
UNSEEN_COMPATIBLE = {
    "source-exposure": {"NREA-SRC-001", "NREA-PCK-001", "NREA-JAR-001"},
    "archive-source": {"NREA-SRC-001", "NREA-PCK-001", "NREA-JAR-001"},
    "source-map": {"NREA-MAP-001", "NREA-MAP-002"},
    "inline-source-map": {"NREA-MAP-001", "NREA-MAP-002"},
    "debug-symbols": {"NREA-DBG-001", "NREA-NATIVE-001", "NREA-NATIVE-002", "NREA-NATIVE-003", "NREA-NATIVE-004", "NREA-NATIVE-005"},
    "private-key": {"NREA-SEC-001"},
    "hardcoded-secret": NREA_SECRET_RULES,
    "dotenv-secret": NREA_SECRET_RULES | {"NREA-CFG-001"},
}
SECRET_LABELS = {"dotenv-secret", "private-key", "hardcoded-secret"}
EXPOSURE_LABELS = {
    "source-map",
    "inline-source-map",
    "debug-symbols",
    "source-exposure",
    "archive-source",
    "private-key",
    "internal-doc",
    "dev-config",
    "dotenv-secret",
    "hardcoded-secret",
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


def measure(cmd: list[str], cwd: Path | None = None, timeout: int = 180) -> dict:
    measured = run_measured(cmd, cwd=cwd, timeout=timeout, stdin_devnull=True)
    measured["seconds"] = round(measured["seconds"], 6)
    measured["cli"] = cmd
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
            if label is None:
                verdict = "fp" if found else "tn"
            else:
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
        rule = str(finding.get("rule_id") or "")
        if rule == "NREA-INT-001" or rule.startswith("NREA-EXT-"):
            continue
        path = str(finding.get("path", ""))
        if path and path != ".":
            by_path.setdefault(path, set()).add(rule)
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
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": None if precision is None else round(precision, 6),
        "recall": None if recall is None else round(recall, 6),
        "f1": None if f1 is None else round(f1, 6),
        "details": details,
        "note": "A hit counts only when the NREA rule category matches the independent label. Filename-only advisories such as NREA-ASSET-001 do not convert a secret miss into a true positive.",
    }


def nrea_hits(report: dict, rules: set[str] | None = None) -> set[str]:
    paths = set()
    for finding in report.get("findings") or []:
        rule = str(finding.get("rule_id") or "")
        if rule == "NREA-INT-001" or rule.startswith("NREA-EXT-"):
            continue
        if rules is not None and rule not in rules:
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


def trivy_secret_paths(report) -> set[str]:
    paths = set()
    if not isinstance(report, dict):
        return paths
    for result in report.get("Results") or []:
        target = result.get("Target")
        secrets = result.get("Secrets") or []
        if secrets and target:
            paths.add(str(target))
        for secret in secrets:
            if isinstance(secret, dict) and secret.get("Target"):
                paths.add(str(secret["Target"]))
    return paths


def cyclonedx_status(doc) -> dict:
    if not isinstance(doc, dict):
        return {"valid": False, "reason": "not-json-object", "component_count": None, "bomFormat": None, "specVersion": None}
    components = doc.get("components")
    if components is None:
        components = []
    valid = doc.get("bomFormat") == "CycloneDX" and bool(doc.get("specVersion")) and isinstance(components, list)
    return {
        "valid": valid,
        "cyclonedx_valid": valid,
        "reason": None if valid else "missing-cyclonedx-fields",
        "component_count": len(components) if isinstance(components, list) else None,
        "bomFormat": doc.get("bomFormat"),
        "specVersion": doc.get("specVersion"),
        "inventory_kind": "file" if isinstance(components, list) and components and all((c or {}).get("type") == "file" for c in components[:20]) else "package-or-mixed",
    }


def unseen_scan_root(project_id: str) -> Path | None:
    dest = UNSEEN_WORK / "trees" / project_id
    if not dest.is_dir():
        return None
    children = [path for path in dest.iterdir() if path.is_dir() and path.name != ".git"]
    files = [path for path in dest.iterdir() if path.is_file()]
    if not files and len(children) == 1:
        return children[0]
    return dest


def score_unseen_cases(cases: list[dict], hit_paths: set[str], categories: set[str] | None) -> dict:
    labels = {}
    for case in cases:
        if case.get("polarity") == "unsupported":
            continue
        labels[case["path"]] = case["label"] if case.get("polarity") == "positive" else None
    return score_paths(labels, hit_paths, categories)


def render_markdown(summary: dict) -> str:
    versions = summary.get("versions") or {}
    results = summary.get("results") or {}
    lines = [
        "# Competitor comparison results",
        "",
        f"Generated: `{summary.get('generated_utc')}`  ",
        f"Measurement: **{summary.get('measurement')}**  ",
        f"NREA: `{versions.get('nrea', 'unknown')}`",
        "",
        "Scores below are from the author-written labeled tree plus unseen",
        "public labeled cases. Secret scanners are scored only on secret",
        "categories. Syft is OUT_OF_SCOPE for secrets and exposure. BLA is",
        "OUT_OF_SCOPE for CycloneDX SBOM generation.",
        "",
        "## Tool versions",
        "",
        "| Tool | Version | Status |",
        "|---|---|---|",
    ]
    for name in ("nrea", "bla", "gitleaks", "trufflehog", "syft", "trivy"):
        status = (results.get(name) or {}).get("status", "NOT_MEASURED")
        lines.append(f"| {name} | `{versions.get(name, 'n/a')}` | {status} |")
    lines.extend(["", "## CLI flags", ""])
    for name, flags in (summary.get("cli_flags") or {}).items():
        lines.append(f"- `{name}`: `{flags}`")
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
                f"TN {score.get('tn')} / F1 {score.get('f1')} / {nrea.get('seconds')} s / RSS {nrea.get('peak_rss_kb')} KiB"
            )
    bla = results.get("bla") or {}
    if bla.get("status") != "NOT_MEASURED":
        for label, key in (("BLA all-labeled", "all_labeled"), ("BLA intersection", "intersection")):
            score = bla.get(key) or {}
            lines.append(
                f"- {label}: TP {score.get('tp')} / FP {score.get('fp')} / FN {score.get('fn')} / "
                f"TN {score.get('tn')} / F1 {score.get('f1')}"
            )
        lines.append("- BLA SBOM: **OUT_OF_SCOPE**")
    else:
        lines.append(f"- BLA: NOT_MEASURED ({bla.get('reason')})")
    for name in ("gitleaks", "trufflehog", "trivy"):
        row = results.get(name) or {}
        if row.get("status") == "NOT_MEASURED":
            lines.append(f"- {name}: NOT_MEASURED ({row.get('reason')})")
            continue
        score = row.get("secrets") or {}
        if score:
            lines.append(
                f"- {name} secrets: TP {score.get('tp')} / FP {score.get('fp')} / FN {score.get('fn')} / "
                f"TN {score.get('tn')} / F1 {score.get('f1')} / {row.get('seconds')} s / RSS {row.get('peak_rss_kb')} KiB"
            )
    syft = results.get("syft") or {}
    lines.append(
        f"- syft SBOM: status {syft.get('status')}; components {syft.get('component_count')}; "
        f"CycloneDX valid {syft.get('cyclonedx_valid')}; {syft.get('seconds')} s; secrets/exposure **OUT_OF_SCOPE**"
    )
    trivy = results.get("trivy") or {}
    sbom = trivy.get("sbom") or {}
    lines.append(
        f"- trivy SBOM: components {sbom.get('component_count')}; CycloneDX valid {sbom.get('cyclonedx_valid', sbom.get('valid'))}; "
        f"{sbom.get('seconds')} s"
    )
    nrea_sbom = (results.get("nrea") or {}).get("sbom") or {}
    lines.append(
        f"- nrea SBOM: components {nrea_sbom.get('component_count')}; CycloneDX valid {nrea_sbom.get('cyclonedx_valid', nrea_sbom.get('valid'))}; "
        f"{nrea_sbom.get('seconds')} s; inventory kind {nrea_sbom.get('inventory_kind')}"
    )
    unseen = summary.get("unseen_public") or {}
    if unseen:
        lines.extend(["", "## Unseen public labeled cases", ""])
        for slice_name, rows in (unseen.get("slices") or {}).items():
            lines.append(f"### {slice_name}")
            lines.append("")
            lines.append("| Tool | Scope | TP | FP | FN | TN | F1 | Seconds |")
            lines.append("|---|---|---:|---:|---:|---:|---:|---:|")
            for tool, row in rows.items():
                if row.get("scope") == "OUT_OF_SCOPE":
                    lines.append(f"| {tool} | OUT_OF_SCOPE |  |  |  |  |  |  |")
                    continue
                score = row.get("score") or {}
                lines.append(
                    f"| {tool} | MEASURED | {score.get('tp')} | {score.get('fp')} | {score.get('fn')} | {score.get('tn')} | {score.get('f1')} | {row.get('seconds')} |"
                )
            lines.append("")
        lines.extend(["## Unseen SBOM sample", ""])
        lines.append("| Tree | Tool | Components | CycloneDX valid | Seconds | Scope |")
        lines.append("|---|---|---:|---|---:|---|")
        for row in unseen.get("sbom") or []:
            lines.append(
                f"| `{row.get('tree')}` | {row.get('tool')} | {row.get('component_count')} | {row.get('cyclonedx_valid')} | {row.get('seconds')} | {row.get('scope')} |"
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
    commercial = summary.get("commercial") or {}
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


def run_nrea_scan(nrea: Path, target: Path, json_path: Path) -> tuple[dict, dict]:
    measured = measure([str(nrea), "--no-config", "scan", str(target), "--json", str(json_path)])
    report = json.loads(json_path.read_text(encoding="utf-8")) if json_path.is_file() else {}
    return measured, report


def run_sbom_nrea(nrea: Path, target: Path, json_path: Path) -> dict:
    measured = measure([str(nrea), "--no-config", "sbom", str(target), "--output", str(json_path)])
    doc = json.loads(json_path.read_text(encoding="utf-8")) if json_path.is_file() else None
    status = cyclonedx_status(doc)
    return {**status, "seconds": measured["seconds"], "peak_rss_kb": measured["peak_rss_kb"], "cli": measured["cli"], "status": measured["status"]}


def run_sbom_syft(syft: Path, target: Path) -> dict:
    measured = measure([str(syft), "scan", f"dir:{target}", "-o", "cyclonedx-json", "-q"], timeout=180)
    status = cyclonedx_status(parse_json_blob(measured["stdout"]))
    return {**status, "seconds": measured["seconds"], "peak_rss_kb": measured["peak_rss_kb"], "cli": measured["cli"], "status": measured["status"]}


def run_sbom_trivy(trivy: Path, target: Path) -> dict:
    measured = measure([str(trivy), "fs", "--quiet", "--format", "cyclonedx", str(target)], timeout=180)
    status = cyclonedx_status(parse_json_blob(measured["stdout"]))
    return {**status, "seconds": measured["seconds"], "peak_rss_kb": measured["peak_rss_kb"], "cli": measured["cli"], "status": measured["status"]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nrea", type=Path, default=ROOT / "target" / "release" / "nrea")
    parser.add_argument("--json-out", type=Path, default=JSON_OUT)
    parser.add_argument("--md-out", type=Path, default=MD_OUT)
    args = parser.parse_args()
    os.environ["PATH"] = str(Path.home() / ".local" / "bin") + os.pathsep + os.environ.get("PATH", "")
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
        versions["bla"] = json.loads(bla_pkg.read_text(encoding="utf-8")).get("version", "unknown") if bla_pkg.is_file() else "unknown"
    if tools["gitleaks"]["installed"]:
        versions["gitleaks"] = tool_version([str(gitleaks), "version"])
    if tools["trufflehog"]["installed"]:
        versions["trufflehog"] = tool_version([str(trufflehog), "--version"])
    if tools["syft"]["installed"]:
        versions["syft"] = tool_version([str(syft), "version"])
    if tools["trivy"]["installed"]:
        versions["trivy"] = tool_version([str(trivy), "--version"])

    cli_flags = {
        "nrea_scan": f"{args.nrea} --no-config scan <tree> --json <out>",
        "nrea_sbom": f"{args.nrea} --no-config sbom <tree> --output <out>",
        "bla": f"node {bla_cli} inspect-release <tree> --json && node {bla_cli} lint <tree> --json",
        "gitleaks": f"{gitleaks} detect --no-git --redact --source <tree> --report-format json --report-path <out>",
        "trufflehog": f"{trufflehog} filesystem <tree> --json --no-update --no-verification",
        "syft": f"{syft} scan dir:<tree> -o cyclonedx-json -q",
        "trivy_secrets": f"{trivy} fs --quiet --format json --scanners secret <tree>",
        "trivy_sbom": f"{trivy} fs --quiet --format cyclonedx <tree>",
    }

    results = {}
    nrea_json = WORK / "nrea-scan.json"
    nrea_run, nrea_report = run_nrea_scan(args.nrea, labeled, nrea_json)
    nrea_sbom = run_sbom_nrea(args.nrea, labeled, WORK / "nrea-sbom.json")
    results["nrea"] = {
        "status": nrea_run["status"],
        "seconds": nrea_run["seconds"],
        "peak_rss_kb": nrea_run["peak_rss_kb"],
        "cli": nrea_run["cli"],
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
        "sbom": nrea_sbom,
        "exposure_scope": "MEASURED",
        "secrets_scope": "MEASURED",
        "sbom_scope": "MEASURED",
    }

    if tools["bla"]["installed"]:
        inspect = measure(["node", str(bla_cli), "inspect-release", str(labeled), "--json"])
        lint = measure(["node", str(bla_cli), "lint", str(labeled), "--json"])
        inspect_report = parse_json_blob(inspect["stdout"])
        lint_report = parse_json_blob(lint["stdout"])
        hits = bla_paths(inspect_report, lint_report)
        rel_hits = {normalize_hit(path, labeled) for path in hits}
        results["bla"] = {
            "status": "EVALUATED" if inspect["status"] == "EVALUATED" else inspect["status"],
            "inspect_seconds": inspect["seconds"],
            "lint_seconds": lint["seconds"],
            "seconds": round(inspect["seconds"] + lint["seconds"], 6),
            "inspect_peak_rss_kb": inspect["peak_rss_kb"],
            "lint_peak_rss_kb": lint["peak_rss_kb"],
            "cli": {"inspect": inspect["cli"], "lint": lint["cli"]},
            "hit_paths": sorted(rel_hits),
            "all_labeled": score_paths(labels, rel_hits, None),
            "intersection": score_paths(
                labels,
                rel_hits,
                {"source-map", "inline-source-map", "debug-symbols", "dotenv-secret", "private-key", "internal-doc", "hardcoded-secret"},
            ),
            "exposure_scope": "MEASURED",
            "secrets_scope": "MEASURED",
            "sbom_scope": "OUT_OF_SCOPE",
            "sbom_reason": "BLA inspect-release/lint does not generate CycloneDX SBOMs.",
        }
        (WORK / "bla-inspect.json").write_text(json.dumps(inspect_report, indent=2) + "\n" if inspect_report else inspect["stdout"], encoding="utf-8")
        (WORK / "bla-lint.json").write_text(json.dumps(lint_report, indent=2) + "\n" if lint_report else lint["stdout"], encoding="utf-8")
    else:
        results["bla"] = {"status": "NOT_MEASURED", "reason": "bla-agents CLI not installed"}

    secret_categories = {"dotenv-secret", "private-key", "hardcoded-secret"}
    if tools["gitleaks"]["installed"]:
        report_path = WORK / "gitleaks.json"
        run = measure(
            [str(gitleaks), "detect", "--no-git", "--redact", "--source", str(labeled), "--report-format", "json", "--report-path", str(report_path)]
        )
        report = json.loads(report_path.read_text(encoding="utf-8")) if report_path.is_file() else []
        hits = {normalize_hit(path, labeled) for path in gitleaks_paths(report)}
        results["gitleaks"] = {
            "status": run["status"],
            "seconds": run["seconds"],
            "peak_rss_kb": run["peak_rss_kb"],
            "cli": run["cli"],
            "exit": run["exit"],
            "raw_findings": len(report) if isinstance(report, list) else None,
            "hit_paths": sorted(hits),
            "secrets": score_paths(labels, hits, secret_categories),
            "secrets_scope": "MEASURED",
            "exposure_scope": "OUT_OF_SCOPE",
            "sbom_scope": "OUT_OF_SCOPE",
            "scope": "secret-scanner; not scored on maps, source, or debug symbols",
        }
    else:
        results["gitleaks"] = {"status": "NOT_MEASURED", "reason": "gitleaks not installed"}

    if tools["trufflehog"]["installed"]:
        run = measure([str(trufflehog), "filesystem", str(labeled), "--json", "--no-update", "--no-verification"], timeout=180)
        hits = {normalize_hit(path, labeled) for path in trufflehog_paths(run["stdout"])}
        results["trufflehog"] = {
            "status": run["status"],
            "seconds": run["seconds"],
            "peak_rss_kb": run["peak_rss_kb"],
            "cli": run["cli"],
            "exit": run["exit"],
            "hit_paths": sorted(hits),
            "secrets": score_paths(labels, hits, secret_categories),
            "secrets_scope": "MEASURED",
            "exposure_scope": "OUT_OF_SCOPE",
            "sbom_scope": "OUT_OF_SCOPE",
            "scope": "secret-scanner; not scored on maps, source, or debug symbols",
        }
    else:
        results["trufflehog"] = {"status": "NOT_MEASURED", "reason": "trufflehog not installed"}

    if tools["syft"]["installed"]:
        sbom = run_sbom_syft(syft, labeled)
        results["syft"] = {
            "status": sbom["status"],
            "seconds": sbom["seconds"],
            "peak_rss_kb": sbom["peak_rss_kb"],
            "cli": sbom["cli"],
            "component_count": sbom["component_count"],
            "cyclonedx_valid": sbom["valid"],
            "valid": sbom["valid"],
            "specVersion": sbom["specVersion"],
            "inventory_kind": sbom["inventory_kind"],
            "sbom_scope": "MEASURED",
            "secrets_scope": "OUT_OF_SCOPE",
            "exposure_scope": "OUT_OF_SCOPE",
            "exposure_f1": "OUT_OF_SCOPE",
            "scope": "SCA/SBOM generator; not a secrets or exposure scanner",
        }
    else:
        results["syft"] = {"status": "NOT_MEASURED"}

    if tools["trivy"]["installed"]:
        secret_run = measure([str(trivy), "fs", "--quiet", "--format", "json", "--scanners", "secret", str(labeled)], timeout=180)
        secret_report = parse_json_blob(secret_run["stdout"]) or {}
        secret_hits = {normalize_hit(path, labeled) for path in trivy_secret_paths(secret_report)}
        sbom = run_sbom_trivy(trivy, labeled)
        results["trivy"] = {
            "status": secret_run["status"],
            "seconds": secret_run["seconds"],
            "peak_rss_kb": secret_run["peak_rss_kb"],
            "cli": secret_run["cli"],
            "hit_paths": sorted(secret_hits),
            "secrets": score_paths(labels, secret_hits, secret_categories),
            "sbom": sbom,
            "secrets_scope": "MEASURED",
            "sbom_scope": "MEASURED",
            "exposure_scope": "OUT_OF_SCOPE",
            "exposure_f1": "OUT_OF_SCOPE",
            "scope": "secret scanner and SBOM/SCA; source-map and debug-symbol exposure are OUT_OF_SCOPE",
        }
    else:
        results["trivy"] = {"status": "NOT_MEASURED"}

    unseen = {"status": "NOT_MEASURED", "reason": "unseen labels or trees missing"}
    if UNSEEN_LABELS.is_file() and UNSEEN_WORK.is_dir():
        labels_doc = json.loads(UNSEEN_LABELS.read_text(encoding="utf-8"))
        cases_by_project: dict[str, list[dict]] = {}
        for case in labels_doc.get("cases") or []:
            cases_by_project.setdefault(case["project_id"], []).append(case)
        sample_ids = ["axios", "jquery-npm-3.7.1", "preact-npm-10.26.4", "esbuild", "serde-json", "jquery"]
        secret_cases = []
        exposure_cases = []
        secret_hits = {name: set() for name in ("nrea", "gitleaks", "trufflehog", "trivy")}
        exposure_hits = {name: set() for name in ("nrea", "bla", "trivy")}
        timings = {name: 0.0 for name in ("nrea", "bla", "gitleaks", "trufflehog", "trivy")}
        sbom_rows = []
        scanned_ids = []
        for project_id in sample_ids:
            root = unseen_scan_root(project_id)
            if root is None:
                continue
            scanned_ids.append(project_id)
            cases = cases_by_project.get(project_id) or []
            for case in cases:
                tagged = {**case, "path": f"{project_id}:{case['path']}"}
                if case.get("label") in SECRET_LABELS:
                    secret_cases.append(tagged)
                if case.get("polarity") in {"positive", "negative"}:
                    exposure_cases.append(tagged)
            nrea_out = WORK / f"unseen-{project_id}-nrea.json"
            nrea_m, nrea_rep = run_nrea_scan(args.nrea, root, nrea_out)
            timings["nrea"] += nrea_m["seconds"]
            for path in nrea_hits(nrea_rep, NREA_SECRET_RULES | {"NREA-CFG-001"}):
                secret_hits["nrea"].add(f"{project_id}:{path}")
            for path in nrea_hits(nrea_rep):
                exposure_hits["nrea"].add(f"{project_id}:{path}")
            if tools["bla"]["installed"]:
                inspect = measure(["node", str(bla_cli), "inspect-release", str(root), "--json"])
                lint = measure(["node", str(bla_cli), "lint", str(root), "--json"])
                timings["bla"] += inspect["seconds"] + lint["seconds"]
                rel = {normalize_hit(path, root) for path in bla_paths(parse_json_blob(inspect["stdout"]), parse_json_blob(lint["stdout"]))}
                for path in rel:
                    exposure_hits["bla"].add(f"{project_id}:{path}")
            if tools["gitleaks"]["installed"]:
                report_path = WORK / f"unseen-{project_id}-gitleaks.json"
                run = measure([str(gitleaks), "detect", "--no-git", "--redact", "--source", str(root), "--report-format", "json", "--report-path", str(report_path)])
                timings["gitleaks"] += run["seconds"]
                report = json.loads(report_path.read_text(encoding="utf-8")) if report_path.is_file() else []
                for path in gitleaks_paths(report):
                    secret_hits["gitleaks"].add(f"{project_id}:{normalize_hit(path, root)}")
            if tools["trufflehog"]["installed"]:
                run = measure([str(trufflehog), "filesystem", str(root), "--json", "--no-update", "--no-verification"], timeout=180)
                timings["trufflehog"] += run["seconds"]
                for path in trufflehog_paths(run["stdout"]):
                    secret_hits["trufflehog"].add(f"{project_id}:{normalize_hit(path, root)}")
            if tools["trivy"]["installed"]:
                run = measure([str(trivy), "fs", "--quiet", "--format", "json", "--scanners", "secret", str(root)], timeout=180)
                timings["trivy"] += run["seconds"]
                for path in trivy_secret_paths(parse_json_blob(run["stdout"]) or {}):
                    secret_hits["trivy"].add(f"{project_id}:{normalize_hit(path, root)}")
                    exposure_hits["trivy"].add(f"{project_id}:{normalize_hit(path, root)}")
            if project_id in {"jquery-npm-3.7.1", "serde-json", "preact-npm-10.26.4"}:
                nrea_sbom_row = run_sbom_nrea(args.nrea, root, WORK / f"unseen-{project_id}-nrea-sbom.json")
                sbom_rows.append({"tree": project_id, "tool": "nrea", "scope": "MEASURED", **{k: nrea_sbom_row[k] for k in ("component_count", "seconds")}, "cyclonedx_valid": nrea_sbom_row["valid"], "inventory_kind": nrea_sbom_row["inventory_kind"]})
                if tools["syft"]["installed"]:
                    syft_row = run_sbom_syft(syft, root)
                    sbom_rows.append({"tree": project_id, "tool": "syft", "scope": "MEASURED", "component_count": syft_row["component_count"], "cyclonedx_valid": syft_row["valid"], "seconds": syft_row["seconds"], "inventory_kind": syft_row["inventory_kind"]})
                if tools["trivy"]["installed"]:
                    trivy_row = run_sbom_trivy(trivy, root)
                    sbom_rows.append({"tree": project_id, "tool": "trivy", "scope": "MEASURED", "component_count": trivy_row["component_count"], "cyclonedx_valid": trivy_row["valid"], "seconds": trivy_row["seconds"], "inventory_kind": trivy_row["inventory_kind"]})
                sbom_rows.append({"tree": project_id, "tool": "bla", "scope": "OUT_OF_SCOPE", "component_count": None, "cyclonedx_valid": None, "seconds": None, "reason": "BLA does not generate CycloneDX SBOMs"})
        secret_labels = {case["path"]: case["label"] for case in secret_cases}
        # Include labeled negatives from the same trees for secret FP/TN.
        for case in exposure_cases:
            if case.get("polarity") == "negative":
                secret_labels.setdefault(case["path"], None)
        exposure_labels = {case["path"]: (case["label"] if case.get("polarity") == "positive" else None) for case in exposure_cases}
        unseen = {
            "status": "MEASURED",
            "trees": scanned_ids,
            "slices": {
                "secrets": {
                    "nrea": {"scope": "MEASURED", "seconds": round(timings["nrea"], 6), "score": score_paths(secret_labels, secret_hits["nrea"], SECRET_LABELS)},
                    "gitleaks": {"scope": "MEASURED", "seconds": round(timings["gitleaks"], 6), "score": score_paths(secret_labels, secret_hits["gitleaks"], SECRET_LABELS)},
                    "trufflehog": {"scope": "MEASURED", "seconds": round(timings["trufflehog"], 6), "score": score_paths(secret_labels, secret_hits["trufflehog"], SECRET_LABELS)},
                    "trivy": {"scope": "MEASURED", "seconds": round(timings["trivy"], 6), "score": score_paths(secret_labels, secret_hits["trivy"], SECRET_LABELS)},
                    "syft": {"scope": "OUT_OF_SCOPE", "reason": "Syft is an SBOM generator, not a secrets scanner"},
                    "bla": {"scope": "OUT_OF_SCOPE", "reason": "BLA is scored on the exposure slice, not the secrets-only slice"},
                },
                "exposure": {
                    "nrea": {"scope": "MEASURED", "seconds": round(timings["nrea"], 6), "score": score_paths(exposure_labels, exposure_hits["nrea"], None)},
                    "bla": {"scope": "MEASURED", "seconds": round(timings["bla"], 6), "score": score_paths(exposure_labels, exposure_hits["bla"], None)},
                    "trivy": {"scope": "OUT_OF_SCOPE", "reason": "Trivy is scored on secrets and SBOM; source-map/debug/source exposure is OUT_OF_SCOPE"},
                    "gitleaks": {"scope": "OUT_OF_SCOPE", "reason": "Gitleaks is a secret scanner"},
                    "trufflehog": {"scope": "OUT_OF_SCOPE", "reason": "TruffleHog is a secret scanner"},
                    "syft": {"scope": "OUT_OF_SCOPE", "reason": "Syft is an SBOM generator"},
                },
            },
            "sbom": sbom_rows,
        }

    coverage = []
    corpus_root = ROOT / "benchmarks" / "raw" / "scanner-corpus" / "projects"
    sample_ids = ["javascript-alpha", "typescript-charlie", "wasm-bravo", "godot-alpha", "native-alpha", "electron-alpha"]
    if corpus_root.is_dir():
        for project_id in sample_ids:
            target = corpus_root / project_id
            if not target.is_dir():
                continue
            nrea_out = WORK / f"coverage-{project_id}-nrea.json"
            nrea_m, nrea_rep = run_nrea_scan(args.nrea, target, nrea_out)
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
        "schema": "nrea-competitor-summary/v2",
        "generated_utc": utc_now(),
        "measurement": "MEASURED",
        "host": {"os": platform.platform(), "python": sys.version.split()[0], "cpu_count": os.cpu_count()},
        "versions": versions,
        "cli_flags": cli_flags,
        "tools": tools,
        "labeled_tree": {
            "files": len(labels),
            "positives": sum(1 for value in labels.values() if value),
            "negatives": sum(1 for value in labels.values() if value is None),
            "labels": labels,
            "note": "Author-written synthetic tree. Scores are not independent real-world accuracy.",
        },
        "results": results,
        "unseen_public": unseen,
        "coverage_sample": coverage,
        "commercial": {
            "vmprotect": {"status": "NOT_MEASURED", "reason": "NOT_MEASURED (no license): VMProtect is a commercial native protector and was not installed or executed on this VM."},
            "themida": {"status": "NOT_MEASURED", "reason": "NOT_MEASURED (no license): Themida is a commercial native protector and was not installed or executed on this VM."},
            "preemptive": {"status": "NOT_MEASURED", "reason": "NOT_MEASURED (no license): PreEmptive Dotfuscator is a commercial .NET obfuscator and was not installed or executed on this VM."},
        },
        "limitations": [
            "Labeled tree is small and author-written.",
            "BLA, Gitleaks, TruffleHog, and Trivy are different products; shared-category scores are the fair slice.",
            "Syft is OUT_OF_SCOPE for secrets and exposure. BLA is OUT_OF_SCOPE for CycloneDX SBOMs.",
            "NREA SBOM is a file inventory; Syft and Trivy SBOMs are package inventories. Component counts are not interchangeable accuracy scores.",
            "NREA native scores exclude NREA-EXT-* adapter findings.",
            "Commercial protectors were not installed.",
            "Peak RSS is wait4/rusage ru_maxrss from a tiny helper process.",
        ],
    }
    markdown = render_markdown(summary)
    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    args.json_out.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    args.md_out.write_text(markdown, encoding="utf-8")
    SIX_JSON.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    SIX_MD.write_text(markdown.replace("# Competitor comparison results", "# Fair 6-tool competitor comparison"), encoding="utf-8")
    print(json.dumps({
        "versions": versions,
        "nrea_f1": (results.get("nrea") or {}).get("category_aware", {}).get("f1"),
        "gitleaks_secrets": (results.get("gitleaks") or {}).get("secrets"),
        "trivy_secrets": (results.get("trivy") or {}).get("secrets"),
        "syft_components": (results.get("syft") or {}).get("component_count"),
        "unseen": unseen.get("status"),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
