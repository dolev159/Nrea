#!/usr/bin/env python3
"""Run the real nrea scanner across the generated corpus and score labels.

Separates labeled ground truth from unlabeled observations, and unique
findings from raw finding counts. Unsupported cases are never scored as
successful protection.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import platform
import statistics
import subprocess
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "benchmarks"))
from measure_cmd import run_measured  # noqa: E402

DEFAULT_CORPUS = ROOT / "benchmarks" / "raw" / "scanner-corpus"
DEFAULT_JSON = ROOT / "benchmarks" / "results" / "scanner-corpus-summary.json"
DEFAULT_MD = ROOT / "benchmarks" / "results" / "scanner-corpus-summary.md"
POLICY = Path(__file__).resolve().parent / "scan-limits.policy.json"
WILSON_Z = 1.959963984540054

OUT_OF_SCOPE_RULES = {
    "NREA-INT-001",
    "NREA-ARCH-001",
    "NREA-NATIVE-006",
    "NREA-NATIVE-007",
}

RULE_CATEGORY = {
    "NREA-SRC-001": "source-exposure",
    "NREA-PCK-001": "archive-source",
    "NREA-JAR-001": "archive-source",
    "NREA-MAP-001": "source-map",
    "NREA-MAP-002": "source-map",
    "NREA-DBG-001": "debug-symbols",
    "NREA-NATIVE-001": "debug-symbols",
    "NREA-NATIVE-002": "debug-symbols",
    "NREA-NATIVE-003": "debug-symbols",
    "NREA-NATIVE-004": "debug-symbols",
    "NREA-NATIVE-005": "debug-symbols",
    "NREA-CFG-001": "dev-config",
    "NREA-JAR-003": "dev-config",
    "NREA-SEC-001": "private-key",
    "NREA-SEC-002": "hardcoded-secret",
    "NREA-SEC-003": "hardcoded-secret",
    "NREA-SEC-004": "hardcoded-secret",
    "NREA-SEC-005": "hardcoded-secret",
    "NREA-PCK-004": "hardcoded-secret",
    "NREA-DOC-001": "internal-doc",
    "NREA-PCK-003": "internal-doc",
    "NREA-JAR-004": "internal-doc",
    "NREA-WASM-001": "wasm-metadata",
    "NREA-WASM-002": "wasm-metadata",
    "NREA-WASM-003": "wasm-metadata",
    "NREA-DBG-002": "debug-posture",
    "NREA-JAR-002": "debug-symbols",
    "NREA-JAR-005": "debug-symbols",
    "NREA-PCK-002": "dev-config",
}

COMPATIBLE = {
    "source-exposure": {"source-exposure", "archive-source"},
    "archive-source": {"archive-source", "source-exposure"},
    "source-map": {"source-map"},
    "debug-symbols": {"debug-symbols"},
    "dev-config": {"dev-config"},
    "private-key": {"private-key"},
    "hardcoded-secret": {"hardcoded-secret"},
    "internal-doc": {"internal-doc"},
    "wasm-metadata": {"wasm-metadata"},
    "debug-posture": {"debug-posture"},
    "clean-release-file": set(),
    "unsupported-format": set(),
}


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def wilson(successes: int, n: int) -> dict:
    if n <= 0:
        return {"successes": successes, "n": n, "rate": None, "low": None, "high": None}
    phat = successes / n
    z2 = WILSON_Z * WILSON_Z
    denom = 1.0 + z2 / n
    centre = phat + z2 / (2.0 * n)
    margin = WILSON_Z * math.sqrt((phat * (1.0 - phat) + z2 / (4.0 * n)) / n)
    return {
        "successes": successes,
        "n": n,
        "rate": round(phat, 6),
        "low": round(max(0.0, (centre - margin) / denom), 6),
        "high": round(min(1.0, (centre + margin) / denom), 6),
        "method": "wilson-score",
        "confidence": 0.95,
    }


def run_scan(nrea: Path, target: Path, json_out: Path) -> dict:
    cmd = [
        str(nrea),
        "--no-config",
        "scan",
        str(target),
        "--policy",
        str(POLICY),
        "--json",
        str(json_out),
    ]
    measured = run_measured(cmd)
    report = json.loads(json_out.read_text(encoding="utf-8")) if json_out.is_file() else {}
    return {
        "cmd": cmd,
        "exit": measured["exit"],
        "seconds": measured["seconds"],
        "peak_rss_kb": measured["peak_rss_kb"],
        "stdout": measured["stdout"],
        "stderr": measured["stderr"],
        "report": report,
    }


def finding_category(finding: dict) -> str | None:
    rule = finding.get("rule_id", "")
    path = str(finding.get("path", "")).replace("\\", "/")
    if rule in OUT_OF_SCOPE_RULES:
        return None
    if rule == "NREA-PCK-002":
        lower = path.lower()
        if lower.endswith(".map") or lower.endswith(".pdb") or ".debug" in lower:
            return "debug-symbols" if not lower.endswith(".map") else "source-map"
        return "dev-config"
    if rule == "NREA-JAR-005":
        return "source-map" if path.lower().endswith(".map") else "debug-symbols"
    return RULE_CATEGORY.get(rule)


def path_matches(finding_path: str, case_path: str) -> bool:
    finding_path = finding_path.replace("\\", "/")
    case_path = case_path.replace("\\", "/")
    return finding_path == case_path or finding_path.startswith(case_path + "!")


def score_project(cases: list[dict], report: dict) -> dict:
    findings = report.get("findings") or []
    raw_count = len(findings)
    unique = {(item.get("rule_id"), item.get("path")) for item in findings}
    labeled_paths = {case["path"] for case in cases}
    unlabeled = []
    out_of_scope = []
    scored_findings = []
    for finding in findings:
        rule = finding.get("rule_id")
        path = str(finding.get("path", ""))
        if rule in OUT_OF_SCOPE_RULES:
            out_of_scope.append({"rule_id": rule, "path": path})
            continue
        scored_findings.append(finding)
        if not any(path_matches(path, labeled) or path_matches(labeled, path) for labeled in labeled_paths):
            unlabeled.append({"rule_id": rule, "path": path, "category": finding_category(finding)})

    details = []
    tp = fp = fn = tn = 0
    unsupported = []
    by_category = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "unsupported": 0})
    for case in cases:
        if case["label"] == "unsupported":
            unsupported.append(case)
            by_category[case["category"]]["unsupported"] += 1
            details.append({**case, "verdict": "UNSUPPORTED", "matched": []})
            continue
        matched = []
        for finding in scored_findings:
            if not path_matches(str(finding.get("path", "")), case["path"]):
                continue
            category = finding_category(finding)
            if category is None:
                continue
            if case["label"] == "positive" and category in COMPATIBLE.get(case["category"], {case["category"]}):
                matched.append({"rule_id": finding.get("rule_id"), "path": finding.get("path"), "category": category})
            elif case["label"] == "negative":
                matched.append({"rule_id": finding.get("rule_id"), "path": finding.get("path"), "category": category})
        if case["label"] == "positive":
            verdict = "tp" if matched else "fn"
        else:
            verdict = "fp" if matched else "tn"
        if verdict == "tp":
            tp += 1
        elif verdict == "fp":
            fp += 1
        elif verdict == "fn":
            fn += 1
        else:
            tn += 1
        by_category[case["category"]][verdict] += 1
        details.append({**case, "verdict": verdict, "matched": matched})

    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "raw_findings": raw_count,
        "unique_findings": len(unique),
        "duplicate_findings": raw_count - len(unique),
        "unlabeled_observations": unlabeled,
        "out_of_scope_findings": out_of_scope,
        "unsupported_cases": unsupported,
        "by_category": {key: dict(value) for key, value in by_category.items()},
        "details": details,
        "complete": bool((report.get("completeness") or {}).get("complete")),
        "skipped": (report.get("completeness") or {}).get("skipped") or [],
        "notes": (report.get("completeness") or {}).get("notes") or [],
        "files_scanned": report.get("files_scanned"),
        "total_bytes": report.get("total_bytes"),
        "findings_by_rule": dict(Counter(item.get("rule_id") for item in findings)),
    }


def metrics(tp: int, fp: int, fn: int, tn: int) -> dict:
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    f1 = None
    if precision is not None and recall is not None and (precision + recall):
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
        "precision_wilson": wilson(tp, tp + fp),
        "recall_wilson": wilson(tp, tp + fn),
    }


def public_corpus_notes(nrea: Path, work: Path) -> dict:
    """Document previously investigated public trees when they can be fetched."""
    notes = {
        "mdn_webassembly_v13": {
            "status": "DOCUMENTED",
            "measurement": "See synthetic bin/legacy-v13.wasm cases in this corpus.",
            "prior_investigation": "docs/competitor-comparison-v2.md and docs/INDEPENDENT-VALIDATION.md",
            "issue": "NREA accepts only core WebAssembly v1. MDN other-examples/simple.wasm is version 13 (00 61 73 6d 0d 00 00 00). The scanner now classifies a readable non-v1 header as unsupported without marking the rest of the scan incomplete; truncated modules still fail closed.",
        },
        "phaser_3_80_1": {
            "status": "DOCUMENTED",
            "prior_investigation": "docs/competitor-comparison-v2.md",
            "issue": "Default max_file_read_bytes of 1 MiB skipped 28 Phaser files. Raising the limit to 64 MiB completed the scan with 2085 findings, mostly NREA-SRC-001 on shipped source. Finding counts are not precision/recall.",
        },
    }
    public_dir = work / "public"
    public_dir.mkdir(parents=True, exist_ok=True)
    # Re-measure the synthetic stand-ins already generated; public downloads are optional.
    return notes


def render_markdown(summary: dict) -> str:
    m = summary["metrics"]
    lines = [
        "# Scanner corpus results",
        "",
        f"Generated: `{summary['generated_utc']}`  ",
        f"Scanner: `{summary['nrea_version']}`  ",
        f"Measurement: **{summary['measurement']}**",
        "",
        "This corpus is first-party and synthetic. Scores are regression evidence, not independent real-world accuracy.",
        "",
        "## Corpus",
        "",
        f"- Projects: {summary['corpus']['project_count']}",
        f"- Technology categories: {summary['corpus']['category_count']}",
        f"- Labeled cases: {summary['corpus']['labeled_cases']}",
        f"- Positive / negative / unsupported: {summary['corpus']['positive_cases']} / {summary['corpus']['negative_cases']} / {summary['corpus']['unsupported_cases']}",
        "",
        "## Headline metrics (labeled cases only)",
        "",
        f"- TP {m['tp']} / FP {m['fp']} / FN {m['fn']} / TN {m['tn']}",
        f"- Precision {m['precision']} (Wilson 95% {m['precision_wilson']['low']}–{m['precision_wilson']['high']})",
        f"- Recall {m['recall']} (Wilson 95% {m['recall_wilson']['low']}–{m['recall_wilson']['high']})",
        f"- F1 {m['f1']}",
        f"- FPR {m['fpr']} / FNR {m['fnr']}",
        "",
        "## Scan accounting",
        "",
        f"- Complete scans: {summary['scan']['complete_projects']} / {summary['scan']['projects']}",
        f"- Incomplete scans: {summary['scan']['incomplete_projects']}",
        f"- Raw findings: {summary['scan']['raw_findings']}",
        f"- Unique findings: {summary['scan']['unique_findings']}",
        f"- Duplicate findings: {summary['scan']['duplicate_findings']}",
        f"- Unlabeled observations: {summary['scan']['unlabeled_observations']}",
        f"- Unsupported files recorded: {summary['scan']['unsupported_files']}",
        f"- Wall time: {summary['scan']['seconds']} s",
        f"- Peak RSS: {summary['scan']['peak_rss_kb']} KiB",
        f"- Throughput: {summary['scan']['files_per_sec']} files/s, {summary['scan']['mib_per_sec']} MiB/s",
        "",
        "## Unsupported formats",
        "",
    ]
    for item in summary["unsupported"]:
        lines.append(f"- `{item['project_id']}` `{item['path']}`: {item['rationale']}")
    lines.extend(
        [
            "",
            "## Previously investigated public cases",
            "",
            f"- MDN WebAssembly v13: {summary['public_notes']['mdn_webassembly_v13']['issue']}",
            f"- Phaser 3.80.1: {summary['public_notes']['phaser_3_80_1']['issue']}",
            "",
            "## Reproduce",
            "",
            "```sh",
            "cargo build --release --locked --bin nrea",
            "python3 benchmarks/scanner-corpus/generate.py",
            "python3 benchmarks/scanner-corpus/run.py --nrea ./target/release/nrea",
            "```",
            "",
        ]
    )
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nrea", type=Path, default=ROOT / "target" / "release" / "nrea")
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    parser.add_argument("--json-out", type=Path, default=DEFAULT_JSON)
    parser.add_argument("--md-out", type=Path, default=DEFAULT_MD)
    parser.add_argument("--generate", action="store_true")
    args = parser.parse_args()
    if args.generate or not (args.corpus / "labels.json").is_file():
        subprocess.run(
            [sys.executable, str(Path(__file__).resolve().parent / "generate.py"), "--out", str(args.corpus)],
            check=True,
        )
    if not args.nrea.is_file():
        raise SystemExit(f"nrea binary not found: {args.nrea}")

    manifest = json.loads((args.corpus / "manifest.json").read_text(encoding="utf-8"))
    labels = json.loads((args.corpus / "labels.json").read_text(encoding="utf-8"))
    cases_by_project = defaultdict(list)
    for case in labels["cases"]:
        cases_by_project[case["project_id"]].append(case)

    version = subprocess.run([str(args.nrea), "--version"], capture_output=True, text=True, check=False)
    raw_dir = args.corpus / "scans"
    raw_dir.mkdir(parents=True, exist_ok=True)

    totals = Counter()
    scan_seconds = 0.0
    peak_rss = 0
    files_scanned = 0
    total_bytes = 0
    complete_projects = 0
    incomplete = []
    raw_findings = 0
    unique_findings = 0
    unlabeled = 0
    unsupported_files = []
    findings_by_rule = Counter()
    project_rows = []
    fn_examples = []
    fp_examples = []
    category_totals = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "unsupported": 0})

    wall_start = time.perf_counter()
    for project in manifest["projects"]:
        project_id = project["project_id"]
        target = args.corpus / "projects" / project_id
        result = run_scan(args.nrea, target, raw_dir / f"{project_id}.json")
        scored = score_project(cases_by_project[project_id], result["report"])
        scan_seconds += result["seconds"]
        peak_rss = max(peak_rss, result["peak_rss_kb"])
        files_scanned += int(scored["files_scanned"] or 0)
        total_bytes += int(scored["total_bytes"] or 0)
        raw_findings += scored["raw_findings"]
        unique_findings += scored["unique_findings"]
        unlabeled += len(scored["unlabeled_observations"])
        findings_by_rule.update(scored["findings_by_rule"])
        if scored["complete"]:
            complete_projects += 1
        else:
            incomplete.append(
                {
                    "project_id": project_id,
                    "skipped": scored["skipped"],
                    "notes": scored["notes"],
                }
            )
        for case in scored["unsupported_cases"]:
            unsupported_files.append(case)
        for key in ("tp", "fp", "fn", "tn"):
            totals[key] += scored[key]
        for category, counts in scored["by_category"].items():
            for field, value in counts.items():
                category_totals[category][field] += value
        for detail in scored["details"]:
            if detail["verdict"] == "fn":
                fn_examples.append(
                    {
                        "case_id": detail["case_id"],
                        "category": detail["category"],
                        "rationale": detail["rationale"],
                    }
                )
            if detail["verdict"] == "fp":
                fp_examples.append(
                    {
                        "case_id": detail["case_id"],
                        "matched": detail["matched"],
                        "rationale": detail["rationale"],
                    }
                )
        project_rows.append(
            {
                "project_id": project_id,
                "category": project["category"],
                "profile": project["profile"],
                "complete": scored["complete"],
                "seconds": round(result["seconds"], 6),
                "peak_rss_kb": result["peak_rss_kb"],
                "files_scanned": scored["files_scanned"],
                "raw_findings": scored["raw_findings"],
                "unique_findings": scored["unique_findings"],
                "tp": scored["tp"],
                "fp": scored["fp"],
                "fn": scored["fn"],
                "tn": scored["tn"],
                "exit": result["exit"],
            }
        )
    wall = time.perf_counter() - wall_start
    scored_metrics = metrics(totals["tp"], totals["fp"], totals["fn"], totals["tn"])
    summary = {
        "schema": "nrea-scanner-corpus-summary/v1",
        "generated_utc": utc_now(),
        "measurement": "MEASURED",
        "nrea": str(args.nrea),
        "nrea_version": (version.stdout or version.stderr).strip(),
        "git_head": subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip(),
        "host": {
            "os": platform.platform(),
            "python": sys.version.split()[0],
            "cpu_count": os.cpu_count(),
        },
        "corpus": {
            "project_count": manifest["project_count"],
            "category_count": manifest["category_count"],
            "labeled_cases": manifest["labeled_cases"],
            "positive_cases": manifest["positive_cases"],
            "negative_cases": manifest["negative_cases"],
            "unsupported_cases": manifest["unsupported_cases"],
            "seed": manifest["seed"],
            "labeling_policy": "benchmarks/scanner-corpus/labeling-policy.md",
        },
        "metrics": scored_metrics,
        "metrics_by_category": {key: dict(value) for key, value in sorted(category_totals.items())},
        "scan": {
            "projects": manifest["project_count"],
            "complete_projects": complete_projects,
            "incomplete_projects": len(incomplete),
            "incomplete": incomplete,
            "raw_findings": raw_findings,
            "unique_findings": unique_findings,
            "duplicate_findings": raw_findings - unique_findings,
            "unlabeled_observations": unlabeled,
            "unsupported_files": len(unsupported_files),
            "findings_by_rule": dict(findings_by_rule),
            "seconds": round(scan_seconds, 6),
            "wall_seconds": round(wall, 6),
            "peak_rss_kb": peak_rss,
            "files_scanned": files_scanned,
            "total_bytes": total_bytes,
            "files_per_sec": round(files_scanned / scan_seconds, 3) if scan_seconds else None,
            "mib_per_sec": round((total_bytes / 1048576) / scan_seconds, 3) if scan_seconds else None,
        },
        "false_negative_examples": fn_examples,
        "false_positive_examples": fp_examples,
        "unsupported": unsupported_files,
        "projects": project_rows,
        "public_notes": public_corpus_notes(args.nrea, args.corpus),
        "limitations": manifest["limitations"]
        + [
            "Labels follow the independent policy in labeling-policy.md. Default NREA source rules now flag readable JavaScript and Godot .gd files, excluding *.min.js runtime bundles.",
            "NREA-INT-001, NREA-ARCH-001, and native export advisories are excluded from precision/recall.",
            "Unsupported cases are excluded from TP/FP/FN/TN and are never treated as clean.",
            "Peak RSS is wait4/rusage ru_maxrss from a tiny helper process, because wait4 from the Python parent can inherit the parent high-water mark.",
        ],
        "reproduce": [
            "cargo build --release --locked --bin nrea",
            "python3 benchmarks/scanner-corpus/generate.py",
            "python3 benchmarks/scanner-corpus/run.py --nrea ./target/release/nrea",
        ],
    }
    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    args.json_out.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    args.md_out.write_text(render_markdown(summary), encoding="utf-8")
    print(
        f"MEASURED scanner corpus: P={scored_metrics['precision']} R={scored_metrics['recall']} "
        f"F1={scored_metrics['f1']} TP={scored_metrics['tp']} FP={scored_metrics['fp']} "
        f"FN={scored_metrics['fn']} TN={scored_metrics['tn']} "
        f"complete={complete_projects}/{manifest['project_count']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
