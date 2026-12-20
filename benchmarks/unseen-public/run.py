#!/usr/bin/env python3
"""Score native NREA against frozen unseen-public labels.

Requires inspect.py to have frozen labels.json before this script runs.
Trees are re-cloned or re-extracted from the pinned manifest. Raw scan JSON
stays in the work directory and is not committed.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "benchmarks"))
sys.path.insert(0, str(HERE))
from measure_cmd import run_measured  # noqa: E402
from inspect import clone_pinned, fetch_npm  # noqa: E402

MANIFEST = HERE / "manifest.json"
LABELS = HERE / "labels.json"
POLICY = HERE / "scan-limits.policy.json"
DEFAULT_WORK = Path("/tmp/nrea-unseen-public")
JSON_OUT = HERE / "results" / "unseen-public-results.json"
MD_OUT = HERE / "results" / "unseen-public-summary.md"

OUT_OF_SCOPE_RULES = {"NREA-INT-001", "NREA-ARCH-001", "NREA-NATIVE-006", "NREA-NATIVE-007"}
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
    "NREA-WASM-001": "wasm-metadata",
    "NREA-WASM-002": "wasm-metadata",
    "NREA-WASM-003": "wasm-metadata",
    "NREA-DBG-002": "debug-posture",
    "NREA-JAR-002": "debug-symbols",
    "NREA-JAR-005": "debug-symbols",
    "NREA-PCK-002": "dev-config",
    "NREA-EXT-GITLEAKS": "hardcoded-secret",
}
COMPATIBLE = {
    "source-exposure": {"source-exposure", "archive-source"},
    "archive-source": {"archive-source", "source-exposure"},
    "source-map": {"source-map"},
    "inline-source-map": {"source-map"},
    "debug-symbols": {"debug-symbols"},
    "dev-config": {"dev-config"},
    "private-key": {"private-key"},
    "dotenv-secret": {"hardcoded-secret", "dev-config", "private-key"},
    "hardcoded-secret": {"hardcoded-secret", "private-key"},
    "internal-doc": {"internal-doc"},
    "wasm-metadata": {"wasm-metadata"},
    "debug-posture": {"debug-posture"},
}


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def metrics(tp: int, fp: int, fn: int, tn: int) -> dict:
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
        "fpr": None if (fp + tn) == 0 else round(fp / (fp + tn), 6),
        "fnr": None if (fn + tp) == 0 else round(fn / (fn + tp), 6),
    }


def native_findings(report: dict) -> list[dict]:
    rows = []
    for finding in report.get("findings") or []:
        rule = str(finding.get("rule_id") or "")
        if rule in OUT_OF_SCOPE_RULES or rule.startswith("NREA-EXT-"):
            continue
        rows.append(finding)
    return rows


def score_project(cases: list[dict], report: dict) -> dict:
    by_path: dict[str, set[str]] = defaultdict(set)
    unlabeled = []
    labeled_paths = {case["path"] for case in cases}
    for finding in native_findings(report):
        path = str(finding.get("path") or "")
        category = RULE_CATEGORY.get(str(finding.get("rule_id") or ""), str(finding.get("category") or "unknown"))
        by_path[path].add(category)
        if path not in labeled_paths and path != ".":
            unlabeled.append({"path": path, "rule_id": finding.get("rule_id"), "category": category})
    tp = fp = fn = tn = 0
    details = []
    by_category = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0, "tn": 0})
    failure_modes = []
    for case in cases:
        if case["polarity"] == "unsupported":
            details.append({**case, "verdict": "unsupported"})
            continue
        cats = by_path.get(case["path"], set())
        if case["polarity"] == "positive":
            allowed = COMPATIBLE.get(case["label"], {case["label"]})
            hit = bool(cats & allowed)
            verdict = "tp" if hit else "fn"
            if hit:
                tp += 1
                by_category[case["label"]]["tp"] += 1
            else:
                fn += 1
                by_category[case["label"]]["fn"] += 1
                failure_modes.append(
                    {
                        "path": case["path"],
                        "label": case["label"],
                        "observed_categories": sorted(cats),
                        "mode": "false-negative",
                    }
                )
        else:
            verdict = "fp" if cats else "tn"
            if cats:
                fp += 1
                by_category["negative"]["fp"] += 1
                failure_modes.append(
                    {
                        "path": case["path"],
                        "label": None,
                        "observed_categories": sorted(cats),
                        "mode": "false-positive",
                    }
                )
            else:
                tn += 1
                by_category["negative"]["tn"] += 1
        details.append({"path": case["path"], "label": case["label"], "polarity": case["polarity"], "observed": sorted(cats), "verdict": verdict})
    scored = metrics(tp, fp, fn, tn)
    scored["details"] = details
    scored["by_category"] = {key: dict(value) for key, value in sorted(by_category.items())}
    scored["unlabeled_observations"] = unlabeled[:50]
    scored["unlabeled_observation_count"] = len(unlabeled)
    scored["failure_modes"] = failure_modes
    return scored


def render_markdown(summary: dict) -> str:
    metrics_row = summary["metrics"]
    lines = [
        "# Unseen public licensed dataset results",
        "",
        f"Generated: `{summary['generated_utc']}`  ",
        f"NREA: `{summary['nrea_version']}`  ",
        f"Measurement: **{summary['measurement']}**",
        "",
        "Labels were frozen by independent file inspection before NREA ran.",
        "Native NREA scoring keeps built-in secret rules enabled and ignores",
        "`NREA-EXT-*` adapter hits. Scores are labeled-case metrics on public",
        "unseen trees, not a claim of production detection rates.",
        "",
        "## Aggregate labeled-case scores",
        "",
        f"- Cases: {summary['labeled_cases']} (positive {summary['positive_cases']}, negative {summary['negative_cases']}, unsupported {summary['unsupported_cases']})",
        f"- TP {metrics_row['tp']} / FP {metrics_row['fp']} / FN {metrics_row['fn']} / TN {metrics_row['tn']}",
        f"- Precision {metrics_row['precision']} / Recall {metrics_row['recall']} / F1 {metrics_row['f1']}",
        f"- Scan wall time: {summary['scan_seconds']} s",
        f"- Complete scans: {summary['complete_scans']} / {summary['scanned_projects']}",
        "",
        "## Per-project scores",
        "",
        "| Project | License | SHA / artifact | TP | FP | FN | TN | F1 | Complete | Seconds | Findings |",
        "|---|---|---|---:|---:|---:|---:|---:|---|---:|---:|",
    ]
    for row in summary["projects"]:
        pin = row.get("commit_sha") or row.get("sha256") or ""
        score = row["score"]
        lines.append(
            f"| `{row['id']}` | {row.get('license')} | `{str(pin)[:12]}` | {score['tp']} | {score['fp']} | {score['fn']} | {score['tn']} | {score['f1']} | {row.get('complete')} | {row.get('seconds')} | {row.get('finding_count')} |"
        )
    lines.extend(["", "## Failure modes", ""])
    modes = summary.get("failure_modes") or []
    if not modes:
        lines.append("No labeled false positives or false negatives.")
    else:
        lines.append("| Project | Path | Label | Mode | Observed |")
        lines.append("|---|---|---|---|---|")
        for row in modes[:80]:
            lines.append(
                f"| `{row['project_id']}` | `{row['path']}` | {row.get('label')} | {row['mode']} | {', '.join(row.get('observed_categories') or []) or 'none'} |"
            )
        if len(modes) > 80:
            lines.append(f"| … | {len(modes) - 80} additional failure-mode rows in JSON | | | |")
    lines.extend(
        [
            "",
            "## Reproduce",
            "",
            "```sh",
            "cargo build --release --locked --bin nrea",
            "python3 benchmarks/unseen-public/pin.py",
            "python3 benchmarks/unseen-public/inspect.py",
            "python3 benchmarks/unseen-public/run.py --nrea ./target/release/nrea",
            "python3 tools/secret_scan.py --worktree",
            "```",
            "",
        ]
    )
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nrea", type=Path, default=ROOT / "target" / "release" / "nrea")
    parser.add_argument("--work", type=Path, default=DEFAULT_WORK)
    parser.add_argument("--json-out", type=Path, default=JSON_OUT)
    parser.add_argument("--md-out", type=Path, default=MD_OUT)
    args = parser.parse_args()
    labels_doc = json.loads(LABELS.read_text(encoding="utf-8"))
    if not labels_doc.get("labeled_before_nrea") or labels_doc.get("nrea_invoked"):
        raise SystemExit("labels.json is not a pre-scan freeze")
    if not args.nrea.is_file():
        raise SystemExit(f"missing nrea binary: {args.nrea}")
    version_proc = __import__("subprocess").run([str(args.nrea), "--version"], capture_output=True, text=True, check=False)
    nrea_version = (version_proc.stdout or version_proc.stderr).strip().splitlines()[0]
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    cases_by_project: dict[str, list[dict]] = defaultdict(list)
    for case in labels_doc["cases"]:
        cases_by_project[case["project_id"]].append(case)

    trees = args.work / "trees"
    trees.mkdir(parents=True, exist_ok=True)
    scans = args.work / "scans"
    scans.mkdir(parents=True, exist_ok=True)
    cache = args.work / "npm-cache"
    projects_out = []
    totals = Counter()
    failure_modes = []
    scan_seconds = 0.0
    complete_scans = 0
    scanned = 0

    work_items = [("git", row) for row in manifest.get("projects") or []] + [
        ("npm", row) for row in manifest.get("release_artifacts") or []
    ]
    for kind, item in work_items:
        dest = trees / item["id"]
        if kind == "git":
            if not dest.is_dir():
                cloned = clone_pinned(item, dest)
                if not cloned.get("ok"):
                    projects_out.append({"id": item["id"], "status": "CLONE_FAILED", "clone": cloned})
                    continue
            scan_root = dest
        else:
            fetched = fetch_npm(item, dest, cache)
            if not fetched.get("ok"):
                projects_out.append({"id": item["id"], "status": "FETCH_FAILED", "fetch": fetched})
                continue
            scan_root = Path(fetched["scan_root"])
        json_path = scans / f"{item['id']}.json"
        measured = run_measured(
            [str(args.nrea), "--no-config", "scan", str(scan_root), "--policy", str(POLICY), "--json", str(json_path)],
            timeout=300,
            stdin_devnull=True,
        )
        report = json.loads(json_path.read_text(encoding="utf-8")) if json_path.is_file() else {}
        score = score_project(cases_by_project.get(item["id"], []), report)
        complete = bool((report.get("completeness") or {}).get("complete"))
        if complete:
            complete_scans += 1
        scanned += 1
        scan_seconds += measured["seconds"]
        for key in ("tp", "fp", "fn", "tn"):
            totals[key] += score[key]
        for mode in score["failure_modes"]:
            failure_modes.append({"project_id": item["id"], **mode})
        projects_out.append(
            {
                "id": item["id"],
                "kind": kind,
                "license": item.get("license"),
                "commit_sha": item.get("commit_sha"),
                "sha256": item.get("sha256"),
                "category": item.get("category"),
                "status": measured["status"],
                "exit": measured["exit"],
                "seconds": round(measured["seconds"], 6),
                "peak_rss_kb": measured["peak_rss_kb"],
                "complete": complete,
                "finding_count": len(report.get("findings") or []),
                "native_finding_count": len(native_findings(report)),
                "score": {k: score[k] for k in ("tp", "fp", "fn", "tn", "precision", "recall", "f1", "fpr", "fnr", "by_category", "unlabeled_observation_count")},
            }
        )
        print(f"{item['id']}: TP {score['tp']} FP {score['fp']} FN {score['fn']} TN {score['tn']} F1 {score['f1']} {measured['seconds']:.3f}s", flush=True)

    aggregate = metrics(totals["tp"], totals["fp"], totals["fn"], totals["tn"])
    summary = {
        "schema": "nrea-unseen-public-results/v1",
        "generated_utc": utc_now(),
        "measurement": "MEASURED",
        "nrea_version": nrea_version,
        "nrea_cli": [str(args.nrea), "--no-config", "scan", "<tree>", "--policy", "benchmarks/unseen-public/scan-limits.policy.json", "--json", "<out>"],
        "host": {"os": platform.platform(), "python": sys.version.split()[0], "cpu_count": os.cpu_count()},
        "labeled_cases": labels_doc["case_count"],
        "positive_cases": labels_doc["positive_cases"],
        "negative_cases": labels_doc["negative_cases"],
        "unsupported_cases": labels_doc["unsupported_cases"],
        "metrics": aggregate,
        "scan_seconds": round(scan_seconds, 6),
        "complete_scans": complete_scans,
        "scanned_projects": scanned,
        "projects": projects_out,
        "failure_modes": failure_modes,
        "limitations": [
            "Public source checkouts are not packaged binary releases.",
            "Source-exposure positives on source trees are expected and dominate recall.",
            "High-signal artifacts are labeled exhaustively; source and negative files are deterministically sampled.",
            "Native NREA scores exclude NREA-EXT-* adapter findings.",
            "Third-party source trees are not committed.",
            "Two esbuild test files contain the substring sourceMappingURL=data: as test text rather than as a shipped inline map; they remain labeled from the pre-scan freeze and are reported as failure-mode notes.",
        ],
    }
    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    args.json_out.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    args.md_out.write_text(render_markdown(summary), encoding="utf-8")
    print(json.dumps({"metrics": aggregate, "scan_seconds": summary["scan_seconds"], "complete": f"{complete_scans}/{scanned}"}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
