#!/usr/bin/env python3
"""Preliminary local comparison between BLA (bla-agents) and NREA on first-party JS fixtures.

This script does NOT call an LLM and does not reproduce BLA's modeled analyzer budgets. It runs
the externally installed BLA CLI on temporary copies of two first-party synthetic fixtures, checks
functional compatibility with the fixture self-tests, and records NREA scan results on the
baseline and BLA-hardened directories. Results are stored as path-hygienic JSON under
benchmarks/raw/bla-local-comparison/ (or --out-dir).

Usage:
  python scripts/bla_local_comparison.py --bla-cli <path-to-bla-dist-cli.js> [--out-dir ...]
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NREA = ROOT / "target" / "release" / ("nrea.exe" if sys.platform == "win32" else "nrea")
if not NREA.exists():
    NREA = ROOT / "target" / "release" / ("nrea.exe" if sys.platform == "win32" else "nrea")

FIXTURES = [
    ("js-protect-demo", "js-protect-demo", "fixtures/js-protect-demo/test.js"),
    ("js-protect-demo-large", "js-protect-demo-large", "fixtures/js-protect-demo-large/test.js"),
]
INTENSITIES = ["balanced", "bankrupt"]
SEED = "20261217"


def run(cmd, timeout=120):
    proc = subprocess.run(
        [str(c) for c in cmd],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=timeout,
        encoding="utf-8",
        errors="replace",
    )
    return proc


def scan_summary(report_path: Path) -> dict:
    report = json.loads(report_path.read_text(encoding="utf-8"))
    rules = {}
    for finding in report.get("findings", []):
        rule = finding.get("rule_id", "unknown")
        rules[rule] = rules.get(rule, 0) + 1
    return {
        "findings_total": report.get("summary", {}).get("total", 0),
        "complete": bool(report.get("completeness", {}).get("complete", False)),
        "rules": dict(sorted(rules.items())),
    }


def parse_bla_reported(log: str) -> dict:
    out = {}
    for key, pattern in [
        ("rea_exposure_score", r"REA Exposure Score:\s*([^\r\n]+)"),
        ("attacker_token_burn", r"Attacker Token Burn:\s*([^\r\n]+)"),
        ("attacker_api_bill", r"Attacker API Bill:\s*([^\r\n]+)"),
    ]:
        match = re.search(pattern, log)
        if match:
            clean = re.sub(r"\x1b\[[0-9;?]*[ -/]*[@-~]", "", match.group(1)).strip()
            out[key] = clean
    return out


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bla-cli", required=True, help="Path to bla-agents dist/cli.js")
    parser.add_argument("--out-dir", default="benchmarks/raw/bla-local-comparison")
    parser.add_argument("--seed", default=SEED)
    args = parser.parse_args()

    bla_cli = Path(args.bla_cli).resolve()
    if not bla_cli.is_file():
        print(f"BLA CLI not found: {args.bla_cli}", file=sys.stderr)
        return 2
    if not NREA.is_file():
        print(f"NREA release binary not found: {NREA}", file=sys.stderr)
        return 2

    bla_version_proc = run(["node", bla_cli, "--version"])
    bla_version = (bla_version_proc.stdout or "").strip().splitlines()[-1] if bla_version_proc.stdout else ""
    nrea_version = run([NREA, "--version"]).stdout.strip().splitlines()[0]

    summary = {
        "schema_version": "1.0",
        "label": "MEASURED",
        "scope": "preliminary-artifact-comparison-no-llm",
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tools": {
            "nrea": nrea_version,
            "bla_agents": bla_version,
            "bla_cli_label": "external-bla-agents-cli",
            "seed": args.seed,
        },
        "fixtures": [],
        "limitations": [
            "No LLM reconstruction runs: model success is NOT MEASURED; BLA's modeled token/budget numbers are self-reported, not independently reproduced.",
            "Only two first-party synthetic JS fixtures and balanced/bankrupt presets were tested; not BLA's 16-target suite and not arbitrary software.",
            "NREA scan does not emulate BLA's analyzer-budget traps; external gitleaks findings on BLA output are reported by NREA's optional adapter and may reflect decoy/secret-shaped content.",
            "BLA output artifacts are temporary and are not committed; only path-hygienic summary numbers are recorded.",
        ],
        "results": [],
    }

    with tempfile.TemporaryDirectory(prefix="nrea-bla-compare-") as temp:
        temp_root = Path(temp)
        for fixture, fixture_dir, test_script in FIXTURES:
            baseline = ROOT / "fixtures" / fixture_dir / "release"
            baseline_scan_path = temp_root / f"{fixture}-baseline-scan.json"
            scan = run([NREA, "--no-config", "scan", baseline, "--json", baseline_scan_path])
            baseline_scan = scan_summary(baseline_scan_path) if baseline_scan_path.exists() else None
            entry = {
                "fixture": fixture,
                "baseline": {
                    "app_bytes": (baseline / "app.js").stat().st_size,
                    "test_exit_code": run(["node", ROOT / test_script, baseline / "app.js"]).returncode,
                    "nrea_scan_exit_code": scan.returncode,
                    "nrea_scan": baseline_scan,
                },
                "variants": [],
            }
            for intensity in INTENSITIES:
                out_dir = temp_root / f"{fixture}-{intensity}"
                bla_log = run(["node", bla_cli, "protect", baseline, "-o", out_dir, "--intensity", intensity, "--seed", args.seed])
                app = out_dir / "app.js"
                test = run(["node", ROOT / test_script, app]) if app.is_file() else None
                scan_path = temp_root / f"{fixture}-{intensity}-scan.json"
                scan = run([NREA, "--no-config", "scan", out_dir, "--json", scan_path])
                entry["variants"].append(
                    {
                        "intensity": intensity,
                        "bla_exit_code": bla_log.returncode,
                        "app_bytes": app.stat().st_size if app.is_file() else None,
                        "test_exit_code": test.returncode if test else None,
                        "test_summary": (test.stdout.strip().splitlines()[-1] if test and test.stdout.strip() else None),
                        "nrea_scan_exit_code": scan.returncode,
                        "nrea_scan": scan_summary(scan_path) if scan_path.exists() else None,
                        "bla_reported_self_reported": parse_bla_reported(bla_log.stdout or ""),
                    }
                )
            summary["fixtures"].append(entry)

    out_dir = ROOT / args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "summary.json"
    out_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {out_path.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
