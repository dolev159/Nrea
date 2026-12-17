#!/usr/bin/env python3
"""Prepare (and optionally execute, with explicit spend confirmation) a fair BLA-vs-baseline LLM comparison.

Default mode is plan-only: it writes a deterministic plan JSON and prints the exact commands without
calling any model or spending money. Execution requires both --execute and --confirm-spend, plus the
provider API key in the environment (handled by scripts/run-ai-benchmark.py). Only first-party
synthetic fixtures are used. BLA is an external tool installed by the operator; no BLA output is
committed, only NREA's own sanitized JSON results under --out-dir.

Usage:
  python scripts/bla_llm_comparison.py --bla-cli <path> --plan-only
  python scripts/bla_llm_comparison.py --bla-cli <path> --execute --confirm-spend \
      --provider fireworks --model auto --max-tokens 16384 --runs 3
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NREA = ROOT / "target" / "release" / ("nrea.exe" if sys.platform == "win32" else "nrea")
PYTHON = sys.executable

FIXTURES = {
    "js-protect-demo": {
        "release": ROOT / "fixtures" / "js-protect-demo" / "release",
        "test": ROOT / "fixtures" / "js-protect-demo" / "test.js",
        "tasks": ROOT / "benchmarks" / "tasks" / "js-protect-demo.json",
    },
    "js-protect-demo-large": {
        "release": ROOT / "fixtures" / "js-protect-demo-large" / "release",
        "test": ROOT / "fixtures" / "js-protect-demo-large" / "test.js",
        "tasks": ROOT / "benchmarks" / "tasks" / "js-protect-demo-large.json",
    },
}
INTENSITIES = ["balanced", "bankrupt"]
SEED = "20261217"


def rel(path: Path) -> str:
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return path.name


def run(cmd, timeout=180):
    return subprocess.run(
        [str(c) for c in cmd],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=timeout,
        encoding="utf-8",
        errors="replace",
    )


def build_plan(args) -> dict:
    out_dir = ROOT / args.out_dir
    plan = {
        "schema_version": "1.0",
        "kind": "nrea-bla-llm-comparison-plan",
        "label": "NOT MEASURED (plan only)" if not args.execute else "MEASURED (execution requested)",
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "spend_confirmed": bool(args.execute and args.confirm_spend),
        "provider": args.provider,
        "model": args.model,
        "max_tokens": args.max_tokens,
        "runs": args.runs,
        "seed": SEED,
        "fixtures": {},
        "notes": [
            "No LLM calls are made in plan-only mode; no API key is read or printed.",
            "Execution requires --execute --confirm-spend and explicit owner spend approval; provider cost is recorded by run-ai-benchmark.py.",
            "Only first-party synthetic fixtures are used; BLA outputs are temporary and not committed.",
            "Baseline and BLA-hardened variants use identical task suites, model, budget and run count; functional tests must pass before any model call.",
        ],
    }
    for fixture in args.fixtures:
        meta = FIXTURES[fixture]
        entry = {"tasks": rel(meta["tasks"]), "baseline": rel(meta["release"]), "variants": {}}
        for intensity in args.intensities:
            out_prefix = f"{fixture}-{intensity}"
            entry["variants"][intensity] = {
                "prepare_command": [
                    "node",
                    args.bla_cli_label,
                    "protect",
                    rel(meta["release"]),
                    "-o",
                    f"<TEMP>/{out_prefix}",
                    "--intensity",
                    intensity,
                    "--seed",
                    SEED,
                ],
                "functional_test": ["node", rel(meta["test"]), f"<TEMP>/{out_prefix}/app.js"],
                "baseline_llm_out": f"{args.out_dir}/{fixture}-baseline-llm.json",
                "bla_llm_out": f"{args.out_dir}/{out_prefix}-llm.json",
                "run_commands": [
                    [
                        "python",
                        "scripts/run-ai-benchmark.py",
                        "--provider",
                        args.provider,
                        "--model",
                        args.model,
                        "--release",
                        rel(meta["release"]),
                        "--tasks",
                        rel(meta["tasks"]),
                        "--max-tokens",
                        str(args.max_tokens),
                        "--confirm-spend",
                        "--out",
                        f"{args.out_dir}/{fixture}-baseline-llm.json",
                    ],
                    [
                        "python",
                        "scripts/run-ai-benchmark.py",
                        "--provider",
                        args.provider,
                        "--model",
                        args.model,
                        "--release",
                        f"<TEMP>/{out_prefix}",
                        "--tasks",
                        rel(meta["tasks"]),
                        "--max-tokens",
                        str(args.max_tokens),
                        "--confirm-spend",
                        "--out",
                        f"{args.out_dir}/{out_prefix}-llm.json",
                    ],
                ],
            }
        plan["fixtures"] = plan.get("fixtures", {})
        plan["fixtures"][fixture] = entry
    return plan


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bla-cli", required=True, help="Path to external bla-agents dist/cli.js")
    parser.add_argument("--bla-cli-label", default="external-bla-agents-cli")
    parser.add_argument("--out-dir", default="benchmarks/raw/bla-llm-comparison")
    parser.add_argument("--fixtures", nargs="+", default=list(FIXTURES), choices=list(FIXTURES))
    parser.add_argument("--intensities", nargs="+", default=INTENSITIES, choices=INTENSITIES)
    parser.add_argument("--provider", default="fireworks")
    parser.add_argument("--model", default="auto")
    parser.add_argument("--max-tokens", type=int, default=16384)
    parser.add_argument("--runs", type=int, default=3)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--plan-only", action="store_true", default=True)
    mode.add_argument("--execute", action="store_true")
    parser.add_argument("--confirm-spend", action="store_true")
    args = parser.parse_args()

    if args.execute and not args.confirm_spend:
        print("refusing --execute without --confirm-spend", file=sys.stderr)
        return 2
    if args.execute and not Path(args.bla_cli).is_file():
        print("BLA CLI not found", file=sys.stderr)
        return 2
    if args.execute and not NREA.is_file():
        print("NREA release binary not found; build target/release/nrea first", file=sys.stderr)
        return 2

    plan = build_plan(args)
    out_dir = ROOT / args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    if not args.execute:
        plan_path = out_dir / "llm-plan.json"
        plan_path.write_text(json.dumps(plan, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
        print(f"wrote {rel(plan_path)} (plan only; no LLM calls)")
        return 0

    # Execution path: prepare BLA variants in a temp dir, run functional gates, then call the
    # existing NREA harness for baseline and BLA variants. Outputs are raw harness JSON files.
    results = []
    with tempfile.TemporaryDirectory(prefix="nrea-bla-llm-") as temp:
        temp_root = Path(temp)
        for fixture in args.fixtures:
            meta = FIXTURES[fixture]
            base_test = run(["node", meta["test"], meta["release"] / "app.js"])
            if base_test.returncode != 0:
                raise SystemExit(f"baseline functional test failed for {fixture}")
            for intensity in args.intensities:
                out_variant = temp_root / f"{fixture}-{intensity}"
                prepare = run(["node", args.bla_cli, "protect", meta["release"], "-o", out_variant, "--intensity", intensity, "--seed", SEED])
                if prepare.returncode != 0:
                    raise SystemExit(f"BLA protect failed for {fixture}/{intensity}: {prepare.stderr[:300]}")
                test = run(["node", meta["test"], out_variant / "app.js"])
                if test.returncode != 0:
                    raise SystemExit(f"BLA functional test failed for {fixture}/{intensity}: {test.stderr[:300]}")
                for variant_name, release_dir in (("baseline", meta["release"]), (intensity, out_variant)):
                    for run_index in range(1, args.runs + 1):
                        out_file = out_dir / f"{fixture}-{variant_name}-run{run_index}.json"
                        if out_file.exists():
                            results.append({"fixture": fixture, "variant": variant_name, "run": run_index, "out": rel(out_file), "skipped": "exists"})
                            continue
                        cmd = [PYTHON, ROOT / "scripts" / "run-ai-benchmark.py", "--provider", args.provider, "--model", args.model,
                               "--release", release_dir, "--tasks", meta["tasks"], "--max-tokens", str(args.max_tokens),
                               "--confirm-spend", "--out", out_file]
                        proc = run(cmd, timeout=900)
                        results.append({"fixture": fixture, "variant": variant_name, "run": run_index, "out": rel(out_file), "exit_code": proc.returncode})
                        if proc.returncode != 0:
                            raise SystemExit(f"LLM harness failed: {proc.stderr[:500]}")
    plan["results"] = results
    (out_dir / "run-summary.json").write_text(json.dumps(plan, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {rel(out_dir / 'run-summary.json')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
