#!/usr/bin/env python3
"""Reproducible performance and scalability lab for the nrea scanner."""
from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

from generate_releases import write_byte_tree, write_file_count_tree

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "benchmarks"))
from measure_cmd import run_measured  # noqa: E402
POLICY = Path(__file__).resolve().parent / "raised-limits.policy.json"
WORK = Path("/tmp/nrea-perf-lab")
JSON_OUT = ROOT / "benchmarks" / "results" / "performance-scalability.json"
MD_OUT = ROOT / "benchmarks" / "performance" / "SCALABILITY-RESULTS.md"


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    idx = (len(ordered) - 1) * p
    lo = int(idx)
    hi = min(lo + 1, len(ordered) - 1)
    frac = idx - lo
    return ordered[lo] * (1 - frac) + ordered[hi] * frac


def summarize(values: list[float]) -> dict:
    if not values:
        return {"n": 0}
    q1 = percentile(values, 0.25)
    q3 = percentile(values, 0.75)
    return {
        "n": len(values),
        "median": round(statistics.median(values), 6),
        "mean": round(statistics.mean(values), 6),
        "stdev": round(statistics.stdev(values), 6) if len(values) > 1 else 0.0,
        "min": round(min(values), 6),
        "max": round(max(values), 6),
        "q1": round(q1, 6),
        "q3": round(q3, 6),
        "iqr": round(q3 - q1, 6),
        "variance": round(statistics.pvariance(values), 9) if len(values) > 1 else 0.0,
    }


def run_once(cmd: list[str]) -> dict:
    """Measure wall time and peak RSS via wait4/rusage so short commands are not missed."""
    measured = run_measured(cmd)
    return {
        "seconds": measured["seconds"],
        "peak_rss_kb": measured["peak_rss_kb"],
        "exit": measured["exit"],
        "stdout": measured["stdout"],
        "stderr": measured["stderr"],
    }


def scan_cmd(nrea: Path, target: Path, json_out: Path | None = None) -> list[str]:
    cmd = [str(nrea), "--no-config", "scan", str(target), "--policy", str(POLICY)]
    if json_out is not None:
        cmd.extend(["--json", str(json_out)])
    return cmd


def measure_repeats(cmd: list[str], repeats: int) -> dict:
    rows = [run_once(cmd) for _ in range(repeats)]
    return {
        "repeats": repeats,
        "seconds": summarize([row["seconds"] for row in rows]),
        "peak_rss_kb": summarize([float(row["peak_rss_kb"]) for row in rows]),
        "exits": [row["exit"] for row in rows],
    }


def dir_stats(path: Path) -> tuple[int, int]:
    files = 0
    total = 0
    for item in path.rglob("*"):
        if item.is_file():
            files += 1
            total += item.stat().st_size
    return files, total


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nrea", type=Path, default=ROOT / "target" / "release" / "nrea")
    parser.add_argument("--json-out", type=Path, default=JSON_OUT)
    parser.add_argument("--md-out", type=Path, default=MD_OUT)
    parser.add_argument("--skip-100k", action="store_true")
    parser.add_argument("--skip-500mb", action="store_true")
    args = parser.parse_args()
    if not args.nrea.is_file():
        raise SystemExit(f"missing nrea binary: {args.nrea}")
    WORK.mkdir(parents=True, exist_ok=True)

    version = subprocess.run([str(args.nrea), "--version"], capture_output=True, text=True).stdout.strip()

    # Cold startup: first process after generator work. Warm: subsequent runs.
    cold = run_once([str(args.nrea), "--no-config", "--version"])
    warm = measure_repeats([str(args.nrea), "--no-config", "--version"], 11)
    # Drop the first warm sample already taken? measure_repeats starts fresh; record separately.

    file_counts = [100, 1000, 10000, 50000]
    if not args.skip_100k:
        file_counts.append(100000)
    byte_sizes = [10 * 1024 * 1024, 100 * 1024 * 1024]
    if not args.skip_500mb:
        byte_sizes.append(500 * 1024 * 1024)

    file_results = []
    for count in file_counts:
        target = WORK / f"files-{count}"
        info = write_file_count_tree(target, count)
        repeats = 7 if count <= 1000 else 5 if count <= 10000 else 3
        json_out = WORK / f"scan-{count}.json"
        measured = measure_repeats(scan_cmd(args.nrea, target, json_out), repeats)
        report = json.loads(json_out.read_text(encoding="utf-8")) if json_out.is_file() else {}
        median_s = measured["seconds"]["median"] or 1e-9
        files, nbytes = dir_stats(target)
        file_results.append(
            {
                "kind": "file-count",
                "target_files": count,
                "files": files,
                "bytes": nbytes,
                "generated": info,
                "scan": measured,
                "complete": (report.get("completeness") or {}).get("complete"),
                "files_scanned": report.get("files_scanned"),
                "files_per_sec": round(files / median_s, 3),
                "mib_per_sec": round((nbytes / 1048576) / median_s, 3),
            }
        )

    byte_results = []
    for size in byte_sizes:
        target = WORK / f"bytes-{size}"
        info = write_byte_tree(target, size)
        repeats = 5 if size <= 10 * 1024 * 1024 else 3
        json_out = WORK / f"scan-bytes-{size}.json"
        measured = measure_repeats(scan_cmd(args.nrea, target, json_out), repeats)
        report = json.loads(json_out.read_text(encoding="utf-8")) if json_out.is_file() else {}
        median_s = measured["seconds"]["median"] or 1e-9
        files, nbytes = dir_stats(target)
        byte_results.append(
            {
                "kind": "byte-size",
                "target_bytes": size,
                "files": files,
                "bytes": nbytes,
                "generated": info,
                "scan": measured,
                "complete": (report.get("completeness") or {}).get("complete"),
                "files_scanned": report.get("files_scanned"),
                "files_per_sec": round(files / median_s, 3),
                "mib_per_sec": round((nbytes / 1048576) / median_s, 3),
            }
        )

    # Report generation time on the 1,000-file tree.
    report_tree = WORK / "files-1000"
    report_json = WORK / "report-gen.json"
    report_html = WORK / "report-gen.html"
    report_measure = measure_repeats(
        [
            str(args.nrea),
            "--no-config",
            "scan",
            str(report_tree),
            "--policy",
            str(POLICY),
            "--json",
            str(report_json),
            "--html",
            str(report_html),
        ],
        5,
    )

    # Concurrent scans of the 1,000-file tree.
    concurrent_jobs = 8
    workers = 4
    conc_start = time.perf_counter()
    conc_rows = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [
            pool.submit(run_once, scan_cmd(args.nrea, report_tree, WORK / f"conc-{i}.json"))
            for i in range(concurrent_jobs)
        ]
        for fut in as_completed(futs):
            conc_rows.append(fut.result())
    conc_wall = time.perf_counter() - conc_start

    # Memory stability across repeated scans of the 10,000-file tree.
    stability_tree = WORK / "files-10000"
    stability = []
    for index in range(8):
        row = run_once(scan_cmd(args.nrea, stability_tree, WORK / f"stab-{index}.json"))
        stability.append({"run": index, "seconds": round(row["seconds"], 6), "peak_rss_kb": row["peak_rss_kb"]})
    rss_values = [row["peak_rss_kb"] for row in stability]
    rss_drift = (max(rss_values) - min(rss_values)) if rss_values else 0

    def budget(median: float, iqr: float) -> dict:
        ceiling = max(median * 2.5, median + (5 * iqr) + 0.01)
        return {"median": median, "iqr": iqr, "regression_ceiling": round(ceiling, 6)}

    budgets = {
        "startup_warm_seconds": budget(warm["seconds"]["median"], warm["seconds"]["iqr"]),
        "scan_1000_seconds": budget(
            next(item["scan"]["seconds"]["median"] for item in file_results if item["target_files"] == 1000),
            next(item["scan"]["seconds"]["iqr"] for item in file_results if item["target_files"] == 1000),
        ),
        "scan_10000_seconds": budget(
            next(item["scan"]["seconds"]["median"] for item in file_results if item["target_files"] == 10000),
            next(item["scan"]["seconds"]["iqr"] for item in file_results if item["target_files"] == 10000),
        ),
        "scan_10000_peak_rss_kb": budget(
            next(item["scan"]["peak_rss_kb"]["median"] for item in file_results if item["target_files"] == 10000),
            next(item["scan"]["peak_rss_kb"]["iqr"] for item in file_results if item["target_files"] == 10000),
        ),
    }

    summary = {
        "schema": "nrea-performance-scalability/v1",
        "generated_utc": utc_now(),
        "measurement": "MEASURED",
        "nrea_version": version,
        "host": {
            "os": platform.platform(),
            "python": sys.version.split()[0],
            "cpu_count": os.cpu_count(),
        },
        "startup": {
            "cold": {"seconds": round(cold["seconds"], 6), "peak_rss_kb": cold["peak_rss_kb"]},
            "warm": warm,
            "note": "Cold is the first --version after process setup. Page cache was not dropped; true disk-cold start is NOT MEASURED.",
        },
        "file_count_scaling": file_results,
        "byte_size_scaling": byte_results,
        "report_generation": report_measure,
        "concurrent": {
            "workers": workers,
            "jobs": concurrent_jobs,
            "wall_seconds": round(conc_wall, 6),
            "jobs_per_sec": round(concurrent_jobs / conc_wall, 3) if conc_wall else None,
            "per_job_seconds": summarize([row["seconds"] for row in conc_rows]),
            "per_job_peak_rss_kb": summarize([float(row["peak_rss_kb"]) for row in conc_rows]),
        },
        "memory_stability": {
            "runs": stability,
            "peak_rss_kb": summarize([float(v) for v in rss_values]),
            "rss_drift_kb": rss_drift,
        },
        "regression_budgets": budgets,
        "limitations": [
            "Single Linux VM; timings vary with load and filesystem cache.",
            "Trees are synthetic .dat files, not cooked game releases.",
            "Peak RSS is wait4/rusage ru_maxrss from a tiny helper process, because wait4 from the Python parent can inherit the parent high-water mark.",
            "Default scanner max_files is 20,000; this lab uses a raised-limit policy.",
            "Allocator counts are NOT MEASURED.",
        ],
    }
    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    args.json_out.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    lines = [
        "# Scalability lab results",
        "",
        f"Measured: `{summary['generated_utc']}`  ",
        f"Binary: `{version}`  ",
        "Measurement: **MEASURED**",
        "",
        "These numbers are from this VM only. They are not a claim about other hardware.",
        "",
        "## Startup",
        "",
        f"- Cold `--version`: {summary['startup']['cold']['seconds']} s, RSS {summary['startup']['cold']['peak_rss_kb']} KiB",
        f"- Warm `--version` median: {warm['seconds']['median']} s (IQR {warm['seconds']['iqr']})",
        "",
        "## File-count scaling",
        "",
        "| Files | Median s | IQR s | Files/s | MiB/s | Peak RSS KiB | Complete |",
        "|---:|---:|---:|---:|---:|---:|---|",
    ]
    for item in file_results:
        lines.append(
            f"| {item['files']} | {item['scan']['seconds']['median']} | {item['scan']['seconds']['iqr']} | "
            f"{item['files_per_sec']} | {item['mib_per_sec']} | {item['scan']['peak_rss_kb']['median']} | {item['complete']} |"
        )
    lines.extend(["", "## Byte-size scaling", "", "| Bytes | Files | Median s | IQR s | MiB/s | Peak RSS KiB | Complete |", "|---:|---:|---:|---:|---:|---:|---|"])
    for item in byte_results:
        lines.append(
            f"| {item['bytes']} | {item['files']} | {item['scan']['seconds']['median']} | {item['scan']['seconds']['iqr']} | "
            f"{item['mib_per_sec']} | {item['scan']['peak_rss_kb']['median']} | {item['complete']} |"
        )
    lines.extend(
        [
            "",
            "## Report generation, concurrency, memory",
            "",
            f"- JSON+HTML report median: {report_measure['seconds']['median']} s (IQR {report_measure['seconds']['iqr']})",
            f"- Concurrent {workers} workers / {concurrent_jobs} jobs: {summary['concurrent']['wall_seconds']} s wall, {summary['concurrent']['jobs_per_sec']} jobs/s",
            f"- Repeated 10k-file scans RSS drift: {rss_drift} KiB",
            "",
            "## Regression budgets",
            "",
            "Ceilings are `max(2.5 × median, median + 5 × IQR + 0.01)` from this MEASURED run.",
            "",
        ]
    )
    for name, row in budgets.items():
        lines.append(f"- `{name}`: median {row['median']}, ceiling {row['regression_ceiling']}")
    lines.extend(
        [
            "",
            "## Reproduce",
            "",
            "```sh",
            "cargo build --release --locked --bin nrea",
            "python3 benchmarks/performance/run_scalability.py --nrea ./target/release/nrea",
            "```",
            "",
        ]
    )
    args.md_out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"MEASURED scalability lab wrote {args.json_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
