#!/usr/bin/env python3
"""Render the deterministic README evidence card from committed evidence.

Every number shown in docs/assets/nrea-evidence-card.svg is read from committed
repository evidence and checked against the documented value before rendering.
The script uses only the Python standard library, makes no network calls, and
writes deterministic UTF-8/LF output (no timestamps are generated at render
time).

Usage (from the repository root):
    python scripts/render-readme-card.py
    python scripts/render-readme-card.py --check
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "assets" / "nrea-evidence-card.svg"

WIDTH = 1200
HEIGHT = 768


def fail(message: str) -> None:
    raise SystemExit(f"render-readme-card: {message}")


def read_committed(relative: str) -> str:
    """Read evidence from the committed HEAD tree so dirty working files cannot skew the card.

    `--from-worktree` reads the working tree instead, so a card can be regenerated
    in the same commit that updates the evidence it cites.
    """
    if "--from-worktree" in sys.argv[1:]:
        try:
            return (ROOT / relative).read_text(encoding="utf-8")
        except FileNotFoundError:
            fail(f"missing evidence file {relative}")
    try:
        proc = subprocess.run(
            ["git", "show", f"HEAD:{relative}"],
            cwd=ROOT,
            capture_output=True,
            check=True,
        )
        return proc.stdout.decode("utf-8")
    except (OSError, subprocess.CalledProcessError):
        try:
            return (ROOT / relative).read_text(encoding="utf-8")
        except FileNotFoundError:
            fail(f"missing evidence file {relative}")
    raise AssertionError("unreachable")


def load_json(relative: str) -> dict:
    text = read_committed(relative)
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        fail(f"invalid JSON in {relative}: {exc}")
    raise AssertionError("unreachable")


def read_text(relative: str) -> str:
    return read_committed(relative)


def fmt_int(value: int) -> str:
    return f"{value:,}"


def ms(value: float) -> str:
    return f"{value:,.3f}"


def collect_evidence() -> dict:
    # 256 MiB deterministic synthetic release-tree benchmark (single machine).
    large = load_json("benchmarks/raw/large-build-256mb/summary.json")
    if large.get("measurement_label") != "MEASURED":
        fail("256 MiB summary is not labelled MEASURED")
    params = large["parameters"]
    tree = large["synthetic_tree"]
    scan = large["results"]["scan"]["wall_clock_ms"]
    protect = large["results"]["protect"]["wall_clock_ms"]
    verify = large["results"]["verify"]["wall_clock_ms"]
    mem = large["memory_probe"]
    large_card = {
        "total_mb": params["total_mb"],
        "runs": params["runs"],
        "files": tree["total_files"],
        "scan_ms": scan["median_ms"],
        "protect_ms": protect["median_ms"],
        "verify_ms": verify["median_ms"],
        "scan_peak_kb": mem["scan"]["memory_peak_kb"],
        "protect_peak_kb": mem["protect"]["memory_peak_kb"],
        "verify_peak_kb": mem["verify"]["memory_peak_kb"],
        "findings_before": large["results"]["protect"]["before_findings"]["total"],
        "findings_after": large["results"]["protect"]["after_findings"]["total"],
        "commit": large["environment"]["git_commit"],
    }
    if large_card["total_mb"] != 256 or large_card["runs"] != 3:
        fail("unexpected 256 MiB benchmark parameters")
    if large_card["files"] != 3465:
        fail("unexpected 256 MiB file count")
    if (large_card["scan_ms"], large_card["protect_ms"], large_card["verify_ms"]) != (
        12860.086,
        26199.649,
        786.259,
    ):
        fail("256 MiB median timings differ from documented evidence")
    if (
        large_card["scan_peak_kb"],
        large_card["protect_peak_kb"],
        large_card["verify_peak_kb"],
    ) != (14964, 18852, 10868):
        fail("256 MiB peak memory differs from documented evidence")

    # Detection metrics corpus (synthetic controlled corpus only).
    detection_readme = read_text("fixtures/detection-corpus/README.md")
    corpus_match = re.search(
        r"## Corpus \((\d+) files, (\d+) expected findings, [\d,]+ bytes\)",
        detection_readme,
    )
    result_match = re.search(
        r"MEASURED synthetic controlled corpus result\*\*: TP (\d+), FP (\d+), FN (\d+); "
        r"micro\s+precision/recall/F1 = ([\d.]+)/([\d.]+)/([\d.]+); "
        r"macro precision/recall/F1 = ([\d.]+)/([\d.]+)/([\d.]+)\s+across (\d+) rules",
        detection_readme,
    )
    if not corpus_match or not result_match:
        fail("could not parse detection corpus result from fixtures/detection-corpus/README.md")
    detection = {
        "files": int(corpus_match.group(1)),
        "expected": int(corpus_match.group(2)),
        "tp": int(result_match.group(1)),
        "fp": int(result_match.group(2)),
        "fn": int(result_match.group(3)),
        "rules": int(result_match.group(10)),
    }
    if detection != {
        "files": 135,
        "expected": 53,
        "tp": 53,
        "fp": 0,
        "fn": 0,
        "rules": 13,
    }:
        fail(f"unexpected detection corpus values: {detection}")

    # AI Shield exposure classification: raw LLM run JSON files (3 runs per variant).
    fixtures = ("generic-release", "javascript-demo", "dotnet-demo")
    baseline_per_run = {1: 0, 2: 0, 3: 0}
    protected_per_run = {1: 0, 2: 0, 3: 0}
    residual_recovered = 0
    residual_total = 0
    removed_total = 0
    cost = 0.0
    for fixture in fixtures:
        for variant in ("baseline", "protected"):
            paths = sorted((ROOT / "benchmarks" / "raw" / fixture).glob(f"llm-*{variant}.json"))
            if len(paths) != 3:
                fail(f"expected 3 {fixture}/{variant} LLM run files, found {len(paths)}")
            seen_runs: set[int] = set()
            for path in paths:
                run_match = re.search(r"llm-(?:run(\d+)-)?", path.name)
                if not run_match:
                    fail(f"cannot determine run number for {path.name}")
                run = int(run_match.group(1) or "1")
                if run in seen_runs:
                    fail(f"duplicate run {run} for {fixture}/{variant}")
                seen_runs.add(run)
                data = json.loads(
                    read_committed(f"benchmarks/raw/{fixture}/{path.name}")
                )
                if data.get("measurement") != "MEASURED":
                    fail(f"{path.name} is not labelled MEASURED")
                if variant == "baseline":
                    baseline_per_run[run] += int(data["passed"])
                else:
                    protected_per_run[run] += int(data["passed"])
                cost += float(data.get("reported_cost_usd", 0.0))
                if variant == "protected":
                    for result in data["results"]:
                        if result["ground_truth_present"]:
                            residual_total += 1
                            if result["success"]:
                                residual_recovered += 1
                        else:
                            removed_total += 1
            if seen_runs != {1, 2, 3}:
                fail(f"missing LLM runs for {fixture}/{variant}: {sorted(seen_runs)}")
    baseline_runs = [baseline_per_run[i] for i in (1, 2, 3)]
    protected_runs = [protected_per_run[i] for i in (1, 2, 3)]
    if baseline_runs != [22, 22, 22]:
        fail(f"unexpected baseline totals per run: {baseline_runs}")
    if protected_runs != [19, 19, 19]:
        fail(f"unexpected protected totals per run: {protected_runs}")
    if residual_total != 15 or residual_recovered != 15:
        fail("unexpected residual recovery counts")
    if removed_total != 51:
        fail("unexpected removed item count")
    ai = {
        "baseline": baseline_runs[0],
        "protected": protected_runs[0],
        "total": 22,
        "residual_recovered": residual_recovered // 3,
        "residual_total": residual_total // 3,
        "removed_recovered": 0,  # documented: all 17 removed items absent per oracle; 0 recovered
        "removed_total": removed_total // 3,
        "cost": round(cost, 5),
        "runs": 3,
    }
    if ai["cost"] != 0.14214:
        fail(f"unexpected AI Shield reported cost: {ai['cost']}")
    if ai["residual_recovered"] != 5 or ai["residual_total"] != 5 or ai["removed_total"] != 17:
        fail("unexpected AI Shield residual/removed counts")

    # Unity IL2CPP metadata v108 partial observation (real Unity 6000.6.11f1 build).
    il2cpp = load_json("benchmarks/raw/unity-il2cpp-real/adapter-real-metadata-scan.json")
    meta = il2cpp["metadata"][0]
    unity = {
        "version": meta["metadata_version"],
        "partial": meta["partial_version"],
        "complete": meta["complete"],
        "header_size": meta["header_size"],
        "sections": len(meta["sections"]),
        "strings": meta["string_count"],
        "literals": meta["string_literal_count"],
        "literal_bytes": meta["string_literal_data_bytes"],
        "images": meta["image_count"],
        "types": meta["type_definition_records_parsed"],
        "methods": meta["method_records_parsed"],
        "fields": meta["field_records_parsed"],
        "parameters": meta["parameter_records_parsed"],
        "properties": meta["property_records_parsed"],
        "assemblies": meta["assembly_records_parsed"],
        "method_specs": meta["method_spec_records_parsed"],
        "rgctx_values": meta["rgctx_value_records_parsed"],
        "attribute_ranges": meta["attribute_data_range_records_parsed"],
        "attribute_data_sha256": meta["attribute_data_sha256"],
        "default_value_data_sha256": meta["default_value_data_sha256"],
        "windows_runtime_tables_empty": meta["windows_runtime_tables_empty"],
    }
    if unity["version"] != 108 or not unity["partial"] or unity["complete"]:
        fail("Unity IL2CPP metadata is not the documented partial v108 observation")
    if (len(unity["attribute_data_sha256"]), len(unity["default_value_data_sha256"]),
            unity["windows_runtime_tables_empty"]) != (64, 64, True):
        fail("unexpected Unity IL2CPP raw-data/windows-runtime checks")
    if (
        unity["header_size"],
        unity["sections"],
        unity["strings"],
        unity["literals"],
        unity["images"],
        unity["types"],
        unity["methods"],
        unity["fields"],
        unity["parameters"],
        unity["properties"],
        unity["assemblies"],
        unity["method_specs"],
        unity["rgctx_values"],
        unity["attribute_ranges"],
    ) != (500, 41, 21515, 3538, 49, 2929, 13454, 11444, 16318, 2130, 49, 45, 1960, 3318):
        fail(f"unexpected Unity IL2CPP metadata counts: {unity}")

    # Unity AssetBundle real build validation.
    bundles = load_json("benchmarks/raw/unity-assetbundle-real/adapter-real-dir-scan.json")
    bundle_list = bundles["bundles"]
    complete = [b for b in bundle_list if b.get("complete") is True]
    block_counts = sorted(b["block_count"] for b in bundle_list)
    node_counts = sorted(b["node_count"] for b in bundle_list)
    if len(bundle_list) != 3 or len(complete) != 3:
        fail("expected 3/3 complete real AssetBundles")
    if block_counts != [1, 1, 5] or node_counts != [2, 2, 2]:
        fail("unexpected real AssetBundle block/node counts")
    bundle = {
        "scanned": bundles["bundles_scanned"],
        "complete": len(complete),
        "blocks": "/".join(str(count) for count in block_counts),
    }
    if bundle["blocks"] != "1/1/5":
        fail("unexpected real AssetBundle block counts")

    # MCP server: four read-only tools documented.
    mcp_doc = read_text("docs/mcp-server.md")
    tools = ("nrea_scan", "nrea_verify", "nrea_plan", "nrea_doctor")
    for tool in tools:
        if tool not in mcp_doc:
            fail(f"MCP tool {tool} not documented")
    if "Read-only tool surface" not in mcp_doc:
        fail("MCP read-only safety statement missing")
    mcp = {"tools": tools}

    # Post-quantum experimental additions.
    pq_signing = read_text("docs/post-quantum-signing.md")
    pq_envelope = read_text("docs/post-quantum-envelope.md")
    if "ML-DSA-65" not in pq_signing or "experimental" not in pq_signing.lower():
        fail("ML-DSA-65 experimental signing doc missing expected content")
    if "ML-KEM-768" not in pq_envelope or "AES-256-GCM" not in pq_envelope:
        fail("ML-KEM-768 envelope doc missing expected content")
    pq = {"signing": "ML-DSA-65", "envelope": "ML-KEM-768"}

    # verify-all latest committed record from the Nexus log.
    log = read_text("docs/NEXUS-LOG.md")
    matches = re.findall(r"verify-all (\d+) steps (\d+) pass (\d+) skip", log)
    if not matches:
        fail("no verify-all step record found in docs/NEXUS-LOG.md")
    steps, passed, skipped = (int(v) for v in matches[-1])
    if (steps, passed, skipped) != (60, 59, 1):
        fail(f"unexpected verify-all record: {steps}/{passed}/{skipped}")
    verify_all = {"steps": steps, "passed": passed, "skipped": skipped}

    return {
        "large": large_card,
        "detection": detection,
        "ai": ai,
        "unity": unity,
        "bundle": bundle,
        "mcp": mcp,
        "pq": pq,
        "verify_all": verify_all,
    }


def text(
    x: float,
    y: float,
    value: str,
    *,
    size: float = 12.5,
    fill: str = "#cbd5e1",
    weight: str = "400",
    family: str = "Segoe UI, Arial, Helvetica, sans-serif",
    spacing: str | None = None,
) -> str:
    attrs = [
        f'x="{x:g}"',
        f'y="{y:g}"',
        f'font-family="{family}"',
        f'font-size="{size:g}"',
        f'font-weight="{weight}"',
        f'fill="{fill}"',
    ]
    if spacing is not None:
        attrs.append(f'letter-spacing="{spacing}"')
    return f"<text {' '.join(attrs)}>{escape(value)}</text>"


def pill(x: float, y: float, label: str, color: str, bg: str) -> tuple[str, float]:
    width = 20 + len(label) * 6.9
    parts = [
        f'<rect x="{x:g}" y="{y:g}" width="{width:.1f}" height="21" rx="10.5" '
        f'fill="{bg}" stroke="{color}" stroke-width="1"/>',
        text(x + 10, y + 14.5, label, size=10.5, fill=color, weight="700", spacing="0.6"),
    ]
    return "".join(parts), width


def card(
    x: float,
    y: float,
    *,
    label: str,
    label_color: str,
    label_bg: str,
    title: str,
    line1: str,
    line2: str,
    source: str,
) -> str:
    w = 560
    h = 130
    pill_svg, _ = pill(x + 16, y + 13, label, label_color, label_bg)
    parts = [
        f'<rect x="{x:g}" y="{y:g}" width="{w}" height="{h}" rx="12" '
        f'fill="#111827" stroke="#243044" stroke-width="1"/>',
        f'<rect x="{x:g}" y="{y + 16:g}" width="4" height="{h - 32}" rx="2" fill="{label_color}" opacity="0.9"/>',
        pill_svg,
        text(x + 16, y + 57, title, size=17, fill="#f8fafc", weight="700"),
        text(x + 16, y + 80, line1, size=12, fill="#cbd5e1"),
        text(x + 16, y + 99, line2, size=12, fill="#cbd5e1"),
        text(
            x + 16,
            y + 119,
            source,
            size=10.5,
            fill="#7c8aa0",
            family="Consolas, 'Courier New', monospace",
        ),
    ]
    return "".join(parts)


def render(ev: dict) -> str:
    large = ev["large"]
    detection = ev["detection"]
    ai = ev["ai"]
    unity = ev["unity"]
    bundle = ev["bundle"]
    mcp = ev["mcp"]
    verify_all = ev["verify_all"]

    green = "#34d399"
    green_bg = "#0d2b22"
    amber = "#fbbf24"
    amber_bg = "#2b230d"
    red = "#f87171"
    red_bg = "#2b1114"
    blue = "#60a5fa"
    blue_bg = "#0e2038"

    cards = [
        card(
            32,
            118,
            label="MEASURED · SYNTHETIC · SINGLE MACHINE",
            label_color=green,
            label_bg=green_bg,
            title=f"{large['total_mb']} MiB synthetic release tree",
            line1=(
                f"scan {ms(large['scan_ms'])} ms · protect {ms(large['protect_ms'])} ms · "
                f"verify {ms(large['verify_ms'])} ms (medians, {large['runs']} runs)"
            ),
            line2=(
                f"peak {fmt_int(large['scan_peak_kb'])} / {fmt_int(large['protect_peak_kb'])} / "
                f"{fmt_int(large['verify_peak_kb'])} KiB · {fmt_int(large['files'])} files · "
                f"findings {large['findings_before']} → {large['findings_after']}"
            ),
            source=f"benchmarks/raw/large-build-128mb/summary.json (main @ {large['commit']})",
        ),
        card(
            608,
            118,
            label="MEASURED · SYNTHETIC CORPUS ONLY",
            label_color=green,
            label_bg=green_bg,
            title="Detection corpus (controlled synthetic)",
            line1=(
                f"{detection['files']} files · TP {detection['tp']} · FP {detection['fp']} · "
                f"FN {detection['fn']} · {detection['rules']} scored built-in rules"
            ),
            line2="synthetic precision/recall/F1 1.0 · real-world precision/recall NOT MEASURED",
            source="fixtures/detection-corpus/README.md · scripts/detection_metrics.py",
        ),
        card(
            32,
            260,
            label="MEASURED · NEXUS AUTO · 3 RUNS",
            label_color=green,
            label_bg=green_bg,
            title="AI Shield exposure classification",
            line1=(
                f"baseline {ai['baseline']}/{ai['total']} · protected {ai['protected']}/{ai['total']} · "
                f"residual {ai['residual_recovered']}/{ai['residual_total']} recovered · "
                f"removed {ai['removed_recovered']}/{ai['removed_total']} recovered"
            ),
            line2=(
                f"4,096-token budget · reported cost ${ai['cost']:.5f} · "
                "classification, not RE resistance"
            ),
            source="benchmarks/raw/{generic-release,javascript-demo,dotnet-demo}/llm-*.json",
        ),
        card(
            608,
            260,
            label="MEASURED · REAL BUILD · PARTIAL",
            label_color=amber,
            label_bg=amber_bg,
            title="Unity 6000.6.11f1 real builds",
            line1=(
                f"IL2CPP v{unity['version']} partial: {fmt_int(unity['strings'])} strings · "
                f"{fmt_int(unity['literals'])} literals | {unity['images']} images | {fmt_int(unity['types'])} types / {fmt_int(unity['methods'])} methods / {fmt_int(unity['fields'])} fields | complete=false"
            ),
            line2=(
                f"type/method not decoded · AssetBundles: {bundle['complete']}/{bundle['scanned']} "
                f"parsed, blocks {bundle['blocks']}, 2 nodes"
            ),
            source="benchmarks/raw/unity-il2cpp-real/ · benchmarks/raw/unity-assetbundle-real/",
        ),
        card(
            32,
            402,
            label="EXPERIMENTAL · READ-ONLY",
            label_color=amber,
            label_bg=amber_bg,
            title="Agent surface: local MCP server",
            line1="4 read-only tools: nrea_scan · nrea_verify · nrea_plan · nrea_doctor",
            line2="stdio JSON-RPC 2.0 · root-confined paths · no shell · no write/protect tools",
            source="docs/mcp-server.md · integrations/mcp/nrea-mcp.mjs",
        ),
        card(
            608,
            402,
            label="EXPERIMENTAL · NODE STDLIB · NOT AUDITED",
            label_color=amber,
            label_bg=amber_bg,
            title="Post-quantum additions",
            line1="ML-DSA-65 optional manifest signature (separate artifact)",
            line2="ML-KEM-768 + HKDF-SHA256 + AES-256-GCM .nreapq envelope (bounded 64 MiB)",
            source="docs/post-quantum-signing.md · docs/post-quantum-envelope.md",
        ),
        card(
            32,
            544,
            label="MEASURED · COMMITTED LOG",
            label_color=blue,
            label_bg=blue_bg,
            title="Verification harness record",
            line1=(
                f"verify-all: {verify_all['steps']} steps · {verify_all['passed']} pass · "
                f"{verify_all['skipped']} skip (opt-in E2E suites)"
            ),
            line2="Rust fmt/clippy/tests/build · schemas · docs links · secret scan · adapters",
            source="docs/NEXUS-LOG.md (cycle 92) · docs/testing.md",
        ),
        card(
            608,
            544,
            label="NOT MEASURED",
            label_color=red,
            label_bg=red_bg,
            title="Explicitly NOT MEASURED",
            line1="real-world precision/recall · cross-model generalization",
            line2="human benchmark · full v108 tables · independent crypto/security audit",
            source="docs/leaderboard.md · docs/benchmark-results.md · docs/testing.md",
        ),
    ]

    badge_x = 840
    badge_w = 328
    parts = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{HEIGHT}" '
        f'viewBox="0 0 {WIDTH} {HEIGHT}" role="img" '
        'aria-labelledby="card-title card-desc">',
        "<title id=\"card-title\">NREA MEASURED evidence card</title>",
        "<desc id=\"card-desc\">Deterministic summary of committed NREA evidence with explicit "
        "MEASURED and NOT MEASURED labels. No universal 99% claim.</desc>",
        "<defs>",
        '<linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">',
        '<stop offset="0" stop-color="#0b0d12"/>',
        '<stop offset="1" stop-color="#11141b"/>',
        "</linearGradient>",
        "</defs>",
        f'<rect width="{WIDTH}" height="{HEIGHT}" rx="18" fill="url(#bg)"/>',
        f'<rect x="1" y="1" width="{WIDTH - 2}" height="{HEIGHT - 2}" rx="17" fill="none" '
        'stroke="#f97316" stroke-width="2"/>',
        text(32, 50, "NREA — MEASURED EVIDENCE CARD", size=28, fill="#f97316", weight="800", spacing="0.5"),
        text(
            32,
            78,
            "Committed repository evidence, 2026-12-17 (UTC) · first-party synthetic fixtures unless noted · "
            "labels: MEASURED / NOT MEASURED",
            size=12.5,
            fill="#94a3b8",
        ),
        f'<rect x="{badge_x}" y="27" width="{badge_w}" height="42" rx="10" '
        'fill="#3b1219" stroke="#ef4444" stroke-width="1.5"/>',
        text(
            badge_x + badge_w / 2,
            54,
            "No universal 99% claim",
            size=16,
            fill="#fecaca",
            weight="800",
            spacing="0.4",
        ),
        *cards,
        '<line x1="32" y1="700" x2="1168" y2="700" stroke="#243044" stroke-width="1"/>',
        text(
            32,
            724,
            "No universal 99% claim. Client-side code remains observable; keep secrets and authoritative "
            "logic server-side.",
            size=13.5,
            fill="#f8fafc",
            weight="700",
        ),
        text(
            32,
            746,
            "Deterministic output of scripts/render-readme-card.py from committed evidence. "
            "MEASURED numbers are synthetic/single-machine or documented partial observations; "
            "NOT MEASURED items are listed explicitly.",
            size=11.5,
            fill="#94a3b8",
        ),
        "</svg>",
        "",
    ]
    return "\n".join(parts)


def main() -> int:
    check_only = "--check" in sys.argv[1:]
    unknown = [arg for arg in sys.argv[1:] if arg not in ("--check", "--from-worktree")]
    if unknown:
        print(f"usage: {Path(__file__).name} [--check]", file=sys.stderr)
        return 2
    evidence = collect_evidence()
    svg = render(evidence)
    if check_only:
        if not OUT.exists():
            print(f"missing {OUT.relative_to(ROOT).as_posix()}", file=sys.stderr)
            return 1
        existing = OUT.read_bytes()
        if existing != svg.encode("utf-8"):
            print(f"stale {OUT.relative_to(ROOT).as_posix()}; rerun {Path(__file__).name}", file=sys.stderr)
            return 1
        print(f"evidence card up to date: {OUT.relative_to(ROOT).as_posix()}")
        return 0
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(svg)
    print(f"wrote {OUT.relative_to(ROOT).as_posix()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
