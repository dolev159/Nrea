#!/usr/bin/env python3
"""Generate NREA benchmark charts from committed MEASURED result files.

Reads only repository evidence. Does not invent numbers. Writes SVG and PNG
into docs/charts/.

Usage (from the repository root):
    python3 scripts/generate_charts.py
"""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "charts"

BG = "#0b1020"
PANEL = "#12182b"
ORANGE = "#f97316"
TEAL = "#2bd2a6"
BLUE = "#4f8cff"
TEXT = "#e8edf7"
MUTED = "#93a1bd"
GRID = "#243049"


def load_json(rel: str):
    path = ROOT / rel
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def style_axes(ax, title: str, ylabel: str) -> None:
    ax.set_facecolor(PANEL)
    ax.set_title(title, color=TEXT, fontsize=13, pad=12, loc="left")
    ax.set_ylabel(ylabel, color=MUTED)
    ax.tick_params(colors=MUTED)
    for spine in ax.spines.values():
        spine.set_color(GRID)
    ax.yaxis.grid(True, color=GRID, linewidth=0.6)
    ax.set_axisbelow(True)
    ax.xaxis.label.set_color(MUTED)


def save(fig, stem: str) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    fig.savefig(OUT / f"{stem}.svg", facecolor=fig.get_facecolor(), bbox_inches="tight")
    fig.savefig(OUT / f"{stem}.png", facecolor=fig.get_facecolor(), dpi=140, bbox_inches="tight")
    plt.close(fig)


def chart_bla() -> None:
    data = load_json("benchmarks/results/nrea-vs-bla.json")
    scores = data["scores"]
    labels = ["NREA", "BLA CLI", "BLA CLI +\nlibrary posture"]
    found = [
        scores["nrea"]["found"],
        scores["bla_cli"]["found"],
        scores["bla_cli_plus_library_posture"]["found"],
    ]
    positives = scores["nrea"]["positives"]
    fig, ax = plt.subplots(figsize=(8.4, 4.8), facecolor=BG)
    bars = ax.bar(labels, found, color=[ORANGE, BLUE, TEAL], width=0.62)
    style_axes(ax, "Release-exposure detection on the labelled 29-file corpus", "Exposures found")
    ax.set_ylim(0, positives + 3)
    ax.axhline(positives, color=MUTED, linestyle="--", linewidth=0.8)
    for bar, value in zip(bars, found):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            value + 0.3,
            f"{value}/{positives}",
            ha="center",
            color=TEXT,
            fontsize=11,
        )
    fig.text(
        0.01,
        -0.02,
        "MEASURED  ·  benchmarks/results/nrea-vs-bla.json  ·  first-party labelled corpus, not independent accuracy",
        color=MUTED,
        fontsize=8,
    )
    save(fig, "nrea-vs-bla-detection")


def chart_detection_metrics() -> None:
    data = load_json("benchmarks/results/detection-metrics-synthetic.json")
    micro = data["micro"]
    labels = ["True positives", "False positives", "False negatives"]
    values = [micro["tp"], micro["fp"], micro["fn"]]
    fig, ax = plt.subplots(figsize=(8.4, 4.8), facecolor=BG)
    bars = ax.bar(labels, values, color=[ORANGE, TEAL, BLUE], width=0.62)
    style_axes(ax, "Synthetic detection corpus (135 files)", "Count")
    ax.set_ylim(0, max(values + [1]) + 8)
    for bar, value in zip(bars, values):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            value + 0.8,
            str(value),
            ha="center",
            color=TEXT,
            fontsize=11,
        )
    fig.text(
        0.01,
        -0.02,
        "MEASURED  ·  benchmarks/results/detection-metrics-synthetic.json  ·  synthetic controlled corpus only",
        color=MUTED,
        fontsize=8,
    )
    save(fig, "detection-metrics-synthetic")


def chart_public_corpus() -> None:
    data = load_json("benchmarks/results/public-corpus.json")
    short = {
        "mdn-webassembly-examples": "MDN WASM",
        "electron-minimal-repro": "Electron repro",
        "phaser-3.80.1": "Phaser 3.80.1",
        "godot-demo-projects": "Godot demos",
    }
    labels = [short.get(row["id"], row["id"]) for row in data["results"]]
    nrea = [row["nrea_findings"] for row in data["results"]]
    bla = [row["bla_findings"] for row in data["results"]]
    fig, ax = plt.subplots(figsize=(9.2, 5.4), facecolor=BG)
    x = range(len(labels))
    width = 0.38
    ax.bar([i - width / 2 for i in x], nrea, width=width, color=ORANGE, label="NREA findings")
    ax.bar([i + width / 2 for i in x], bla, width=width, color=BLUE, label="BLA inspect-release")
    style_axes(ax, "Public corpus finding counts (not labelled precision/recall)", "Findings")
    ax.set_xticks(list(x))
    ax.set_xticklabels(labels, color=MUTED)
    legend = ax.legend(facecolor=PANEL, edgecolor=GRID, labelcolor=TEXT)
    for text in legend.get_texts():
        text.set_color(TEXT)
    fig.tight_layout(rect=(0, 0.06, 1, 1))
    fig.text(
        0.01,
        0.015,
        "MEASURED  ·  benchmarks/results/public-corpus.json  ·  counts are not accuracy scores",
        color=MUTED,
        fontsize=8,
    )
    save(fig, "public-corpus-findings")


def llm_tier_scores() -> list[float]:
    """Read the published per-tier averages from benchmarks/llm-re-resistance.md."""
    text = (ROOT / "benchmarks" / "llm-re-resistance.md").read_text(encoding="utf-8")
    wanted = ("tier0_plaintext", "tier1_obfuscated", "tier2_nrea_vm")
    found: dict[str, float] = {}
    for line in text.splitlines():
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) >= 5 and cells[0] in wanted:
            found[cells[0]] = float(cells[4])
    missing = [name for name in wanted if name not in found]
    if missing:
        raise SystemExit(f"llm-re-resistance.md is missing tier rows: {missing}")
    return [found[name] for name in wanted]


def chart_llm_tiers() -> None:
    # Scores published in benchmarks/llm-re-resistance.md from the committed
    # blind submission. Predicate wording is part of that scorer.
    labels = ["tier0 plaintext", "tier1 obfuscated", "tier2 NREA VM"]
    scores = llm_tier_scores()
    fig, ax = plt.subplots(figsize=(8.4, 4.8), facecolor=BG)
    bars = ax.bar(labels, scores, color=[BLUE, TEAL, ORANGE], width=0.62)
    style_axes(ax, "Blind LLM reverse-engineering score by tier", "Score %")
    ax.set_ylim(0, 100)
    for bar, value in zip(bars, scores):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            value + 2,
            f"{value:.2f}%",
            ha="center",
            color=TEXT,
            fontsize=11,
        )
    fig.text(
        0.01,
        -0.02,
        "MEASURED  ·  benchmarks/llm-re-resistance.md  ·  predicate component requires exact wording",
        color=MUTED,
        fontsize=8,
    )
    save(fig, "llm-re-resistance-tiers")


def chart_vm_resistance() -> None:
    data = load_json("benchmarks/results/vm-resistance.json")
    labels = [
        "Unique opcode maps",
        "Tamper rejection",
        "Plaintext leak hits",
    ]
    values = [
        data["unique_opcode_maps"],
        data["tamper_rejection_percent"],
        data["plaintext_leak_count"],
    ]
    fig, ax = plt.subplots(figsize=(8.4, 4.8), facecolor=BG)
    bars = ax.bar(labels, values, color=[ORANGE, TEAL, BLUE], width=0.62)
    style_axes(ax, "VM static-analysis measurements (100 builds)", "Measured value")
    ax.set_ylim(0, 120)
    notes = [
        f"{data['unique_opcode_maps']}/{data['builds']}",
        f"{data['tamper_rejection_percent']:.0f}%",
        str(data["plaintext_leak_count"]),
    ]
    for bar, note in zip(bars, notes):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height() + 2,
            note,
            ha="center",
            color=TEXT,
            fontsize=11,
        )
    fig.text(
        0.01,
        -0.02,
        "MEASURED  ·  benchmarks/results/vm-resistance.json  ·  entropy mean "
        f"{data['entropy_bits_per_byte']['mean']} bits/byte",
        color=MUTED,
        fontsize=8,
    )
    save(fig, "vm-resistance")


def chart_large_build() -> None:
    data = load_json("benchmarks/raw/large-build-256mb/summary.json")
    results = data["results"]
    labels = ["scan", "protect", "verify"]
    medians = [results[name]["wall_clock_ms"]["median_ms"] for name in labels]
    fig, ax = plt.subplots(figsize=(8.4, 4.8), facecolor=BG)
    bars = ax.bar(labels, medians, color=[ORANGE, TEAL, BLUE], width=0.62)
    style_axes(ax, "256 MiB synthetic release tree median wall-clock", "Milliseconds")
    for bar, value in zip(bars, medians):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            value + max(medians) * 0.02,
            f"{value:.0f} ms",
            ha="center",
            color=TEXT,
            fontsize=11,
        )
    env = data["environment"]
    fig.text(
        0.01,
        -0.02,
        f"MEASURED  ·  benchmarks/raw/large-build-256mb/summary.json  ·  {env['nrea_version']} on {env['os']}",
        color=MUTED,
        fontsize=8,
    )
    save(fig, "large-build-256mb")


def chart_scan_performance() -> None:
    data = load_json("benchmarks/results/nrea-vs-bla.json")
    perf = data["performance"]
    labels = ["nrea scan", "bla inspect-release"]
    seconds = [perf["nrea scan"]["median_seconds"], perf["bla inspect-release"]["median_seconds"]]
    rss = [perf["nrea scan"]["median_peak_rss_mib"], perf["bla inspect-release"]["median_peak_rss_mib"]]
    fig, axes = plt.subplots(1, 2, figsize=(9.4, 4.6), facecolor=BG)
    for ax, values, title, ylabel, colors in (
        (axes[0], seconds, "Median scan time (29 small files)", "Seconds", [ORANGE, BLUE]),
        (axes[1], rss, "Median peak RSS (29 small files)", "MiB", [ORANGE, BLUE]),
    ):
        bars = ax.bar(labels, values, color=colors, width=0.62)
        style_axes(ax, title, ylabel)
        for bar, value in zip(bars, values):
            ax.text(
                bar.get_x() + bar.get_width() / 2,
                value + max(values) * 0.04,
                f"{value}",
                ha="center",
                color=TEXT,
                fontsize=10,
            )
    fig.text(
        0.01,
        -0.02,
        "MEASURED  ·  benchmarks/results/nrea-vs-bla.json  ·  timings are mostly process start-up on this tiny corpus",
        color=MUTED,
        fontsize=8,
    )
    save(fig, "scan-performance-labelled-corpus")


def write_index() -> None:
    text = """# NREA benchmark charts

These charts are generated from committed MEASURED evidence by
`python3 scripts/generate_charts.py`. They keep the dark/orange NREA palette.
Do not treat public-corpus finding counts as precision or recall.

| Chart | Source |
|---|---|
| [nrea-vs-bla-detection](nrea-vs-bla-detection.svg) | `benchmarks/results/nrea-vs-bla.json` |
| [detection-metrics-synthetic](detection-metrics-synthetic.svg) | `benchmarks/results/detection-metrics-synthetic.json` |
| [public-corpus-findings](public-corpus-findings.svg) | `benchmarks/results/public-corpus.json` |
| [llm-re-resistance-tiers](llm-re-resistance-tiers.svg) | `benchmarks/llm-re-resistance.md` |
| [vm-resistance](vm-resistance.svg) | `benchmarks/results/vm-resistance.json` |
| [large-build-256mb](large-build-256mb.svg) | `benchmarks/raw/large-build-256mb/summary.json` |
| [scan-performance-labelled-corpus](scan-performance-labelled-corpus.svg) | `benchmarks/results/nrea-vs-bla.json` |
"""
    (OUT / "README.md").write_text(text, encoding="utf-8")


def main() -> None:
    chart_bla()
    chart_detection_metrics()
    chart_public_corpus()
    chart_llm_tiers()
    chart_vm_resistance()
    chart_large_build()
    chart_scan_performance()
    write_index()
    print(f"wrote charts to {OUT}")


if __name__ == "__main__":
    main()
