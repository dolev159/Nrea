#!/usr/bin/env python3
"""Generate NREA benchmark charts from committed MEASURED files in benchmarks/results/.

Every plotted number is loaded from a JSON file under benchmarks/results/.
This script does not invent, round-trip through README prose, or read
historical competitor/raw trees.

Usage (from the repository root):
    python3 docs/charts/generate_charts.py
"""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[2]
RESULTS = ROOT / "benchmarks" / "results"
OUT = ROOT / "docs" / "charts"

BG = "#0b1020"
PANEL = "#12182b"
ORANGE = "#f97316"
TEAL = "#2bd2a6"
BLUE = "#4f8cff"
TEXT = "#e8edf7"
MUTED = "#93a1bd"
GRID = "#243049"


def load_results(name: str):
    path = RESULTS / name
    if not path.is_file():
        raise SystemExit(f"missing verified results file: {path.relative_to(ROOT)}")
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


def save(fig, stem: str, extra_stems: tuple[str, ...] = ()) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for name in (stem, *extra_stems):
        fig.savefig(OUT / f"{name}.svg", facecolor=fig.get_facecolor(), bbox_inches="tight")
        fig.savefig(OUT / f"{name}.png", facecolor=fig.get_facecolor(), dpi=140, bbox_inches="tight")
    plt.close(fig)


def footer(fig, text: str) -> None:
    fig.text(0.01, -0.02, text, color=MUTED, fontsize=8)


def chart_scanner_corpus_counts() -> None:
    data = load_results("scanner-corpus-summary.json")
    metrics = data["metrics"]
    labels = ["True positives", "False positives", "False negatives", "True negatives"]
    values = [metrics["tp"], metrics["fp"], metrics["fn"], metrics["tn"]]
    fig, ax = plt.subplots(figsize=(8.8, 4.8), facecolor=BG)
    bars = ax.bar(labels, values, color=[ORANGE, TEAL, BLUE, MUTED], width=0.62)
    style_axes(
        ax,
        "Scanner corpus labeled cases (60 projects, 1,423 cases)",
        "Count",
    )
    ax.set_ylim(0, max(values) + 80)
    for bar, value in zip(bars, values):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            value + 12,
            str(value),
            ha="center",
            color=TEXT,
            fontsize=11,
        )
    footer(
        fig,
        "MEASURED  ·  benchmarks/results/scanner-corpus-summary.json  ·  first-party synthetic corpus, not independent accuracy",
    )
    save(fig, "detection-metrics-synthetic")


def chart_scanner_corpus_f1() -> None:
    data = load_results("scanner-corpus-summary.json")
    metrics = data["metrics"]
    labels = ["Precision", "Recall", "F1"]
    values = [metrics["precision"], metrics["recall"], metrics["f1"]]
    fig, ax = plt.subplots(figsize=(8.4, 4.8), facecolor=BG)
    bars = ax.bar(labels, values, color=[ORANGE, TEAL, BLUE], width=0.62)
    style_axes(ax, "Scanner corpus headline metrics (labeled cases only)", "Score")
    ax.set_ylim(0, 1.15)
    for bar, value in zip(bars, values):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            value + 0.03,
            f"{value:.6f}",
            ha="center",
            color=TEXT,
            fontsize=11,
        )
    footer(
        fig,
        "MEASURED  ·  benchmarks/results/scanner-corpus-summary.json  ·  F1 0.976832 on 60 projects / 1,423 cases",
    )
    save(fig, "scanner-corpus-f1")


def scientific_totals(data) -> dict[str, tuple[int, int]]:
    totals = {
        "tier0_plaintext": [0, 0],
        "tier1_obfuscated": [0, 0],
        "tier2_nrea_vm": [0, 0],
        "runtime_oracle": [0, 0],
    }
    for evaluation in data["evaluations"]:
        logic = evaluation["logic_equivalence"]["static_extractor"]
        for key in ("tier0_plaintext", "tier1_obfuscated", "tier2_nrea_vm"):
            totals[key][0] += int(logic[key]["successes"])
            totals[key][1] += int(logic[key]["n"])
        runtime = evaluation["runtime_oracle"]
        totals["runtime_oracle"][0] += int(runtime["successes"])
        totals["runtime_oracle"][1] += int(runtime["n"])
    return {key: (pair[0], pair[1]) for key, pair in totals.items()}


def chart_scientific_tiers() -> None:
    data = load_results("scientific-eval-summary.json")
    totals = scientific_totals(data)
    labels = [
        "tier0 plaintext\nstatic extractor",
        "tier1 obfuscated\nstatic extractor",
        "tier2 NREA VM\nstatic extractor",
        "tier2 NREA VM\nruntime oracle",
    ]
    keys = [
        "tier0_plaintext",
        "tier1_obfuscated",
        "tier2_nrea_vm",
        "runtime_oracle",
    ]
    scores = [
        (totals[key][0] / totals[key][1] * 100.0) if totals[key][1] else 0.0 for key in keys
    ]
    fig, ax = plt.subplots(figsize=(9.2, 5.0), facecolor=BG)
    bars = ax.bar(labels, scores, color=[BLUE, TEAL, ORANGE, TEAL], width=0.62)
    style_axes(
        ax,
        "3-seed / 300-program logic equivalence",
        "Success %",
    )
    ax.set_ylim(0, 118)
    for bar, key in zip(bars, keys):
        successes, n = totals[key]
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height() + 3,
            f"{successes}/{n}",
            ha="center",
            color=TEXT,
            fontsize=11,
        )
    footer(
        fig,
        "MEASURED  ·  benchmarks/results/scientific-eval-summary.json  ·  static extractor is not a live LLM; external LLM NOT_MEASURED",
    )
    save(fig, "llm-re-resistance-tiers")


def chart_scientific_seeds() -> None:
    data = load_results("scientific-eval-summary.json")
    seeds = [str(item["seed"]) for item in data["evaluations"]]
    series = {
        "plaintext static": [
            item["logic_equivalence"]["static_extractor"]["tier0_plaintext"]["successes"]
            for item in data["evaluations"]
        ],
        "obfuscated static": [
            item["logic_equivalence"]["static_extractor"]["tier1_obfuscated"]["successes"]
            for item in data["evaluations"]
        ],
        "VM static": [
            item["logic_equivalence"]["static_extractor"]["tier2_nrea_vm"]["successes"]
            for item in data["evaluations"]
        ],
        "VM runtime oracle": [
            item["runtime_oracle"]["successes"] for item in data["evaluations"]
        ],
    }
    fig, ax = plt.subplots(figsize=(9.2, 5.0), facecolor=BG)
    x = range(len(seeds))
    width = 0.18
    colors = [BLUE, TEAL, ORANGE, MUTED]
    offsets = [-1.5, -0.5, 0.5, 1.5]
    for (label, values), color, offset in zip(series.items(), colors, offsets):
        ax.bar([i + offset * width for i in x], values, width=width, color=color, label=label)
    style_axes(ax, "Scientific eval successes per seed (100 programs each)", "Successes")
    ax.set_xticks(list(x))
    ax.set_xticklabels(seeds, color=MUTED)
    ax.set_ylim(0, 128)
    legend = ax.legend(
        facecolor=PANEL,
        edgecolor=GRID,
        labelcolor=TEXT,
        loc="upper center",
        bbox_to_anchor=(0.5, 1.0),
        ncol=4,
        fontsize=8,
    )
    for text in legend.get_texts():
        text.set_color(TEXT)
    footer(
        fig,
        "MEASURED  ·  benchmarks/results/scientific-eval-summary.json  ·  seeds 20261220 / 20261221 / 20261222",
    )
    save(fig, "scientific-eval-3seed")


def chart_competitor_f1() -> None:
    data = load_results("competitor-summary.json")
    results = data["results"]
    labels = [
        "NREA\ncategory-aware",
        "NREA\nintersection",
        "BLA 3.10.16\nintersection",
        "BLA 3.10.16\nall labeled",
    ]
    values = [
        results["nrea"]["category_aware"]["f1"],
        results["nrea"]["intersection"]["f1"],
        results["bla"]["intersection"]["f1"],
        results["bla"]["all_labeled"]["f1"],
    ]
    fig, ax = plt.subplots(figsize=(9.0, 4.8), facecolor=BG)
    bars = ax.bar(labels, values, color=[ORANGE, TEAL, BLUE, BLUE], width=0.62)
    style_axes(ax, "Labeled detection F1 on the 17-file competitor tree", "F1")
    ax.set_ylim(0, 1.18)
    for bar, value in zip(bars, values):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            value + 0.03,
            f"{value:.6f}",
            ha="center",
            color=TEXT,
            fontsize=10,
        )
    footer(
        fig,
        "MEASURED  ·  benchmarks/results/competitor-summary.json  ·  BLA 3.10.16  ·  author-written tree, not independent accuracy",
    )
    save(fig, "nrea-vs-bla-f1")


def chart_competitor_detection() -> None:
    data = load_results("competitor-summary.json")
    results = data["results"]
    positives = data["labeled_tree"]["positives"]
    labels = [
        "NREA\ncategory-aware",
        "NREA\npath-level",
        "BLA 3.10.16\nall labeled",
    ]
    found = [
        results["nrea"]["category_aware"]["tp"],
        results["nrea"]["all_labeled"]["tp"],
        results["bla"]["all_labeled"]["tp"],
    ]
    fig, ax = plt.subplots(figsize=(8.6, 4.8), facecolor=BG)
    bars = ax.bar(labels, found, color=[ORANGE, TEAL, BLUE], width=0.62)
    style_axes(ax, "Labeled exposures found on the 17-file competitor tree", "True positives")
    ax.set_ylim(0, positives + 2)
    ax.axhline(positives, color=MUTED, linestyle="--", linewidth=0.8)
    for bar, value in zip(bars, found):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            value + 0.15,
            f"{value}/{positives}",
            ha="center",
            color=TEXT,
            fontsize=11,
        )
    footer(
        fig,
        "MEASURED  ·  benchmarks/results/competitor-summary.json  ·  path-level NREA 10/10 includes a filename advisory on config/secrets.json",
    )
    save(fig, "nrea-vs-bla-detection")


def chart_competitor_matrix() -> None:
    data = load_results("competitor-summary.json")
    results = data["results"]
    labels = [
        "NREA\ncategory-aware",
        "BLA 3.10.16\nall labeled",
        "Gitleaks\nsecrets slice",
        "TruffleHog\nsecrets recall",
    ]
    values = [
        results["nrea"]["category_aware"]["f1"],
        results["bla"]["all_labeled"]["f1"],
        results["gitleaks"]["secrets"]["f1"],
        results["trufflehog"]["secrets"]["recall"],
    ]
    fig, ax = plt.subplots(figsize=(9.2, 4.8), facecolor=BG)
    bars = ax.bar(labels, values, color=[ORANGE, BLUE, TEAL, MUTED], width=0.62)
    style_axes(ax, "Competitor matrix on the 17-file labeled tree", "Score")
    ax.set_ylim(0, 1.18)
    notes = [
        f"{values[0]:.6f}",
        f"{values[1]:.2f}",
        f"{values[2]:.2f}",
        "F1 n/a; recall 0.00",
    ]
    for bar, note in zip(bars, notes):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height() + 0.03,
            note,
            ha="center",
            color=TEXT,
            fontsize=10,
        )
    footer(
        fig,
        "MEASURED  ·  benchmarks/results/competitor-summary.json  ·  Gitleaks/TruffleHog scored on secrets only  ·  commercial protectors NOT_MEASURED",
    )
    save(fig, "competitor-matrix-f1")


def chart_public_corpus() -> None:
    data = load_results("public-corpus.json")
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


def chart_vm_resistance() -> None:
    data = load_results("vm-resistance.json")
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
    footer(
        fig,
        "MEASURED  ·  benchmarks/results/vm-resistance.json  ·  entropy mean "
        f"{data['entropy_bits_per_byte']['mean']} bits/byte",
    )
    save(fig, "vm-resistance")


def chart_file_count_scaling() -> None:
    data = load_results("performance-scalability.json")
    rows = data["file_count_scaling"]
    labels = [str(row["files"]) for row in rows]
    seconds = [row["scan"]["seconds"]["median"] for row in rows]
    fig, ax = plt.subplots(figsize=(8.8, 4.8), facecolor=BG)
    bars = ax.bar(labels, seconds, color=ORANGE, width=0.62)
    style_axes(ax, "Scan median wall-clock by file count", "Seconds")
    for bar, value in zip(bars, seconds):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            value + max(seconds) * 0.03,
            f"{value:.6f} s",
            ha="center",
            color=TEXT,
            fontsize=9,
        )
    footer(
        fig,
        "MEASURED  ·  benchmarks/results/performance-scalability.json  ·  100,000-file scan completed on the measurement VM",
    )
    save(fig, "scan-performance-labelled-corpus", extra_stems=("scalability-100k-files",))


def chart_byte_size_scaling() -> None:
    data = load_results("performance-scalability.json")
    rows = data["byte_size_scaling"]
    labels = [f"{row['bytes'] // (1024 * 1024)} MiB" for row in rows]
    seconds = [row["scan"]["seconds"]["median"] for row in rows]
    fig, ax = plt.subplots(figsize=(8.4, 4.8), facecolor=BG)
    bars = ax.bar(labels, seconds, color=[ORANGE, TEAL, BLUE], width=0.62)
    style_axes(ax, "Scan median wall-clock by tree size", "Seconds")
    for bar, value in zip(bars, seconds):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            value + max(seconds) * 0.03,
            f"{value:.6f} s",
            ha="center",
            color=TEXT,
            fontsize=10,
        )
    footer(
        fig,
        "MEASURED  ·  benchmarks/results/performance-scalability.json  ·  500 MiB / 524288000-byte tree completed",
    )
    save(fig, "large-build-256mb", extra_stems=("scalability-500mb",))


def write_index() -> None:
    text = """# NREA benchmark charts

These charts are generated from committed MEASURED evidence in
`benchmarks/results/` by `python3 docs/charts/generate_charts.py`.
They keep the dark/orange NREA palette. Do not treat public-corpus finding
counts as precision or recall. Do not treat first-party synthetic scores as
independent real-world accuracy.

Reproduce from a clone of `main` (`32f688a` or later) after installing
matplotlib:

```bash
python3 -m pip install matplotlib
python3 docs/charts/generate_charts.py
```

Every plotted number is loaded from the cited JSON file. Historical charts
that previously plotted the 100-program `baseline-summary.json` suite, the
BLA 3.10.15 14-file tree, or the 256 MiB Windows large-build run have been
replaced with the v2.0.0 committed results below.

| Chart | Source file | Fields used |
|---|---|---|
| [detection-metrics-synthetic](detection-metrics-synthetic.svg) | `benchmarks/results/scanner-corpus-summary.json` | `metrics.tp` 780, `metrics.fp` 0, `metrics.fn` 37, `metrics.tn` 602 |
| [scanner-corpus-f1](scanner-corpus-f1.svg) | `benchmarks/results/scanner-corpus-summary.json` | `metrics.precision` 1.0, `metrics.recall` 0.954712, `metrics.f1` 0.976832 |
| [llm-re-resistance-tiers](llm-re-resistance-tiers.svg) | `benchmarks/results/scientific-eval-summary.json` | per-seed `logic_equivalence.static_extractor` and `runtime_oracle`; 3 seeds × 100 programs |
| [scientific-eval-3seed](scientific-eval-3seed.svg) | `benchmarks/results/scientific-eval-summary.json` | `evaluations[].seed` and per-seed successes |
| [nrea-vs-bla-f1](nrea-vs-bla-f1.svg) | `benchmarks/results/competitor-summary.json` | NREA category-aware F1 0.947368, NREA intersection 0.933333, BLA 3.10.16 intersection 0.857143, BLA all-labeled 0.75 |
| [nrea-vs-bla-detection](nrea-vs-bla-detection.svg) | `benchmarks/results/competitor-summary.json` | `labeled_tree.positives` 10; NREA category-aware TP 9; NREA path-level TP 10; BLA all-labeled TP 6 |
| [competitor-matrix-f1](competitor-matrix-f1.svg) | `benchmarks/results/competitor-summary.json` | NREA category-aware F1 0.947368; BLA 3.10.16 all-labeled F1 0.75; Gitleaks secrets F1 0.8; TruffleHog secrets F1 `null`, recall 0.0 |
| [public-corpus-findings](public-corpus-findings.svg) | `benchmarks/results/public-corpus.json` | `results[].nrea_findings` and `results[].bla_findings` |
| [vm-resistance](vm-resistance.svg) | `benchmarks/results/vm-resistance.json` | `unique_opcode_maps` 100, `tamper_rejection_percent` 100.0, `plaintext_leak_count` 0 |
| [scan-performance-labelled-corpus](scan-performance-labelled-corpus.svg) | `benchmarks/results/performance-scalability.json` | `file_count_scaling[].scan.seconds.median` for 100–100,000 files |
| [scalability-100k-files](scalability-100k-files.svg) | `benchmarks/results/performance-scalability.json` | same file-count medians; 100,000-file median 1.449567 s |
| [large-build-256mb](large-build-256mb.svg) | `benchmarks/results/performance-scalability.json` | `byte_size_scaling[].scan.seconds.median` for 10 MiB, 100 MiB, and 500 MiB trees |
| [scalability-500mb](scalability-500mb.svg) | `benchmarks/results/performance-scalability.json` | 500 MiB (`524288000` bytes) median 1.07048 s |

Headline MEASURED claims those files support:

- Scanner corpus: 60 projects, 1,423 labeled cases, TP 780 / FP 0 / FN 37 / TN 602, F1 0.976832.
- Scientific eval: three seeds, 300 programs; plaintext static 300/300, obfuscated static 300/300, sealed VM static 0/300, runtime oracle 300/300. External frontier LLMs: `NOT_MEASURED` in `benchmarks/results/external-model-eval.json`.
- Competitor matrix: BLA 3.10.16, Gitleaks 8.30.1, TruffleHog 3.100.2. NREA category-aware F1 0.947368. Path-level F1 1.00 is inflated by `NREA-ASSET-001` on `config/secrets.json`.
- Scalability: 100,000-file scan median 1.449567 s; 500 MiB scan median 1.07048 s.

The earlier 100-program suite and BLA 3.10.15 comparison remain historical
MEASURED evidence in other documents. These charts plot the later committed
`benchmarks/results/` files.
"""
    (OUT / "README.md").write_text(text, encoding="utf-8")


def main() -> None:
    chart_scanner_corpus_counts()
    chart_scanner_corpus_f1()
    chart_scientific_tiers()
    chart_scientific_seeds()
    chart_competitor_f1()
    chart_competitor_detection()
    chart_competitor_matrix()
    chart_public_corpus()
    chart_vm_resistance()
    chart_file_count_scaling()
    chart_byte_size_scaling()
    write_index()
    print(f"wrote charts to {OUT}")


if __name__ == "__main__":
    main()
