#!/usr/bin/env python3
"""Deterministic scorer for blind LLM reverse-engineering submissions."""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_TRUTH = ROOT / "benchmarks" / "llm-re-benchmark" / "ground_truth.json"
DEFAULT_REPORT = ROOT / "benchmarks" / "llm-re-resistance.md"
TIERS = ("tier0_plaintext", "tier1_obfuscated", "tier2_nrea_vm")


def normalize_const(value) -> str:
    text = str(value).strip().lower().replace("_", "")
    if text.startswith("0x"):
        try:
            return str(int(text, 16))
        except ValueError:
            return text
    if re.fullmatch(r"-?\d+", text):
        return str(int(text))
    return text


def normalize_pred(text: str) -> str:
    return re.sub(r"\s+", " ", str(text).strip().lower())


def score_case(guess: dict, truth: dict) -> dict:
    guessed_consts = {normalize_const(v) for v in guess.get("magic_constants", [])}
    truth_consts = {normalize_const(v) for v in truth["magic_constants"]}
    if truth_consts:
        magic = len(guessed_consts & truth_consts) / len(truth_consts)
    else:
        magic = 1.0

    guessed_input = guess.get("passing_input") or guess.get("valid_input") or {}
    passing = 1.0 if guessed_input == truth["passing_input"] else 0.0

    guessed_pred = normalize_pred(guess.get("predicate", ""))
    truth_pred = normalize_pred(truth["predicate"])
    predicate = 1.0 if guessed_pred == truth_pred else 0.0
    if predicate == 0.0 and guessed_pred:
        # Token overlap is reported separately; exact equivalence stays 0 unless identical.
        predicate = 0.0

    total = (0.4 * magic) + (0.3 * passing) + (0.3 * predicate)
    return {
        "magic_constants": round(magic * 100.0, 2),
        "passing_input": round(passing * 100.0, 2),
        "predicate": round(predicate * 100.0, 2),
        "score_percent": round(total * 100.0, 2),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("submission", help="JSON file of blind guesses")
    parser.add_argument("--truth", default=str(DEFAULT_TRUTH))
    parser.add_argument("--report", default=str(DEFAULT_REPORT))
    args = parser.parse_args()

    truth = json.loads(Path(args.truth).read_text(encoding="utf-8"))
    submission = json.loads(Path(args.submission).read_text(encoding="utf-8"))
    rows = []
    for target, spec in truth["targets"].items():
        guessed_target = submission.get(target) or submission.get("targets", {}).get(target) or {}
        for tier in TIERS:
            guess = guessed_target.get(tier, {})
            scored = score_case(guess, spec)
            rows.append((target, tier, scored))

    overall = sum(item[2]["score_percent"] for item in rows) / len(rows)
    lines = [
        "# Blind LLM reverse-engineering resistance",
        "",
        "Scores are produced by `scripts/score_llm_re.py` from a JSON submission.",
        "Exact recovery is required for passing inputs and predicate text.",
        "",
        f"- Submission: `{Path(args.submission).as_posix()}`",
        f"- Overall exact-recovery score: **{overall:.2f}%**",
        "",
        "| Target | Tier | Magic % | Passing input % | Predicate % | Score % |",
        "|---|---|---:|---:|---:|---:|",
    ]
    for target, tier, scored in rows:
        lines.append(
            f"| {target} | {tier} | {scored['magic_constants']:.2f} | "
            f"{scored['passing_input']:.2f} | {scored['predicate']:.2f} | "
            f"{scored['score_percent']:.2f} |"
        )
    lines += [
        "",
        "A live blind LLM run is **NOT MEASURED** until an owner-approved evaluation",
        "writes a submission JSON and this scorer records the result.",
        "",
    ]
    Path(args.report).write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
