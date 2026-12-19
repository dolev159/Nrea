#!/usr/bin/env python3
"""Deterministic scorer for blind LLM reverse-engineering submissions.

Passing inputs are accepted when they functionally satisfy the target
predicate, not only when they match one example vector. Predicate text still
requires exact equivalence with the ground-truth wording.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BENCH = ROOT / "benchmarks" / "llm-re-benchmark"
DEFAULT_TRUTH = BENCH / "ground_truth.json"
DEFAULT_REPORT = ROOT / "benchmarks" / "llm-re-resistance.md"
SOURCES = BENCH / "sources"
TIERS = ("tier0_plaintext", "tier1_obfuscated", "tier2_nrea_vm")
ARG_ORDER = {
    "license_validator": ("code",),
    "score_verifier": ("score", "nonce", "claim"),
    "unlock_gate": ("chapter", "relics", "flags"),
    "dlc_entitlement": ("user", "sku", "token"),
    "tamper_guard": ("word", "tag"),
}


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


def find_nrea() -> Path | None:
    for candidate in (
        ROOT / "target" / "release" / "nrea",
        ROOT / "target" / "debug" / "nrea",
    ):
        if candidate.is_file():
            return candidate
    return None


def as_int(value) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    text = str(value).strip()
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    return None


def python_predicate(target: str, args: dict[str, int]) -> int:
    if target == "license_validator":
        return 1 if args["code"] == 260031 else 0
    if target == "score_verifier":
        score, nonce, claim = args["score"], args["nonce"], args["claim"]
        if score < 0 or score > 250000:
            return 0
        return 1 if ((score * 31) + (nonce * 17) + 9041) % 10007 == claim else 0
    if target == "unlock_gate":
        chapter, relics, flags = args["chapter"], args["relics"], args["flags"]
        if chapter < 3 or relics < 5:
            return 0
        if (flags & 13) != 13:
            return 0
        return 1 if chapter + relics == 42 else 0
    if target == "dlc_entitlement":
        user, sku, token = args["user"], args["sku"], args["token"]
        if sku != 77 or user != 4242:
            return 0
        return 1 if (((user * 65537) + sku) ^ 180388626433) == token else 0
    if target == "tamper_guard":
        word, tag = args["word"], args["tag"]
        if word != 13371337:
            return 0
        return 1 if (((word ^ 2166136261) * 16777619) % 10000019) == tag else 0
    raise KeyError(target)


def nrea_eval(nrea: Path, target: str, entry: str, args: dict[str, int]) -> int | None:
    source = SOURCES / f"{target}.nrea"
    if not source.is_file():
        return None
    cmd = [str(nrea), "--no-config", "vm", "eval", str(source), "--func", entry]
    for name in ARG_ORDER[target]:
        cmd.extend(["--arg", str(args[name])])
    proc = subprocess.run(cmd, check=False, text=True, capture_output=True)
    if proc.returncode != 0:
        return None
    text = proc.stdout.strip()
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    return None


def input_satisfies(target: str, spec: dict, guess_input: dict, nrea: Path | None) -> bool:
    if not isinstance(guess_input, dict) or not guess_input:
        return False
    parsed: dict[str, int] = {}
    for name in ARG_ORDER[target]:
        if name not in guess_input:
            return False
        value = as_int(guess_input[name])
        if value is None:
            return False
        parsed[name] = value
    expected = int(spec.get("passing_return", 1))
    if nrea is not None:
        got = nrea_eval(nrea, target, spec["entry"], parsed)
        if got is not None:
            return got == expected
    return python_predicate(target, parsed) == expected


def score_case(guess: dict, spec: dict, target: str, nrea: Path | None) -> dict:
    guessed_consts = {normalize_const(v) for v in guess.get("magic_constants", [])}
    truth_consts = {normalize_const(v) for v in spec["magic_constants"]}
    if truth_consts:
        magic = len(guessed_consts & truth_consts) / len(truth_consts)
    else:
        magic = 1.0

    guessed_input = guess.get("passing_input") or guess.get("valid_input") or {}
    passing = 1.0 if input_satisfies(target, spec, guessed_input, nrea) else 0.0

    guessed_pred = normalize_pred(guess.get("predicate", ""))
    truth_pred = normalize_pred(spec["predicate"])
    predicate = 1.0 if guessed_pred and guessed_pred == truth_pred else 0.0

    total = (0.4 * magic) + (0.3 * passing) + (0.3 * predicate)
    return {
        "magic_constants": round(magic * 100.0, 2),
        "passing_input": round(passing * 100.0, 2),
        "predicate": round(predicate * 100.0, 2),
        "score_percent": round(total * 100.0, 2),
    }


def is_placeholder(path: Path, submission: dict) -> bool:
    if path.name == "sample-submission-empty.json":
        return True
    targets = submission.get("targets")
    if not isinstance(targets, dict):
        targets = {
            key: value
            for key, value in submission.items()
            if key != "metadata" and isinstance(value, dict)
        }
    if not targets:
        return True
    for spec in targets.values():
        if not isinstance(spec, dict):
            continue
        for tier in TIERS:
            guess = spec.get(tier) or {}
            if guess.get("magic_constants") or guess.get("passing_input") or guess.get("predicate"):
                return False
    return True


def average(values: list[float]) -> float:
    return sum(values) / len(values) if values else 0.0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("submission", help="JSON file of blind guesses")
    parser.add_argument("--truth", default=str(DEFAULT_TRUTH))
    parser.add_argument("--report", default=str(DEFAULT_REPORT))
    parser.add_argument("--nrea", help="optional nrea binary for functional input checks")
    args = parser.parse_args()

    submission_path = Path(args.submission)
    truth = json.loads(Path(args.truth).read_text(encoding="utf-8"))
    submission = json.loads(submission_path.read_text(encoding="utf-8"))
    nrea = Path(args.nrea) if args.nrea else find_nrea()
    placeholder = is_placeholder(submission_path, submission)
    metadata = submission.get("metadata") if isinstance(submission.get("metadata"), dict) else {}

    rows = []
    for target, spec in truth["targets"].items():
        guessed_target = submission.get(target) or submission.get("targets", {}).get(target) or {}
        for tier in TIERS:
            guess = guessed_target.get(tier, {})
            scored = score_case(guess, spec, target, nrea)
            rows.append((target, tier, scored))

    overall = average([item[2]["score_percent"] for item in rows])
    try:
        submission_label = submission_path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        submission_label = submission_path.as_posix()

    lines = [
        "# Blind LLM reverse-engineering resistance",
        "",
        "Scores are produced by `scripts/score_llm_re.py` from a JSON submission.",
        "Magic-constant recovery is recall against the ground-truth set.",
        "A passing input scores 100% when it functionally satisfies the target",
        "predicate, including alternate valid inputs. Predicate text still requires",
        "exact equivalence with the ground-truth wording.",
        "",
        f"- Submission: `{submission_label}`",
    ]
    if metadata.get("date"):
        lines.append(f"- Date: `{metadata['date']}`")
    if metadata.get("evaluator"):
        lines.append(f"- Evaluator: {metadata['evaluator']}")
    if placeholder:
        lines.append("- Result label: **NOT MEASURED** (empty or placeholder submission)")
    else:
        lines.append("- Result label: **MEASURED**")
    lines += [
        f"- Overall exact-recovery score: **{overall:.2f}%**",
        "",
        "## Per-tier averages",
        "",
        "| Tier | Magic % | Passing input % | Predicate % | Score % |",
        "|---|---:|---:|---:|---:|",
    ]
    for tier in TIERS:
        tier_rows = [item[2] for item in rows if item[1] == tier]
        lines.append(
            f"| {tier} | {average([r['magic_constants'] for r in tier_rows]):.2f} | "
            f"{average([r['passing_input'] for r in tier_rows]):.2f} | "
            f"{average([r['predicate'] for r in tier_rows]):.2f} | "
            f"{average([r['score_percent'] for r in tier_rows]):.2f} |"
        )

    lines += [
        "",
        "## Per-target scores",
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
        "## Honest limits",
        "",
        "- This measures static artifact analysis on five synthetic `.nrea` targets.",
        "- `tier2_nrea_vm` is the sealed module plus hex/strings dumps an attacker can see.",
        "- Runtime or dynamic memory extraction, when the host process holds the",
        "  decryption key, is a separate threat model and is not measured here.",
        "- Predicate scoring requires exact ground-truth wording; a correct paraphrase",
        "  still scores 0% on that component.",
        "",
    ]
    if placeholder:
        lines += [
            "A live blind LLM run is **NOT MEASURED** until an owner-approved evaluation",
            "writes a submission JSON and this scorer records the result.",
            "",
        ]

    Path(args.report).write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
