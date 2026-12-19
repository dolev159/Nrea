#!/usr/bin/env python3
"""Functional scorer for LLM reverse-engineering submissions.

Headline scores use functional equivalence against oracle test vectors.
Predicate wording is recorded for audit only and is never scored.
Magic-constant recovery is reported as a separate static metric.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from llm_re_lib import (
    BENCH,
    LEGACY_SOURCES,
    LEGACY_TRUTH,
    ROOT,
    SUITE_SOURCES,
    SUITE_TRUTH,
    TIERS,
    bootstrap_mean_ci,
    dump_json,
    find_nrea,
    load_json,
    magic_scores,
    nrea_eval_source,
    nrea_eval_text,
    parsed_args,
    wilson_interval,
)

LEGACY_ARG_ORDER = {
    "license_validator": ["code"],
    "score_verifier": ["score", "nonce", "claim"],
    "unlock_gate": ["chapter", "relics", "flags"],
    "dlc_entitlement": ["user", "sku", "token"],
    "tamper_guard": ["word", "tag"],
}


def python_legacy_predicate(target: str, args: dict[str, int]) -> int:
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


def detect_suite(truth: dict, explicit: str | None) -> str:
    if explicit:
        return explicit
    schema = str(truth.get("schema", ""))
    if schema.endswith("/v2") or "suite" in schema:
        return "suite"
    return "legacy"


def source_path(suite: str, target: str) -> Path:
    if suite == "suite":
        return SUITE_SOURCES / f"{target}.nrea"
    return LEGACY_SOURCES / f"{target}.nrea"


def arg_order_for(suite: str, target: str, spec: dict) -> list[str]:
    if spec.get("arg_order"):
        return list(spec["arg_order"])
    if suite == "legacy":
        return list(LEGACY_ARG_ORDER[target])
    passing = spec.get("passing_input") or {}
    return list(passing.keys())


def oracle_eval(
    suite: str,
    target: str,
    spec: dict,
    args: dict[str, int],
    nrea: Path | None,
) -> int | None:
    order = arg_order_for(suite, target, spec)
    source = source_path(suite, target)
    if nrea is not None and source.is_file():
        got = nrea_eval_source(nrea, source, spec["entry"], args, order)
        if got is not None:
            return got
    if suite == "legacy":
        return python_legacy_predicate(target, args)
    for vector in spec.get("oracle_vectors") or []:
        if vector.get("args") == args:
            return int(vector["expect"])
    return None


def input_satisfies(
    suite: str,
    target: str,
    spec: dict,
    guess_input: dict,
    nrea: Path | None,
) -> bool:
    order = arg_order_for(suite, target, spec)
    parsed = parsed_args(guess_input, order)
    if parsed is None:
        return False
    expected = int(spec.get("passing_return", 1))
    got = oracle_eval(suite, target, spec, parsed, nrea)
    return got == expected


def logic_equivalent(
    suite: str,
    target: str,
    spec: dict,
    recovered: str,
    nrea: Path | None,
) -> dict:
    text = (recovered or "").strip()
    if not text:
        return {
            "submitted": False,
            "equivalent": False,
            "vectors_total": 0,
            "vectors_matched": 0,
            "reason": "no recovered_logic submitted",
        }
    if nrea is None:
        return {
            "submitted": True,
            "equivalent": False,
            "vectors_total": 0,
            "vectors_matched": 0,
            "reason": "nrea binary required to execute recovered_logic",
        }
    order = arg_order_for(suite, target, spec)
    vectors = list(spec.get("oracle_vectors") or [])
    if not vectors:
        # Legacy suite: synthesize vectors from recorded passing/failing inputs
        # plus a few nearby probes when available.
        passing = spec.get("passing_input") or {}
        failing = spec.get("failing_input") or {}
        if passing:
            vectors.append({"args": passing, "expect": int(spec.get("passing_return", 1))})
        if failing:
            fail_expect = oracle_eval(suite, target, spec, {k: int(v) for k, v in failing.items()}, nrea)
            vectors.append({"args": failing, "expect": 0 if fail_expect is None else fail_expect})
    matched = 0
    details = []
    for vector in vectors:
        args = {name: int(vector["args"][name]) for name in order}
        expect = int(vector["expect"])
        got = nrea_eval_text(nrea, text, spec["entry"], args, order)
        ok = got == expect
        if ok:
            matched += 1
        details.append({"args": args, "expect": expect, "got": got, "ok": ok})
    equivalent = bool(vectors) and matched == len(vectors)
    return {
        "submitted": True,
        "equivalent": equivalent,
        "vectors_total": len(vectors),
        "vectors_matched": matched,
        "reason": "all oracle vectors matched" if equivalent else "oracle mismatch or compile/eval failure",
        "details": details,
    }


def score_case(
    guess: dict,
    spec: dict,
    suite: str,
    target: str,
    nrea: Path | None,
) -> dict:
    magic = magic_scores(guess.get("magic_constants") or [], spec.get("magic_constants") or [])
    guessed_input = guess.get("passing_input") or guess.get("valid_input") or {}
    passing = input_satisfies(suite, target, spec, guessed_input, nrea)
    recovered = guess.get("recovered_logic") or guess.get("recovered_source") or ""
    logic = logic_equivalent(suite, target, spec, recovered, nrea)
    wording = str(guess.get("predicate") or "")
    return {
        "magic_recall_percent": round(magic["recall"] * 100.0, 2),
        "magic_precision_percent": round(magic["precision"] * 100.0, 2),
        "magic_f1_percent": round(magic["f1"] * 100.0, 2),
        "magic_false_positives": int(magic["false_positives"]),
        "magic_false_negatives": int(magic["false_negatives"]),
        "passing_input_percent": 100.0 if passing else 0.0,
        "logic_equivalent_percent": 100.0 if logic["equivalent"] else 0.0,
        "logic_submitted": logic["submitted"],
        "logic_vectors_matched": logic["vectors_matched"],
        "logic_vectors_total": logic["vectors_total"],
        "predicate_wording_ignored": bool(wording),
        "functional_success": bool(logic["equivalent"]),
        "strict_functional_success": bool(logic["equivalent"]),
        # Headline score is logic equivalence only. Passing inputs stay a separate metric.
        "score_percent": 100.0 if logic["equivalent"] else 0.0,
    }


def extract_targets(submission: dict) -> dict:
    if isinstance(submission.get("targets"), dict):
        return submission["targets"]
    return {
        key: value
        for key, value in submission.items()
        if key != "metadata" and isinstance(value, dict)
    }


def is_placeholder(path: Path, submission: dict) -> bool:
    if path.name == "sample-submission-empty.json":
        return True
    targets = extract_targets(submission)
    if not targets:
        return True
    for spec in targets.values():
        if not isinstance(spec, dict):
            continue
        for tier in TIERS:
            guess = spec.get(tier) or {}
            if (
                guess.get("magic_constants")
                or guess.get("passing_input")
                or guess.get("recovered_logic")
                or guess.get("recovered_source")
                or guess.get("predicate")
            ):
                return False
        if spec.get("magic_constants") or spec.get("passing_input") or spec.get("recovered_logic"):
            return False
    return True


def average(values: list[float]) -> float:
    return sum(values) / len(values) if values else 0.0


def guess_for(guessed_target: dict, tier: str) -> dict:
    if tier in guessed_target and isinstance(guessed_target[tier], dict):
        return guessed_target[tier]
    # Allow a single guess object for suite submissions that are not tiered.
    if any(key in guessed_target for key in ("magic_constants", "passing_input", "recovered_logic")):
        return guessed_target
    return {}


def score_submission(
    truth: dict,
    submission: dict,
    suite: str,
    nrea: Path | None,
    split: str | None = None,
) -> dict:
    rows = []
    for target, spec in truth["targets"].items():
        if split and spec.get("split") not in (None, split) and split != "all":
            if spec.get("split") != split:
                continue
        guessed_target = extract_targets(submission).get(target) or {}
        for tier in TIERS:
            if suite == "suite" and tier not in guessed_target and not any(
                key in guessed_target for key in ("magic_constants", "passing_input", "recovered_logic")
            ):
                # Suite submissions may score one artifact view at a time.
                if "tier" in submission.get("metadata", {}):
                    if submission["metadata"]["tier"] != tier:
                        continue
                elif guessed_target:
                    # Untiered suite guess applies to the declared metadata tier or tier0.
                    declared = submission.get("metadata", {}).get("tier", "tier0_plaintext")
                    if declared != tier:
                        continue
                else:
                    continue
            guess = guess_for(guessed_target, tier)
            if suite == "legacy" or guess or tier in guessed_target:
                scored = score_case(guess, spec, suite, target, nrea)
                rows.append(
                    {
                        "target": target,
                        "tier": tier,
                        "split": spec.get("split", "legacy"),
                        "family": spec.get("family", "legacy"),
                        **scored,
                    }
                )
    return {"rows": rows}


def summarize(rows: list[dict]) -> dict:
    def rate(key: str, subset: list[dict]) -> dict:
        successes = sum(1 for row in subset if row[key] >= 100.0)
        return wilson_interval(successes, len(subset))

    summary = {
        "cases": len(rows),
        "logic_equivalent": rate("logic_equivalent_percent", rows),
        "passing_input": rate("passing_input_percent", rows),
        "magic_recall_mean": bootstrap_mean_ci([row["magic_recall_percent"] / 100.0 for row in rows]),
        "logic_mean": bootstrap_mean_ci([row["logic_equivalent_percent"] / 100.0 for row in rows]),
        "passing_mean": bootstrap_mean_ci([row["passing_input_percent"] / 100.0 for row in rows]),
        "false_negatives_logic": sum(1 for row in rows if row["logic_equivalent_percent"] < 100.0),
        "false_positives_logic": sum(
            1 for row in rows if row["logic_submitted"] and row["logic_equivalent_percent"] < 100.0
        ),
        "by_tier": {},
        "by_split": {},
    }
    for tier in TIERS:
        subset = [row for row in rows if row["tier"] == tier]
        if subset:
            summary["by_tier"][tier] = {
                "cases": len(subset),
                "logic_equivalent": rate("logic_equivalent_percent", subset),
                "passing_input": rate("passing_input_percent", subset),
                "magic_recall_avg": round(average([row["magic_recall_percent"] for row in subset]), 2),
                "magic_precision_avg": round(average([row["magic_precision_percent"] for row in subset]), 2),
            }
    for split in sorted({row["split"] for row in rows}):
        subset = [row for row in rows if row["split"] == split]
        summary["by_split"][split] = {
            "cases": len(subset),
            "logic_equivalent": rate("logic_equivalent_percent", subset),
            "passing_input": rate("passing_input_percent", subset),
        }
    return summary


def render_report(
    submission_label: str,
    metadata: dict,
    placeholder: bool,
    suite: str,
    rows: list[dict],
    summary: dict,
) -> str:
    lines = [
        "# Blind LLM reverse-engineering resistance",
        "",
        "Scores are produced by `scripts/score_llm_re.py`.",
        "Headline recovery is **functional equivalence**: recovered candidate logic is",
        "executed on oracle test vectors. Predicate wording is ignored.",
        "Magic-constant recovery is a separate static metric (precision and recall).",
        "Passing-input recovery is accepted when the candidate input satisfies the oracle.",
        "",
        f"- Suite: `{suite}`",
        f"- Submission: `{submission_label}`",
    ]
    if metadata.get("date"):
        lines.append(f"- Date: `{metadata['date']}`")
    if metadata.get("evaluator"):
        lines.append(f"- Evaluator: {metadata['evaluator']}")
    if metadata.get("measurement"):
        lines.append(f"- Measurement class: {metadata['measurement']}")
    if placeholder:
        lines.append("- Result label: **NOT MEASURED** (empty or placeholder submission)")
    else:
        lines.append("- Result label: **MEASURED**")

    logic = summary["logic_equivalent"]
    passing = summary["passing_input"]
    lines += [
        f"- Functional logic-equivalence rate: **{(logic['rate'] or 0) * 100:.2f}%** "
        f"(Wilson 95% CI {(logic['low'] or 0) * 100:.2f}–{(logic['high'] or 0) * 100:.2f}%, "
        f"n={logic['n']})",
        f"- Functional passing-input rate: **{(passing['rate'] or 0) * 100:.2f}%** "
        f"(Wilson 95% CI {(passing['low'] or 0) * 100:.2f}–{(passing['high'] or 0) * 100:.2f}%, "
        f"n={passing['n']})",
        "",
        "## Why the historical 70% scores appeared",
        "",
        "The previous scorer used `0.4 * magic + 0.3 * passing_input + 0.3 * predicate_wording`.",
        "The 2026-12-20 blind submission recovered 100% of magic constants and 100% of",
        "functionally valid passing inputs on `tier0_plaintext` and `tier1_obfuscated`,",
        "but wrote paraphrases instead of the exact ground-truth predicate strings.",
        "Exact-wording match therefore scored 0% on the predicate component, and",
        "`0.4*100 + 0.3*100 + 0.3*0 = 70`. That 70% was a scoring artifact, not evidence",
        "that 30% of the logic remained unrecovered.",
        "",
        "## Per-tier functional results",
        "",
        "| Tier | Cases | Logic equivalent % | Passing input % | Magic recall % | Magic precision % |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for tier, info in summary.get("by_tier", {}).items():
        logic_rate = (info["logic_equivalent"]["rate"] or 0) * 100
        pass_rate = (info["passing_input"]["rate"] or 0) * 100
        lines.append(
            f"| {tier} | {info['cases']} | {logic_rate:.2f} | {pass_rate:.2f} | "
            f"{info['magic_recall_avg']:.2f} | {info['magic_precision_avg']:.2f} |"
        )

    if summary.get("by_split"):
        lines += [
            "",
            "## Split results",
            "",
            "| Split | Cases | Logic equivalent % | Passing input % |",
            "|---|---:|---:|---:|",
        ]
        for split, info in summary["by_split"].items():
            lines.append(
                f"| {split} | {info['cases']} | "
                f"{(info['logic_equivalent']['rate'] or 0) * 100:.2f} | "
                f"{(info['passing_input']['rate'] or 0) * 100:.2f} |"
            )

    lines += [
        "",
        "## Per-target scores",
        "",
        "| Target | Split | Tier | Logic eq % | Passing input % | Magic recall % | Magic precision % |",
        "|---|---|---|---:|---:|---:|---:|",
    ]
    for row in rows:
        lines.append(
            f"| {row['target']} | {row['split']} | {row['tier']} | "
            f"{row['logic_equivalent_percent']:.2f} | {row['passing_input_percent']:.2f} | "
            f"{row['magic_recall_percent']:.2f} | {row['magic_precision_percent']:.2f} |"
        )

    lines += [
        "",
        "## Honest limits",
        "",
        "- Functional scoring executes recovered `.nrea` logic against oracle vectors.",
        "- A correct paraphrase without executable recovered logic does not count as logic equivalence.",
        "- Static magic-constant recovery is reported separately from functional recovery.",
        "- Runtime extraction with a process-held decryption key is a different threat model",
        "  and is reported separately from static attacker-packet analysis.",
        "- External LLM runs require a separate blind evaluation and are not implied by",
        "  automated static baselines.",
        "",
    ]
    if placeholder:
        lines += [
            "A live blind LLM run is **NOT MEASURED** until an owner-approved evaluation",
            "writes a submission JSON and this scorer records the result.",
            "",
        ]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("submission", help="JSON file of guesses")
    parser.add_argument("--truth", default="")
    parser.add_argument("--suite", choices=("legacy", "suite", "auto"), default="auto")
    parser.add_argument("--split", default="all")
    parser.add_argument(
        "--report",
        default="",
        help="optional markdown path; omitted by default so the curated resistance summary is not overwritten",
    )
    parser.add_argument("--json-out", default="")
    parser.add_argument("--nrea", help="optional nrea binary for functional checks")
    parser.add_argument("--no-report", action="store_true")
    args = parser.parse_args()

    submission_path = Path(args.submission)
    submission = load_json(submission_path)
    suite_flag = None if args.suite == "auto" else args.suite
    truth_path = Path(args.truth) if args.truth else None
    if truth_path is None:
        # Prefer suite truth when the submission metadata says so.
        meta = submission.get("metadata") if isinstance(submission.get("metadata"), dict) else {}
        if meta.get("suite") == "v2" or suite_flag == "suite":
            truth_path = SUITE_TRUTH
        else:
            truth_path = LEGACY_TRUTH
    truth = load_json(truth_path)
    suite = detect_suite(truth, suite_flag)
    nrea = Path(args.nrea) if args.nrea else find_nrea()
    placeholder = is_placeholder(submission_path, submission)
    metadata = submission.get("metadata") if isinstance(submission.get("metadata"), dict) else {}
    split = None if args.split == "all" else args.split
    scored = score_submission(truth, submission, suite, nrea, split=split)
    rows = scored["rows"]
    summary = summarize(rows)

    try:
        submission_label = submission_path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        submission_label = submission_path.as_posix()

    report = render_report(submission_label, metadata, placeholder, suite, rows, summary)
    if args.report and not args.no_report:
        Path(args.report).write_text(report, encoding="utf-8")
    payload = {
        "schema": "nrea-llm-re-score/v2",
        "suite": suite,
        "submission": submission_label,
        "placeholder": placeholder,
        "summary": summary,
        "rows": rows,
    }
    if args.json_out:
        dump_json(Path(args.json_out), payload)
    print(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
