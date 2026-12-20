#!/usr/bin/env python3
"""Prepare attacker packets and record external-model evaluation status.

This harness never calls a paid or frontier model. If no scored submission is
supplied, every named external model is marked NOT_MEASURED.
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from status import EVALUATED, NOT_MEASURED, classify_submission

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUT = ROOT / "benchmarks" / "results" / "external-model-eval.json"

FRONTIER_MODELS = (
    {"id": "openai-frontier", "label": "OpenAI frontier LLM"},
    {"id": "anthropic-frontier", "label": "Anthropic frontier LLM"},
    {"id": "google-frontier", "label": "Google frontier LLM"},
    {"id": "xai-frontier", "label": "xAI frontier LLM"},
)


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite-dir", type=Path, default=ROOT / "benchmarks" / "raw" / "scientific-eval")
    parser.add_argument("--submission", type=Path, default=None)
    parser.add_argument("--json-out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args()

    packet = args.suite_dir / "attacker_packet_README.txt"
    args.suite_dir.mkdir(parents=True, exist_ok=True)
    packet.write_text(
        "Attacker packet policy\n"
        "- Ground truth stays outside this packet.\n"
        "- Held-out programs must not be used for training or prompt tuning.\n"
        "- Score with functional equivalence, not wording match.\n",
        encoding="utf-8",
    )

    submission = None
    submission_status = NOT_MEASURED
    if args.submission and args.submission.is_file():
        submission = json.loads(args.submission.read_text(encoding="utf-8"))
        submission_status = classify_submission(submission)

    models = []
    for model in FRONTIER_MODELS:
        models.append(
            {
                **model,
                "status": NOT_MEASURED,
                "reason": "No authorized external frontier-model run was executed in this campaign wave.",
                "logic_equivalence": None,
                "passing_input": None,
            }
        )

    payload = {
        "schema": "nrea-external-model-eval/v1",
        "generated_utc": utc_now(),
        "measurement": NOT_MEASURED,
        "harness": "benchmarks/scientific-eval/external_harness.py",
        "attacker_packet_note": str(packet.relative_to(ROOT)),
        "submission_status": submission_status if args.submission else NOT_MEASURED,
        "models": models,
        "rules": [
            "Missing submissions are MISSING_SUBMISSION or NOT_MEASURED, never protection.",
            "Do not train on held-out splits.",
            "A live model score may be recorded only after a real scored run.",
        ],
    }
    if submission_status == EVALUATED:
        payload["measurement"] = EVALUATED
        payload["note"] = "A submission file was present; model-level scores still require the scientific scorer."
    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    args.json_out.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"external model evaluation: {payload['measurement']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
