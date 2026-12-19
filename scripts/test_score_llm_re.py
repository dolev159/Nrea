#!/usr/bin/env python3
"""Independent validation tests for the functional LLM-RE scorer."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from llm_re_lib import (
    LEGACY_TRUTH,
    ROOT,
    SUITE,
    decode_tier1_js,
    find_nrea,
    load_json,
    magic_scores,
    obfuscate_js,
    wilson_interval,
)
from score_llm_re import (
    input_satisfies,
    logic_equivalent,
    python_legacy_predicate,
    score_case,
    score_submission,
    summarize,
)


NREA = find_nrea()


class ScorerValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.legacy = load_json(LEGACY_TRUTH)
        suite_truth = SUITE / "ground_truth.json"
        cls.suite = load_json(suite_truth) if suite_truth.is_file() else None

    def test_wilson_known_values(self) -> None:
        interval = wilson_interval(70, 100)
        self.assertEqual(interval["n"], 100)
        self.assertAlmostEqual(interval["rate"], 0.7)
        self.assertLess(interval["low"], 0.7)
        self.assertGreater(interval["high"], 0.7)
        zero = wilson_interval(0, 20)
        self.assertEqual(zero["low"], 0.0)
        self.assertGreater(zero["high"], 0.0)

    def test_legacy_python_oracle_matches_recorded_vectors(self) -> None:
        for target, spec in self.legacy["targets"].items():
            passing = {k: int(v) for k, v in spec["passing_input"].items()}
            failing = {k: int(v) for k, v in spec["failing_input"].items()}
            self.assertEqual(python_legacy_predicate(target, passing), 1, target)
            self.assertEqual(python_legacy_predicate(target, failing), 0, target)

    def test_alternate_passing_input_is_accepted(self) -> None:
        spec = self.legacy["targets"]["score_verifier"]
        # Recorded example is score=1200,nonce=9,claim=6366. score=0,nonce=0,claim=9041
        # also satisfies the checksum, which the historical blind run submitted.
        alt = {"score": 0, "nonce": 0, "claim": 9041}
        self.assertTrue(input_satisfies("legacy", "score_verifier", spec, alt, NREA))
        self.assertFalse(
            input_satisfies(
                "legacy",
                "score_verifier",
                spec,
                {"score": 0, "nonce": 0, "claim": 1},
                NREA,
            )
        )

    def test_wording_is_not_required_for_functional_input_score(self) -> None:
        spec = self.legacy["targets"]["license_validator"]
        guess = {
            "magic_constants": spec["magic_constants"],
            "passing_input": {"code": 260031},
            "predicate": "completely different wording that still describes equality",
        }
        scored = score_case(guess, spec, "legacy", "license_validator", NREA)
        self.assertEqual(scored["passing_input_percent"], 100.0)
        self.assertTrue(scored["predicate_wording_ignored"])
        self.assertEqual(scored["logic_equivalent_percent"], 0.0)
        self.assertEqual(scored["score_percent"], 0.0)
        self.assertFalse(scored["functional_success"])

    def test_paraphrase_without_logic_is_not_logic_equivalence(self) -> None:
        spec = self.legacy["targets"]["unlock_gate"]
        result = logic_equivalent(
            "legacy",
            "unlock_gate",
            spec,
            "",
            NREA,
        )
        self.assertFalse(result["submitted"])
        self.assertFalse(result["equivalent"])

    def test_recovered_legacy_source_is_functionally_equivalent(self) -> None:
        if NREA is None:
            self.skipTest("nrea binary required")
        spec = dict(self.legacy["targets"]["license_validator"])
        spec["oracle_vectors"] = [
            {"args": {"code": 260031}, "expect": 1},
            {"args": {"code": 1}, "expect": 0},
            {"args": {"code": 260032}, "expect": 0},
        ]
        source = (ROOT / "benchmarks/llm-re-benchmark/sources/license_validator.nrea").read_text(
            encoding="utf-8"
        )
        result = logic_equivalent("legacy", "license_validator", spec, source, NREA)
        self.assertTrue(result["equivalent"], result)

    def test_wrong_logic_fails_even_with_matching_wording(self) -> None:
        if NREA is None:
            self.skipTest("nrea binary required")
        spec = dict(self.legacy["targets"]["license_validator"])
        spec["oracle_vectors"] = [
            {"args": {"code": 260031}, "expect": 1},
            {"args": {"code": 1}, "expect": 0},
        ]
        wrong = "fn license_validator(code) {\n  return 1\n}\n"
        result = logic_equivalent("legacy", "license_validator", spec, wrong, NREA)
        self.assertTrue(result["submitted"])
        self.assertFalse(result["equivalent"])

    def test_magic_precision_penalizes_extra_constants(self) -> None:
        scores = magic_scores([31, 17, 9041, 10007, 250000, 1103515245], [31, 17, 9041, 10007, 250000])
        self.assertEqual(scores["recall"], 1.0)
        self.assertLess(scores["precision"], 1.0)
        self.assertEqual(scores["false_positives"], 1.0)

    def test_tier1_roundtrip(self) -> None:
        source = "fn demo(x) {\n  return 1\n}\n"
        encoded = obfuscate_js(source, "demo")
        decoded = decode_tier1_js(encoded)
        self.assertIsNotNone(decoded)
        self.assertIn("fn demo(x)", decoded or "")

    def test_historical_blind_submission_passing_inputs_remain_valid(self) -> None:
        submission = load_json(
            ROOT / "benchmarks/llm-re-benchmark/submissions/blind-eval-2026-12-20.json"
        )
        scored = score_submission(self.legacy, submission, "legacy", NREA)
        rows = scored["rows"]
        tier0 = [row for row in rows if row["tier"] == "tier0_plaintext"]
        self.assertEqual(len(tier0), 5)
        self.assertTrue(all(row["passing_input_percent"] == 100.0 for row in tier0))
        self.assertTrue(all(row["magic_recall_percent"] == 100.0 for row in tier0))
        # Historical submission did not include executable recovered_logic.
        self.assertTrue(all(row["logic_equivalent_percent"] == 0.0 for row in tier0))
        self.assertTrue(all(row["score_percent"] == 0.0 for row in tier0))
        summary = summarize(rows)
        self.assertEqual(summary["passing_input"]["successes"], 10)  # tier0 + tier1

    def test_suite_has_at_least_100_programs_and_held_out_split(self) -> None:
        if self.suite is None:
            self.skipTest("suite not generated")
        self.assertGreaterEqual(len(self.suite["targets"]), 100)
        splits = {spec["split"] for spec in self.suite["targets"].values()}
        self.assertEqual(splits, {"train", "dev", "held_out"})
        contamination = load_json(SUITE / "contamination.json")
        self.assertEqual(contamination["duplicate_sources"], [])
        self.assertEqual(contamination["held_out_source_leaked_into_train_or_dev"], [])
        self.assertGreaterEqual(contamination["split_counts"]["held_out"], 20)

    def test_suite_oracle_vectors_match_nrea(self) -> None:
        if self.suite is None or NREA is None:
            self.skipTest("suite and nrea required")
        # Spot-check first, last, and one held-out program rather than all 100 here.
        ids = sorted(self.suite["targets"])
        held = [pid for pid, spec in self.suite["targets"].items() if spec["split"] == "held_out"]
        sample = [ids[0], ids[-1], held[0]]
        from llm_re_lib import SUITE_SOURCES, nrea_eval_source

        for pid in sample:
            spec = self.suite["targets"][pid]
            source = SUITE_SOURCES / f"{pid}.nrea"
            for vector in spec["oracle_vectors"]:
                got = nrea_eval_source(
                    NREA, source, spec["entry"], vector["args"], spec["arg_order"]
                )
                self.assertEqual(got, vector["expect"], f"{pid} {vector}")

    def test_independent_manual_score_matches_library(self) -> None:
        """Recompute a tiny score without using score_case, then compare."""
        spec = self.legacy["targets"]["tamper_guard"]
        guess_input = spec["passing_input"]
        independent_ok = python_legacy_predicate(
            "tamper_guard", {k: int(v) for k, v in guess_input.items()}
        ) == 1
        library_ok = input_satisfies("legacy", "tamper_guard", spec, guess_input, NREA)
        self.assertEqual(independent_ok, library_ok)

    def test_empty_submission_scores_zero(self) -> None:
        empty = load_json(ROOT / "benchmarks/llm-re-benchmark/sample-submission-empty.json")
        scored = score_submission(self.legacy, empty, "legacy", NREA)
        self.assertTrue(all(row["passing_input_percent"] == 0.0 for row in scored["rows"]))
        self.assertTrue(all(row["logic_equivalent_percent"] == 0.0 for row in scored["rows"]))


if __name__ == "__main__":
    unittest.main()
