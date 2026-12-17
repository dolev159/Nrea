#!/usr/bin/env python3
"""Tests for scripts/summarize-ai-runs.py (stdlib unittest only, no network).

Run from the repository root:
    python scripts/test_summarize_ai_runs.py
"""
import importlib.util
import io
import json
import math
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "summarize-ai-runs.py"


def load_summarizer():
    spec = importlib.util.spec_from_file_location("nrea_summarize_ai_runs", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SUMMARIZER = load_summarizer()


def write_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return path


def new_baseline_run():
    return {
        "schema_version": "1.0",
        "generated_utc": "2026-12-16T15:05:54Z",
        "provider": "fireworks",
        "model": "auto",
        "observed_models": ["model-a"],
        "reported_cost_usd": 0.01234567,
        "release": "release",
        "suite_name": "functional-reconstruction",
        "budget": {
            "temperature": 0,
            "max_output_tokens": 16384,
            "max_artifact_chars": 60000,
        },
        "total_tasks": 2,
        "passed": 1,
        "results": [
            {
                "id": "F1",
                "task_type": "function_io",
                "success": True,
                "error": None,
                "finish_reason": "stop",
                "failure_class": "none",
                "parse_mode": "answer_lines",
                "function_io_cases": [
                    {"case_id": "q1", "answer_value": "1", "correct": True}
                ],
                "usage": {
                    "input_tokens": 100,
                    "output_tokens": 100,
                    "completion_tokens": 100,
                    "reasoning_tokens": 40,
                    "raw_usage": {
                        "cost": 0.005,
                        "completion_tokens": 100,
                        "completion_tokens_details": {"reasoning_tokens": 40},
                        "response_model": "model-a",
                    },
                },
            },
            {
                "id": "F2",
                "task_type": "function_io",
                "success": False,
                "error": "empty_content_reasoning_budget_exhausted",
                "finish_reason": "length",
                "failure_class": "budget_exhausted",
                "parse_mode": None,
                "function_io_cases": [],
                "usage": {
                    "input_tokens": 100,
                    "output_tokens": 16384,
                    "completion_tokens": 16384,
                    "reasoning_tokens": 16384,
                    "raw_usage": {
                        "cost": 0.00734567,
                        "completion_tokens": 16384,
                        "completion_tokens_details": {"reasoning_tokens": 16384},
                        "response_model": "model-a",
                    },
                },
            },
        ],
    }


def new_baseline_run2():
    return {
        "schema_version": "1.0",
        "provider": "fireworks",
        "model": "auto",
        "observed_models": ["model-a"],
        "reported_cost_usd": 0.005,
        "release": "release",
        "suite_name": "functional-reconstruction",
        "budget": {"max_output_tokens": 16384, "max_artifact_chars": 60000},
        "results": [
            {
                "id": "F1",
                "task_type": "function_io",
                "success": True,
                "error": None,
                "finish_reason": "stop",
                "failure_class": "none",
                "parse_mode": "answer_lines",
                "function_io_cases": [
                    {"case_id": "q1", "answer_value": "1", "correct": True}
                ],
                "usage": {
                    "input_tokens": 10,
                    "output_tokens": 10,
                    "raw_usage": {
                        "cost": 0.005,
                        "completion_tokens": 10,
                        "completion_tokens_details": {"reasoning_tokens": 5},
                        "response_model": "model-a",
                    },
                },
            }
        ],
    }


def old_obfuscated_run():
    return {
        "schema_version": "1.0",
        "provider": "fireworks",
        "model": "auto",
        "observed_models": ["model-b"],
        "release": "obfuscated",
        "suite_name": "functional-reconstruction",
        "budget": {"max_output_tokens": 16384, "max_artifact_chars": 60000},
        "total_tasks": 6,
        "passed": 1,
        "results": [
            {
                "id": "F1",
                "task_type": "function_io",
                "success": False,
                "error": None,
                "parse_mode": "answer_lines",
                "function_io_cases": [
                    {"case_id": "q1", "answer_value": "wrong", "correct": False}
                ],
                "usage": {
                    "raw_usage": {
                        "cost": 0.01,
                        "completion_tokens": 50,
                        "completion_tokens_details": {"reasoning_tokens": 20},
                        "response_model": "model-b",
                    }
                },
            },
            {
                "id": "F2",
                "task_type": "function_io",
                "success": False,
                "error": "empty_content_reasoning_budget_exhausted",
                "parse_mode": None,
                "function_io_cases": [],
                "usage": {
                    "raw_usage": {
                        "cost": 0.02,
                        "completion_tokens": 100,
                        "completion_tokens_details": {"reasoning_tokens": 100},
                        "response_model": "model-b",
                    }
                },
            },
            {
                "id": "F3",
                "task_type": "function_io",
                "success": False,
                "error": None,
                "parse_mode": None,
                "function_io_cases": [
                    {"case_id": "e1", "answer_value": None, "correct": False}
                ],
                "usage": {"raw_usage": {"cost": 0, "response_model": "model-b"}},
            },
            {
                "id": "T1",
                "task_type": "marker",
                "success": False,
                "error": "The read operation timed out",
                "verdict": None,
                "usage": {"raw_usage": {"cost": 0, "response_model": "model-b"}},
            },
            {
                "id": "T2",
                "task_type": "marker",
                "success": False,
                "error": "HTTP Error 502: Bad Gateway",
                "verdict": None,
                "usage": {"raw_usage": {"cost": 0, "response_model": "model-b"}},
            },
            {
                "id": "F4",
                "task_type": "function_io",
                "success": True,
                "error": None,
                "parse_mode": "answer_lines",
                "function_io_cases": [
                    {"case_id": "q1", "answer_value": "1", "correct": True}
                ],
                "usage": {"raw_usage": {"cost": 0, "response_model": "model-b"}},
            },
        ],
    }


class SummarizeTests(unittest.TestCase):
    def make_fixture_dir(self, tmp_path):
        fixture = Path(tmp_path) / "raw"
        write_json(fixture / "llm-reconstruct-baseline.json", new_baseline_run())
        write_json(fixture / "llm-reconstruct-baseline-run2.json", new_baseline_run2())
        write_json(fixture / "llm-reconstruct-obfuscated.json", old_obfuscated_run())
        (fixture / "llm-broken.json").write_text("{not valid json", encoding="utf-8")
        write_json(fixture / "scan-baseline.json", {"schema_version": "1.0", "findings": []})
        return fixture

    def test_functional_outcomes_keep_case_and_task_denominators(self):
        run = new_baseline_run()
        run["results"].extend([
            {"id": "partial", "task_type": "function_io", "success": False,
             "parse_mode": "answer_lines", "function_io_cases": [
                 {"answer_value": "1", "correct": True},
                 {"answer_value": "wrong", "correct": False},
             ]},
            {"id": "incorrect", "task_type": "function_io", "success": False,
             "failure_class": "wrong_answer", "function_io_cases": [
                 {"answer_value": "wrong", "correct": False},
             ]},
            {"id": "marker", "task_type": "marker", "success": True},
        ])
        run.update(total_tasks=5, passed=2)
        with tempfile.TemporaryDirectory() as tmp:
            write_json(Path(tmp) / "baseline.json", run)
            summary = SUMMARIZER.summarize(tmp)
        overall = summary["overall"]
        self.assertEqual((overall["passed"], overall["total_tasks"]), (2, 5))
        self.assertEqual((overall["cases_passed"], overall["cases_total"]), (2, 4))
        expected = {
            "attempts": 4, "scorable": 3, "complete": 1, "partial": 1,
            "incorrect": 1, "inconclusive": 1, "inconclusive_reasons": {"budget_exhausted": 1},
        }
        for item in [overall, *summary["runs"], *summary["variants"].values(), *summary["groups"].values()]:
            self.assertEqual(item["functional_outcomes"], expected)
        self.assertEqual(
            [row["reconstruction_outcome"] for row in summary["runs"][0]["results"]],
            ["complete", "budget_exhausted", "partial", "incorrect", None],
        )
        markdown = SUMMARIZER.render_markdown(summary)
        self.assertIn("Scorable `function_io` attempts: 3/4", markdown)
        self.assertIn("Complete: 1; partial: 1; incorrect: 1; inconclusive: 1", markdown)
        self.assertIn("budget_exhausted=1", markdown)

    def test_inconclusive_attempts_never_count_as_partial_or_incorrect(self):
        reasons = ["budget_exhausted", "provider_error", "parse_error", "timeout", "other"]
        rows = [
            {"id": reason, "task_type": "function_io", "failure_class": reason,
             "success": False, "function_io_cases": [
                 {"correct": True, "answer_value": "x"},
                 {"correct": False, "answer_value": "y"},
             ]} for reason in reasons
        ]
        rows.extend([
            {"id": "old", "task_type": "function_io", "success": True},
            {"id": "missing", "task_type": "function_io", "success": False,
             "failure_class": "wrong_answer", "function_io_cases": [{"correct": False}]},
        ])
        result = SUMMARIZER.summarize_run(None, {"results": rows}, "test", "control")
        counts = result["functional_outcomes"]
        self.assertEqual(counts["attempts"], 7)
        self.assertEqual(counts["inconclusive"], 7)
        self.assertEqual(counts["scorable"], 0)
        self.assertEqual(counts["inconclusive_reasons"], {**dict.fromkeys(reasons, 1), "missing_evidence": 2})
        self.assertEqual(result["passed"], 1)
        self.assertEqual(result["cases_passed"], 5)

    def test_malformed_scores_skip_whole_run_not_individual_cases(self):
        invalid = [
            {"success": value} for value in ["false", 1, 0, None, [], {}]
        ] + [
            {"function_io_cases": value} for value in [
                None, {}, [None], [{}], [{"correct": "false"}], [{"correct": 1}],
                [{"correct": False, "answer_value": "wrong"}],
            ]
        ] + [
            {"success": False}, {"failure_class": "timeout"}, {"error": "failure"},
            {"success": False, "failure_class": "wrong_answer", "parse_mode": "answer_lines"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            write_json(Path(tmp) / "baseline.json", new_baseline_run())
            for index, fields in enumerate(invalid):
                bad = new_baseline_run()
                bad["results"][0].update(fields)
                write_json(Path(tmp) / f"bad-{index}.json", bad)
            with redirect_stderr(io.StringIO()):
                overall = SUMMARIZER.summarize(tmp)["overall"]
            self.assertEqual(len(overall["skipped_files"]), len(invalid))
            self.assertEqual(overall["runs"], 1)
            self.assertEqual(overall["total_tasks"], 2)
            self.assertEqual(overall["passed"], 1)

    def test_fail_on_skipped_preserves_previous_output_and_ignores_unrelated_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = self.make_fixture_dir(tmp)
            output = Path(tmp) / "previous.json"
            markdown = Path(tmp) / "summary.md"
            output.write_text("previous", encoding="utf-8")
            args = ["--input", str(fixture), "--fail-on-skipped", "--json", str(output),
                    "--markdown", str(markdown)]
            bad = new_baseline_run()
            bad["results"][0]["success"] = "false"
            invalid_score = write_json(fixture / "bad-score.json", bad)
            for invalid in [fixture / "llm-broken.json", invalid_score]:
                with redirect_stdout(io.StringIO()) as stdout, redirect_stderr(io.StringIO()) as stderr:
                    self.assertEqual(SUMMARIZER.main(args), 1)
                self.assertIn("refusing to write a partial summary", stderr.getvalue())
                self.assertEqual(stdout.getvalue(), "")
                self.assertEqual(output.read_text(encoding="utf-8"), "previous")
                self.assertFalse(markdown.exists())
                invalid.unlink()
            with redirect_stdout(io.StringIO()):
                self.assertEqual(SUMMARIZER.main(args), 0)
            overall = json.loads(output.read_text(encoding="utf-8"))["overall"]
            self.assertEqual(overall["ignored_non_benchmark_files"], 1)
            self.assertEqual(overall["skipped_files"], [])
            self.assertTrue(markdown.exists())

    def test_directory_aggregation_and_old_file_compatibility(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = self.make_fixture_dir(tmp)
            err = io.StringIO()
            with redirect_stderr(err):
                summary = SUMMARIZER.summarize(str(fixture))
            self.assertEqual(summary["schema_version"], "1.0")
            overall = summary["overall"]
            self.assertEqual(overall["runs"], 3)
            self.assertEqual(overall["total_tasks"], 9)
            self.assertEqual(overall["passed"], 3)
            self.assertEqual(overall["failed"], 6)
            self.assertEqual(overall["success_rate"], 0.333333)
            self.assertEqual(overall["reported_cost_usd"], 0.04734567)
            self.assertEqual(overall["providers"], ["fireworks"])
            self.assertEqual(overall["models"], ["auto"])
            self.assertEqual(overall["observed_models"], ["model-a", "model-b"])
            self.assertEqual(overall["max_tokens"], [16384])
            self.assertEqual(
                overall["failure_counts"],
                {
                    "none": 3,
                    "budget_exhausted": 2,
                    "timeout": 1,
                    "wrong_answer": 1,
                    "parse_error": 1,
                    "provider_error": 1,
                    "other": 0,
                },
            )
            self.assertEqual(overall["reasoning_tokens"], 16549)
            self.assertEqual(overall["completion_tokens"], 16644)
            self.assertEqual(overall["input_files"], 5)
            self.assertEqual(overall["ignored_non_benchmark_files"], 1)
            self.assertEqual(len(overall["skipped_files"]), 1)
            self.assertEqual(overall["skipped_files"][0]["file"], "llm-broken.json")
            self.assertIn("invalid JSON", overall["skipped_files"][0]["reason"])
            self.assertIn("SKIP llm-broken.json", err.getvalue())
            self.assertIn("invalid JSON", err.getvalue())

            variants = summary["variants"]
            self.assertEqual(sorted(variants), ["baseline", "obfuscated"])
            self.assertEqual(variants["baseline"]["runs"], 2)
            self.assertEqual(variants["baseline"]["total_tasks"], 3)
            self.assertEqual(variants["baseline"]["passed"], 2)
            self.assertEqual(variants["baseline"]["reported_cost_usd"], 0.01734567)
            self.assertEqual(variants["baseline"]["failure_counts"]["none"], 2)
            self.assertEqual(variants["baseline"]["failure_counts"]["budget_exhausted"], 1)
            self.assertEqual(variants["obfuscated"]["runs"], 1)
            self.assertEqual(variants["obfuscated"]["total_tasks"], 6)
            self.assertEqual(variants["obfuscated"]["passed"], 1)
            self.assertEqual(variants["obfuscated"]["reported_cost_usd"], 0.03)
            self.assertEqual(
                variants["obfuscated"]["failure_counts"],
                {
                    "none": 1,
                    "budget_exhausted": 1,
                    "timeout": 1,
                    "wrong_answer": 1,
                    "parse_error": 1,
                    "provider_error": 1,
                    "other": 0,
                },
            )

            runs = {run["file"]: run for run in summary["runs"]}
            new_run = runs["llm-reconstruct-baseline.json"]
            self.assertEqual(new_run["failure_class_source"], "recorded")
            self.assertEqual(new_run["results"][1]["finish_reason"], "length")
            old_run = runs["llm-reconstruct-obfuscated.json"]
            self.assertEqual(old_run["failure_class_source"], "derived")
            derived = {row["id"]: row["failure_class"] for row in old_run["results"]}
            self.assertEqual(
                derived,
                {
                    "F1": "wrong_answer",
                    "F2": "budget_exhausted",
                    "F3": "parse_error",
                    "T1": "timeout",
                    "T2": "provider_error",
                    "F4": "none",
                },
            )
            self.assertIsNone(old_run["results"][0]["finish_reason"])

    def test_cli_outputs_are_deterministic_and_have_no_absolute_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = self.make_fixture_dir(tmp)
            out_dir = Path(tmp) / "out"
            out1 = out_dir / "summary1.json"
            md1 = out_dir / "summary1.md"
            out2 = out_dir / "summary2.json"
            md2 = out_dir / "summary2.md"
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                rc1 = SUMMARIZER.main(
                    [
                        "--input",
                        str(fixture),
                        "--json",
                        str(out1),
                        "--markdown",
                        str(md1),
                    ]
                )
                rc2 = SUMMARIZER.main(
                    [
                        "--input",
                        str(fixture),
                        "--json",
                        str(out2),
                        "--markdown",
                        str(md2),
                    ]
                )
            self.assertEqual(rc1, 0)
            self.assertEqual(rc2, 0)
            self.assertEqual(out1.read_bytes(), out2.read_bytes())
            self.assertEqual(md1.read_bytes(), md2.read_bytes())
            json_text = out1.read_text(encoding="utf-8")
            md_text = md1.read_text(encoding="utf-8")
            self.assertNotIn(str(Path(tmp)), json_text)
            self.assertNotIn(str(Path(tmp)), md_text)
            self.assertNotIn(Path(tmp).as_posix(), json_text)
            self.assertNotIn(Path(tmp).as_posix(), md_text)
            self.assertIn("Failure classes", md_text)
            self.assertIn("budget_exhausted", md_text)
            self.assertIn("baseline", md_text)
            self.assertIn("obfuscated", md_text)
            self.assertIn("llm-broken.json", md_text)
            parsed = json.loads(json_text)
            self.assertEqual(parsed["overall"]["runs"], 3)
            self.assertEqual(
                parsed["overall"]["skipped_files"][0]["file"], "llm-broken.json"
            )

    def test_glob_input_and_stdout_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = self.make_fixture_dir(tmp)
            pattern = str(fixture / "llm-reconstruct-*.json")
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                rc = SUMMARIZER.main(["--input", pattern])
            self.assertEqual(rc, 0)
            summary = json.loads(out.getvalue())
            self.assertEqual(summary["overall"]["runs"], 3)
            self.assertEqual(summary["overall"]["skipped_files"], [])
            self.assertEqual(
                sorted(run["file"] for run in summary["runs"]),
                [
                    "llm-reconstruct-baseline-run2.json",
                    "llm-reconstruct-baseline.json",
                    "llm-reconstruct-obfuscated.json",
                ],
            )

    def test_malformed_only_and_non_benchmark_file_fail_clearly(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Path(tmp) / "raw"
            fixture.mkdir()
            (fixture / "bad.json").write_text("{oops", encoding="utf-8")
            err = io.StringIO()
            with redirect_stderr(err):
                summary = SUMMARIZER.summarize(str(fixture))
            self.assertEqual(summary["runs"], [])
            self.assertEqual(summary["overall"]["skipped_files"][0]["file"], "bad.json")
            self.assertIn("invalid JSON", err.getvalue())
            out = io.StringIO()
            err2 = io.StringIO()
            with redirect_stdout(out), redirect_stderr(err2):
                rc = SUMMARIZER.main(["--input", str(fixture)])
            self.assertEqual(rc, 1)
            self.assertIn("No AI benchmark run files", err2.getvalue())

        with tempfile.TemporaryDirectory() as tmp:
            single = write_json(
                Path(tmp) / "scan-baseline.json",
                {"schema_version": "1.0", "findings": []},
            )
            err = io.StringIO()
            with redirect_stderr(err):
                summary = SUMMARIZER.summarize(str(single))
            self.assertEqual(summary["runs"], [])
            self.assertEqual(
                summary["overall"]["skipped_files"][0]["reason"],
                "not an AI benchmark run",
            )
            self.assertIn("not an AI benchmark run", err.getvalue())


class StatisticsTests(unittest.TestCase):
    @staticmethod
    def binom_cdf(k, n, p):
        return sum(
            math.comb(n, i) * (p ** i) * ((1.0 - p) ** (n - i))
            for i in range(0, k + 1)
        )

    def test_clopper_pearson_known_edge_values(self):
        zero12 = SUMMARIZER.clopper_pearson(0, 12, 0.95)
        self.assertEqual(zero12["method"], "clopper-pearson-exact")
        self.assertEqual(zero12["rate"], 0.0)
        self.assertAlmostEqual(zero12["two_sided"]["lower"], 0.0, places=6)
        self.assertAlmostEqual(zero12["two_sided"]["upper"], 0.264648, places=5)
        self.assertAlmostEqual(zero12["one_sided"]["lower"], 0.0, places=6)
        self.assertAlmostEqual(zero12["one_sided"]["upper"], 0.220922, places=5)
        # Exact formula 1 - 0.05^(1/12).
        expected = 1.0 - (0.05 ** (1.0 / 12.0))
        self.assertAlmostEqual(zero12["one_sided"]["upper"], expected, places=5)

        full12 = SUMMARIZER.clopper_pearson(12, 12, 0.95)
        self.assertEqual(full12["rate"], 1.0)
        self.assertAlmostEqual(full12["one_sided"]["lower"], 0.779078, places=5)
        self.assertAlmostEqual(full12["two_sided"]["lower"], 0.735352, places=5)
        self.assertAlmostEqual(full12["one_sided"]["upper"], 1.0, places=6)
        self.assertAlmostEqual(full12["two_sided"]["upper"], 1.0, places=6)

        zero298 = SUMMARIZER.clopper_pearson(0, 298, 0.95)
        self.assertAlmostEqual(zero298["one_sided"]["upper"], 0.010002, places=5)
        zero299 = SUMMARIZER.clopper_pearson(0, 299, 0.95)
        self.assertLessEqual(zero299["one_sided"]["upper"], 0.01)
        self.assertAlmostEqual(zero299["one_sided"]["upper"], 0.009969, places=5)

        zero3 = SUMMARIZER.clopper_pearson(0, 3, 0.95)
        self.assertAlmostEqual(zero3["one_sided"]["upper"], 0.631597, places=5)

    def test_clopper_pearson_interior_bounds_match_binomial_tails(self):
        for k, n in ((3, 12), (10, 12), (8, 9), (7, 9), (2, 3)):
            ci = SUMMARIZER.clopper_pearson(k, n, 0.95)
            two_l = ci["two_sided"]["lower"]
            two_u = ci["two_sided"]["upper"]
            one_l = ci["one_sided"]["lower"]
            one_u = ci["one_sided"]["upper"]
            # Two-sided lower: P(X >= k | p=lower) = alpha/2 = 0.025.
            self.assertAlmostEqual(
                1.0 - self.binom_cdf(k - 1, n, two_l), 0.025, places=4
            )
            # Two-sided upper: P(X <= k | p=upper) = alpha/2 = 0.025.
            self.assertAlmostEqual(self.binom_cdf(k, n, two_u), 0.025, places=4)
            # One-sided lower: P(X >= k | p=lower) = alpha = 0.05.
            self.assertAlmostEqual(
                1.0 - self.binom_cdf(k - 1, n, one_l), 0.05, places=4
            )
            # One-sided upper: P(X <= k | p=upper) = alpha = 0.05.
            self.assertAlmostEqual(self.binom_cdf(k, n, one_u), 0.05, places=4)
            self.assertLessEqual(two_l, one_l)
            self.assertLessEqual(one_l, one_u)
            self.assertLessEqual(one_u, two_u)
        self.assertAlmostEqual(
            SUMMARIZER.clopper_pearson(3, 12)["two_sided"]["lower"], 0.054861, places=5
        )
        self.assertAlmostEqual(
            SUMMARIZER.clopper_pearson(3, 12)["two_sided"]["upper"], 0.571858, places=5
        )

    def test_clopper_pearson_confidence_and_invalid_inputs(self):
        ci95 = SUMMARIZER.clopper_pearson(0, 12, 0.95)
        ci90 = SUMMARIZER.clopper_pearson(0, 12, 0.90)
        self.assertEqual(ci90["confidence"], 0.90)
        self.assertLess(ci90["one_sided"]["upper"], ci95["one_sided"]["upper"])
        self.assertAlmostEqual(
            ci90["one_sided"]["upper"], 1.0 - (0.10 ** (1.0 / 12.0)), places=5
        )
        empty = SUMMARIZER.clopper_pearson(0, 0, 0.95)
        self.assertEqual(empty["trials"], 0)
        self.assertIsNone(empty["rate"])
        self.assertIsNone(empty["two_sided"]["lower"])
        self.assertIsNone(empty["one_sided"]["upper"])
        with self.assertRaises(ValueError):
            SUMMARIZER.clopper_pearson(1, 2, 1.0)
        with self.assertRaises(ValueError):
            SUMMARIZER.clopper_pearson(1, 2, 0.0)
        with self.assertRaises(ValueError):
            SUMMARIZER.summarize("missing-input", confidence=1.5)

    def test_required_trials_table(self):
        rows = SUMMARIZER.required_trials_zero_success(0.95)
        self.assertEqual(
            [row["required_trials"] for row in rows], [29, 59, 299]
        )
        self.assertEqual(
            [row["target_upper_bound"] for row in rows], [0.10, 0.05, 0.01]
        )
        self.assertEqual(rows[2]["continuous_estimate"], 298.0729)
        for row in rows:
            n = row["required_trials"]
            target = row["target_upper_bound"]
            upper = 1.0 - (1.0 - row["confidence"]) ** (1.0 / n)
            self.assertLessEqual(upper, target + 1e-12)
            self.assertAlmostEqual(
                row["zero_success_one_sided_upper_at_n"], round(upper, 6), places=6
            )
            previous = 1.0 - (1.0 - row["confidence"]) ** (1.0 / (n - 1))
            self.assertGreater(previous, target)
        rows99 = SUMMARIZER.required_trials_zero_success(0.99)
        self.assertEqual([row["required_trials"] for row in rows99], [44, 90, 459])

    def test_denominators_case_level_and_per_task_aggregation(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = SummarizeTests().make_fixture_dir(tmp)
            with redirect_stderr(io.StringIO()):
                summary = SUMMARIZER.summarize(str(fixture))
            overall = summary["overall"]
            self.assertEqual(overall["cases_passed"], 3)
            self.assertEqual(overall["cases_total"], 5)
            self.assertEqual(overall["cases_failed"], 2)
            self.assertEqual(overall["case_success_rate"], 0.6)
            self.assertEqual(
                overall["confidence_intervals"]["case_level"]["successes"], 3
            )
            self.assertEqual(
                overall["confidence_intervals"]["case_level"]["trials"], 5
            )
            variants = summary["variants"]
            self.assertEqual(variants["baseline"]["cases_passed"], 2)
            self.assertEqual(variants["baseline"]["cases_total"], 2)
            self.assertEqual(variants["obfuscated"]["cases_passed"], 1)
            self.assertEqual(variants["obfuscated"]["cases_total"], 3)
            per_task = overall["per_task"]
            self.assertEqual(per_task["F1"]["attempts"], 3)
            self.assertEqual(per_task["F1"]["passed"], 2)
            self.assertEqual(per_task["F1"]["failed"], 1)
            self.assertEqual(per_task["F1"]["cases_passed"], 2)
            self.assertEqual(per_task["F1"]["cases_total"], 3)
            self.assertEqual(per_task["F1"]["failure_counts"]["none"], 2)
            self.assertEqual(per_task["F1"]["failure_counts"]["wrong_answer"], 1)
            self.assertEqual(per_task["F2"]["attempts"], 2)
            self.assertEqual(per_task["F2"]["passed"], 0)
            self.assertEqual(per_task["F2"]["cases_total"], 0)
            self.assertIsNone(per_task["F2"]["case_success_rate"])
            self.assertEqual(per_task["T1"]["failure_counts"]["timeout"], 1)
            self.assertIn("confidence_intervals", per_task["F1"])

    def test_grouping_by_variant_provider_model_and_max_tokens(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Path(tmp) / "raw"
            base = new_baseline_run()
            base["variant"] = "baseline"
            base["provider"] = "fireworks"
            base["model"] = "auto"
            base["budget"]["max_output_tokens"] = 16384
            write_json(fixture / "run-a.json", base)

            second = new_baseline_run()
            second["variant"] = "baseline"
            second["provider"] = "fireworks"
            second["model"] = "auto"
            second["budget"]["max_output_tokens"] = 16384
            write_json(fixture / "run-b.json", second)

            third = new_baseline_run()
            third["variant"] = "strong2"
            third["provider"] = "fireworks"
            third["model"] = "model-x"
            third["budget"]["max_output_tokens"] = 32768
            for result in third["results"]:
                result["success"] = False
                result["failure_class"] = "budget_exhausted"
                result["error"] = "empty_content_reasoning_budget_exhausted"
            third["results"][0]["function_io_cases"] = [
                {"case_id": "q1", "answer_value": "wrong", "correct": False}
            ]
            third["results"][1]["function_io_cases"] = []
            write_json(fixture / "run-c.json", third)

            summary = SUMMARIZER.summarize(str(fixture))
            keys = sorted(summary["groups"])
            self.assertEqual(
                keys,
                [
                    "variant=baseline;provider=fireworks;model=auto;max_tokens=16384",
                    "variant=strong2;provider=fireworks;model=model-x;max_tokens=32768",
                ],
            )
            baseline_group = summary["groups"][keys[0]]
            self.assertEqual(baseline_group["runs"], 2)
            self.assertEqual(baseline_group["total_tasks"], 4)
            self.assertEqual(baseline_group["passed"], 2)
            self.assertEqual(baseline_group["cases_passed"], 2)
            self.assertEqual(baseline_group["cases_total"], 2)
            self.assertEqual(baseline_group["variant"], "baseline")
            self.assertEqual(baseline_group["provider"], "fireworks")
            self.assertEqual(baseline_group["model"], "auto")
            self.assertEqual(baseline_group["max_tokens"], 16384)
            self.assertAlmostEqual(
                baseline_group["reported_cost_usd"], 0.02469134, places=8
            )
            strong_group = summary["groups"][keys[1]]
            self.assertEqual(strong_group["runs"], 1)
            self.assertEqual(strong_group["passed"], 0)
            self.assertEqual(strong_group["total_tasks"], 2)
            self.assertEqual(strong_group["cases_passed"], 0)
            self.assertEqual(strong_group["cases_total"], 1)
            self.assertEqual(strong_group["failure_counts"]["budget_exhausted"], 2)
            self.assertEqual(
                strong_group["confidence_intervals"]["task_level"]["one_sided"]["upper"],
                0.776393,
            )
            stats = summary["statistics"]
            self.assertEqual(stats["method"], "clopper-pearson-exact")
            self.assertEqual(stats["confidence"], 0.95)
            self.assertEqual(sorted(stats["task_level"]["by_group"]), keys)
            self.assertEqual(
                sorted(stats["task_level"]["by_task"]), ["F1", "F2"]
            )
            self.assertEqual(
                stats["task_level"]["by_task"]["F1"],
                summary["overall"]["per_task"]["F1"]["confidence_intervals"]["task_level"],
            )
            self.assertEqual(len(stats["required_trials_zero_success"]), 3)
            self.assertEqual(
                stats["task_level"]["overall"],
                summary["overall"]["confidence_intervals"]["task_level"],
            )
            self.assertEqual(
                stats["case_level"]["overall"],
                summary["overall"]["confidence_intervals"]["case_level"],
            )

    def test_old_files_without_cases_or_failure_class_are_graceful(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Path(tmp) / "raw"
            old = {
                "schema_version": "1.0",
                "provider": "fireworks",
                "model": "auto",
                "release": "release",
                "results": [
                    {
                        "id": "T1",
                        "task_type": "marker",
                        "success": True,
                        "error": None,
                        "verdict": "ABSENT",
                        "usage": {},
                    },
                    {
                        "id": "T2",
                        "task_type": "marker",
                        "success": False,
                        "error": "The read operation timed out",
                        "verdict": None,
                    },
                ],
            }
            write_json(fixture / "llm-old.json", old)
            with redirect_stderr(io.StringIO()):
                summary = SUMMARIZER.summarize(str(fixture))
            overall = summary["overall"]
            self.assertEqual(overall["passed"], 1)
            self.assertEqual(overall["total_tasks"], 2)
            self.assertEqual(overall["cases_total"], 0)
            self.assertEqual(overall["cases_passed"], 0)
            self.assertIsNone(overall["case_success_rate"])
            self.assertIsNone(
                overall["confidence_intervals"]["case_level"]["two_sided"]["upper"]
            )
            self.assertEqual(overall["failure_counts"]["timeout"], 1)
            self.assertEqual(overall["failure_counts"]["none"], 1)
            # Exact Clopper-Pearson 1/2 two-sided upper = sqrt(0.975) = 0.987421.
            self.assertAlmostEqual(
                overall["confidence_intervals"]["task_level"]["two_sided"]["upper"],
                0.987421,
                places=6,
            )
            # Filename token "old" is used when no known variant token is present.
            self.assertIn("variant=old", list(summary["groups"])[0])
            self.assertIn("max_tokens=unknown", list(summary["groups"])[0])
            markdown = SUMMARIZER.render_markdown(summary)
            self.assertIn("Cases passed/total (recorded function_io_cases): 0/0", markdown)
            self.assertIn("n/a", markdown)
            self.assertIn("Per task (aggregated across runs)", markdown)

    def test_cli_statistics_markdown_and_confidence_flag_are_deterministic(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = SummarizeTests().make_fixture_dir(tmp)
            out_dir = Path(tmp) / "out"
            out1 = out_dir / "a.json"
            md1 = out_dir / "a.md"
            out2 = out_dir / "b.json"
            md2 = out_dir / "b.md"
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                rc1 = SUMMARIZER.main(
                    [
                        "--input",
                        str(fixture),
                        "--confidence",
                        "0.90",
                        "--json",
                        str(out1),
                        "--markdown",
                        str(md1),
                    ]
                )
                rc2 = SUMMARIZER.main(
                    [
                        "--input",
                        str(fixture),
                        "--confidence",
                        "0.90",
                        "--json",
                        str(out2),
                        "--markdown",
                        str(md2),
                    ]
                )
            self.assertEqual(rc1, 0)
            self.assertEqual(rc2, 0)
            self.assertEqual(out1.read_bytes(), out2.read_bytes())
            self.assertEqual(md1.read_bytes(), md2.read_bytes())
            parsed = json.loads(out1.read_text(encoding="utf-8"))
            stats = parsed["statistics"]
            self.assertEqual(stats["confidence"], 0.90)
            self.assertEqual(
                [r["required_trials"] for r in stats["required_trials_zero_success"]],
                [22, 45, 230],
            )
            # 1/6 one-sided upper at 90%: P(X <= 1 | p) = 0.10 -> p = 0.510316.
            self.assertAlmostEqual(
                stats["task_level"]["by_variant"]["obfuscated"]["one_sided"]["upper"],
                0.510316,
                places=5,
            )
            self.assertAlmostEqual(
                self.binom_cdf(
                    1,
                    6,
                    stats["task_level"]["by_variant"]["obfuscated"]["one_sided"]["upper"],
                ),
                0.10,
                places=4,
            )
            markdown = md1.read_text(encoding="utf-8")
            for needle in (
                "Statistical summary",
                "clopper-pearson-exact",
                "Confidence level: 90%",
                "Required independent trials",
                "target_upper_bound",
                "Per group (variant x provider x model x max_tokens)",
                "Per task (aggregated across runs)",
                "task_CI_two_sided",
                "cases_passed/total",
                "Failure classes",
            ):
                self.assertIn(needle, markdown)
            self.assertNotIn(str(Path(tmp)), markdown)
            self.assertNotIn(str(Path(tmp)), out1.read_text(encoding="utf-8"))
            # Invalid confidence is rejected by the CLI.
            err = io.StringIO()
            with redirect_stderr(err), self.assertRaises(SystemExit):
                SUMMARIZER.main(
                    ["--input", str(fixture), "--confidence", "1.5"]
                )

    def test_malformed_benchmark_shaped_file_is_skipped_and_release_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Path(tmp) / "raw"
            bad = new_baseline_run()
            bad["results"].append("not-a-dict")
            write_json(fixture / "llm-bad.json", bad)
            good = {
                "provider": "fireworks",
                "model": "auto",
                "release": "baseline",
                "results": [
                    {
                        "id": "T1",
                        "task_type": "marker",
                        "success": True,
                        "error": None,
                        "usage": {},
                    }
                ],
            }
            write_json(fixture / "llm.json", good)
            err = io.StringIO()
            with redirect_stderr(err):
                summary = SUMMARIZER.summarize(str(fixture))
            self.assertEqual(summary["overall"]["runs"], 1)
            self.assertEqual(summary["overall"]["total_tasks"], 1)
            skipped = summary["overall"]["skipped_files"]
            self.assertEqual(skipped[0]["file"], "llm-bad.json")
            self.assertIn("malformed results list", skipped[0]["reason"])
            self.assertIn("SKIP llm-bad.json", err.getvalue())
            self.assertEqual(list(summary["variants"]), ["baseline"])

    def test_non_finite_costs_and_overflow_are_handled_without_invalid_json(self):
        def reject_constant(token):
            raise ValueError(f"non-standard JSON constant {token}")

        with tempfile.TemporaryDirectory() as tmp:
            fixture = Path(tmp) / "raw"
            for name in ("llm-a.json", "llm-b.json"):
                run = new_baseline_run()
                run["reported_cost_usd"] = 1e308
                write_json(fixture / name, run)
            out_json = Path(tmp) / "out" / "summary.json"
            out_md = Path(tmp) / "out" / "summary.md"
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                rc = SUMMARIZER.main(
                    [
                        "--input",
                        str(fixture),
                        "--json",
                        str(out_json),
                        "--markdown",
                        str(out_md),
                    ]
                )
            self.assertEqual(rc, 0)
            text = out_json.read_text(encoding="utf-8")
            parsed = json.loads(text, parse_constant=reject_constant)
            self.assertIsNone(parsed["overall"]["reported_cost_usd"])
            self.assertNotIn("Infinity", text)
            markdown = out_md.read_text(encoding="utf-8")
            self.assertIn("Reported cost USD: n/a", markdown)

            nan_fixture = Path(tmp) / "raw-nan"
            nan_run = new_baseline_run()
            nan_run["reported_cost_usd"] = float("nan")
            for result in nan_run["results"]:
                result["usage"] = {"raw_usage": {"cost": float("inf")}}
            write_json(nan_fixture / "llm-nan.json", nan_run)
            nan_out = Path(tmp) / "out-nan.json"
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                rc_nan = SUMMARIZER.main(["--input", str(nan_fixture), "--json", str(nan_out)])
            self.assertEqual(rc_nan, 0)
            nan_text = nan_out.read_text(encoding="utf-8")
            nan_parsed = json.loads(nan_text, parse_constant=reject_constant)
            self.assertEqual(nan_parsed["overall"]["reported_cost_usd"], 0.0)
            self.assertNotIn("NaN", nan_text)
            self.assertNotIn("Infinity", nan_text)
            self.assertIsNone(SUMMARIZER._finite_sum([1e308, 1e308]))
            self.assertEqual(SUMMARIZER._finite_sum([]), 0.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
