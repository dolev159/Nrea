#!/usr/bin/env python3
"""Tests for scripts/summarize-ai-runs.py (stdlib unittest only, no network).

Run from the repository root:
    python scripts/test_summarize_ai_runs.py
"""
import importlib.util
import io
import json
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
