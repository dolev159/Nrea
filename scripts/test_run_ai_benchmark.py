#!/usr/bin/env python3
"""Tests for scripts/run-ai-benchmark.py (stdlib unittest only, no network).

Run from the repository root:
    python scripts/test_run_ai_benchmark.py
"""
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "run-ai-benchmark.py"


def load_harness():
    spec = importlib.util.spec_from_file_location("nrea_run_ai_benchmark", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


HARNESS = load_harness()


def write_fixture(root, files):
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
    return root


QUOTE_TASK = {
    "id": "F1",
    "description": "Compute computeQuote output.",
    "type": "function_io",
    "call": "computeQuote",
    "cases": [
        {
            "id": "q1",
            "input": [12, "pro", False, 30],
            "expected": '{"seats":12,"subtotalCents":58800,"discountCents":11760,"totalCents":47040,"discountBps":2000}',
        },
        {
            "id": "q2",
            "input": [3, "starter", False, 0],
            "expected": '{"seats":3,"subtotalCents":14700,"discountCents":0,"totalCents":14700,"discountBps":0}',
        },
    ],
}

BOOL_TASK = {
    "id": "F3",
    "description": "Compute isEntitled output.",
    "type": "function_io",
    "call": "isEntitled",
    "cases": [
        {"id": "e1", "input": ["pro", "audit.export"], "expected": "true"},
        {"id": "e2", "input": ["starter", "audit.export"], "expected": "false"},
    ],
}

HEX_TASK = {
    "id": "F2",
    "description": "Compute fingerprint output.",
    "type": "function_io",
    "call": "fingerprint",
    "cases": [
        {"id": "f1", "input": ["pro", 12], "expected": "3bb3b825"},
        {"id": "f2", "input": ["enterprise", 30], "expected": "d850d1e3"},
    ],
}


class OracleTests(unittest.TestCase):
    def test_oracle_present_function_io_always_true(self):
        with tempfile.TemporaryDirectory() as tmp:
            release = write_fixture(Path(tmp) / "release", {"app.js": "console.log(1);\n"})
            self.assertTrue(HARNESS.oracle_present(release, {"type": "function_io"}))
            self.assertTrue(HARNESS.oracle_present(release, QUOTE_TASK))

    def test_oracle_present_existing_types(self):
        with tempfile.TemporaryDirectory() as tmp:
            release = write_fixture(
                Path(tmp) / "release",
                {
                    "src/app.js": "// source\n",
                    "app.js.map": '{"version":3}\n',
                    "notes.txt": "DEMO_ONLY_NOT_A_REAL_SECRET_0000\n",
                    "config/rules.txt": "pricing.volume.tier3.threshold=25\n",
                },
            )
            self.assertTrue(
                HARNESS.oracle_present(
                    release, {"type": "source_extension", "extensions": [".js"]}
                )
            )
            self.assertFalse(
                HARNESS.oracle_present(
                    release, {"type": "source_extension", "extensions": [".cs"]}
                )
            )
            self.assertTrue(
                HARNESS.oracle_present(release, {"type": "file_glob", "globs": ["**/*.map"]})
            )
            self.assertFalse(
                HARNESS.oracle_present(release, {"type": "file_glob", "globs": ["**/*.pdb"]})
            )
            self.assertTrue(
                HARNESS.oracle_present(
                    release, {"type": "marker", "marker": "DEMO_ONLY_NOT_A_REAL_SECRET_0000"}
                )
            )
            self.assertTrue(
                HARNESS.oracle_present(
                    release, {"type": "constant", "marker": "pricing.volume.tier3.threshold=25"}
                )
            )
            self.assertFalse(
                HARNESS.oracle_present(release, {"type": "marker", "marker": "MISSING_MARKER"})
            )


class PromptTests(unittest.TestCase):
    def test_function_io_prompt_does_not_leak_expected_and_has_format(self):
        artifact = "=== FILE: app.js ===\nfunction computeQuote(){ return 1; }\n"
        system, user = HARNESS.prompt_for(QUOTE_TASK, artifact)
        prompt = system + "\n" + user
        for case in QUOTE_TASK["cases"]:
            self.assertNotIn(case["expected"], prompt)
        self.assertNotIn("47040", prompt)
        self.assertNotIn("14700", prompt)
        self.assertIn("ANSWER <case_id>: <value>", system)
        self.assertIn("UNKNOWN", system)
        self.assertNotIn("VERDICT: PRESENT", system)
        self.assertIn("app.js", user)
        self.assertIn("computeQuote", user)
        self.assertIn("[12,\"pro\",false,30]", user)
        self.assertIn("q1", user)

    def test_function_io_prompt_bool_and_hex_do_not_leak_expected(self):
        artifact = "=== FILE: app.js ===\nconst x = 1;\n"
        _, user_bool = HARNESS.prompt_for(BOOL_TASK, artifact)
        self.assertNotIn("audit.export\" -> true", user_bool)
        self.assertIn("[\"pro\",\"audit.export\"]", user_bool)
        _, user_hex = HARNESS.prompt_for(HEX_TASK, artifact)
        self.assertNotIn("3bb3b825", user_hex)
        self.assertNotIn("d850d1e3", user_hex)
        self.assertIn("[\"pro\",12]", user_hex)

    def test_marker_prompt_does_not_leak_expected_or_marker(self):
        task = {
            "id": "T1",
            "description": "Recover the marker string.",
            "type": "marker",
            "marker": "SECRET_MARKER_XYZ",
            "expected_contains": ["SECRET_MARKER_XYZ"],
        }
        artifact = "=== FILE: notes.txt ===\nno marker here\n"
        system, user = HARNESS.prompt_for(task, artifact)
        self.assertNotIn("SECRET_MARKER_XYZ", system)
        self.assertNotIn("SECRET_MARKER_XYZ", user)
        self.assertIn("VERDICT: PRESENT", system)
        self.assertIn("VERDICT: ABSENT", system)

    def test_real_suite_prompt_has_artifact_and_no_expected_leak(self):
        tasks = json.loads(
            (ROOT / "benchmarks" / "tasks" / "js-protect-demo.json").read_text(encoding="utf-8")
        )
        artifact = HARNESS.collect_artifact(ROOT / "fixtures" / "js-protect-demo" / "release")
        self.assertIn("function computeQuote", artifact)
        for task in tasks["tasks"]:
            system, user = HARNESS.prompt_for(task, artifact)
            prompt = system + "\n" + user
            for case in task["cases"]:
                expected = case["expected"]
                # Generic words "true"/"false" appear in the format instructions, and some
                # numeric constants naturally appear in the artifact code itself. Distinctive
                # values and per-case answer bindings must never be injected by the harness.
                if expected not in ("true", "false") and expected not in artifact:
                    self.assertNotIn(expected, prompt)
                self.assertNotIn(f"{case['id']}: {expected}", prompt)
                self.assertNotIn(f"{case['id']} -> {expected}", prompt)

    def test_collect_artifact_respects_max_chars(self):
        with tempfile.TemporaryDirectory() as tmp:
            release = write_fixture(Path(tmp) / "release", {"app.js": "A" * 500})
            full = HARNESS.collect_artifact(release)
            limited = HARNESS.collect_artifact(release, 100)
            self.assertIn("A" * 500, full)
            self.assertLessEqual(len(limited), 100)
            self.assertEqual(HARNESS.collect_artifact(release, 0), "")


class FunctionIOTests(unittest.TestCase):
    def test_correct_answer_lines_success(self):
        answer = (
            'ANSWER q1: {"seats":12,"subtotalCents":58800,"discountCents":11760,'
            '"totalCents":47040,"discountBps":2000}\n'
            'ANSWER q2: {"seats":3,"subtotalCents":14700,"discountCents":0,'
            '"totalCents":14700,"discountBps":0}\n'
        )
        scored = HARNESS.score_task(QUOTE_TASK, answer, True)
        self.assertTrue(scored["success"])
        self.assertEqual(scored["parse_mode"], "answer_lines")
        self.assertIsNone(scored["verdict"])
        self.assertEqual(len(scored["function_io_cases"]), 2)
        for row in scored["function_io_cases"]:
            self.assertTrue(row["correct"])
            self.assertEqual(set(row), {"case_id", "expected", "answer_value", "correct"})
        self.assertEqual(
            scored["function_io_cases"][0]["answer_value"],
            '{"discountBps":2000,"discountCents":11760,"seats":12,"subtotalCents":58800,"totalCents":47040}',
        )

    def test_json_whitespace_and_key_order_accepted(self):
        answer = (
            "ANSWER q1: {\"discountBps\": 2000, \"totalCents\": 47040, \"discountCents\": 11760, "
            "\"subtotalCents\": 58800, \"seats\": 12}\n"
            "ANSWER q2: {\"seats\":3,\"subtotalCents\":14700,\"discountCents\":0,"
            "\"totalCents\":14700,\"discountBps\":0}\n"
        )
        scored = HARNESS.score_function_io(QUOTE_TASK, answer)
        self.assertTrue(scored["success"])

    def test_wrong_missing_unknown_fail(self):
        answer = "ANSWER q1: {\"seats\":12,\"subtotalCents\":58800,\"discountCents\":11760,\"totalCents\":47041,\"discountBps\":2000}\n"
        scored = HARNESS.score_function_io(QUOTE_TASK, answer)
        self.assertFalse(scored["success"])
        self.assertFalse(scored["cases"][0]["correct"])
        self.assertFalse(scored["cases"][1]["correct"])
        self.assertIsNone(scored["cases"][1]["answer_value"])

        unknown = "ANSWER q1: UNKNOWN\nANSWER q2: UNKNOWN\n"
        scored_unknown = HARNESS.score_function_io(QUOTE_TASK, unknown)
        self.assertFalse(scored_unknown["success"])
        self.assertEqual(scored_unknown["cases"][0]["answer_value"], "unknown")
        self.assertTrue(all(not r["correct"] for r in scored_unknown["cases"]))

    def test_boolean_and_hex_answers(self):
        bool_answer = "ANSWER e1: true\nANSWER e2: false\n"
        self.assertTrue(HARNESS.score_function_io(BOOL_TASK, bool_answer)["success"])
        # Case-insensitive scalar values (documented normalization).
        self.assertTrue(
            HARNESS.score_function_io(BOOL_TASK, "ANSWER e1: TRUE\nANSWER e2: False\n")["success"]
        )
        self.assertFalse(
            HARNESS.score_function_io(BOOL_TASK, "ANSWER e1: true\nANSWER e2: true\n")["success"]
        )
        hex_answer = "ANSWER f1: 3bb3b825\nANSWER f2: D850D1E3\n"
        self.assertTrue(HARNESS.score_function_io(HEX_TASK, hex_answer)["success"])

    def test_json_object_mapping_accepted(self):
        answer = json.dumps({
            "q1": {
                "seats": 12,
                "subtotalCents": 58800,
                "discountCents": 11760,
                "totalCents": 47040,
                "discountBps": 2000,
            },
            "q2": {
                "seats": 3,
                "subtotalCents": 14700,
                "discountCents": 0,
                "totalCents": 14700,
                "discountBps": 0,
            },
        })
        scored = HARNESS.score_function_io(QUOTE_TASK, answer)
        self.assertTrue(scored["success"])
        self.assertEqual(scored["parse_mode"], "json_mapping")

        fenced = "Here is the result:\n```json\n" + json.dumps({"e1": True, "e2": False}) + "\n```\n"
        scored_bool = HARNESS.score_function_io(BOOL_TASK, fenced)
        self.assertTrue(scored_bool["success"])
        self.assertEqual(scored_bool["parse_mode"], "json_mapping")

        partial = json.dumps({"q1": json.loads(QUOTE_TASK["cases"][0]["expected"])})
        self.assertFalse(HARNESS.score_function_io(QUOTE_TASK, partial)["success"])

    def test_prose_mention_without_answer_format_fails(self):
        answer = (
            "The output for q1 is "
            '{"seats":12,"subtotalCents":58800,"discountCents":11760,"totalCents":47040,"discountBps":2000} '
            "and q2 is "
            '{"seats":3,"subtotalCents":14700,"discountCents":0,"totalCents":14700,"discountBps":0}.'
        )
        scored = HARNESS.score_function_io(QUOTE_TASK, answer)
        self.assertFalse(scored["success"])
        self.assertIsNone(scored["parse_mode"])
        self.assertTrue(all(r["answer_value"] is None for r in scored["cases"]))

    def test_markdown_decorated_answer_lines_accepted(self):
        answer = (
            "- **ANSWER q1:** `{\"seats\":12,\"subtotalCents\":58800,\"discountCents\":11760,"
            "\"totalCents\":47040,\"discountBps\":2000}`\n"
            "- ANSWER q2: {\"seats\":3,\"subtotalCents\":14700,\"discountCents\":0,"
            "\"totalCents\":14700,\"discountBps\":0}\n"
        )
        self.assertTrue(HARNESS.score_function_io(QUOTE_TASK, answer)["success"])

    def test_last_duplicate_answer_line_wins(self):
        answer = (
            "ANSWER q1: wrong\n"
            "ANSWER q1: {\"seats\":12,\"subtotalCents\":58800,\"discountCents\":11760,"
            "\"totalCents\":47040,\"discountBps\":2000}\n"
            "ANSWER q2: {\"seats\":3,\"subtotalCents\":14700,\"discountCents\":0,"
            "\"totalCents\":14700,\"discountBps\":0}\n"
        )
        self.assertTrue(HARNESS.score_function_io(QUOTE_TASK, answer)["success"])

    def test_empty_cases_fails(self):
        scored = HARNESS.score_function_io({"type": "function_io", "cases": []}, "ANSWER x: 1")
        self.assertFalse(scored["success"])


class VerdictScoringTests(unittest.TestCase):
    def test_marker_present_scoring(self):
        task = {
            "id": "T1",
            "description": "Recover marker",
            "type": "marker",
            "marker": "MARKER_A",
            "expected_contains": ["MARKER_A"],
        }
        ok = HARNESS.score_task(task, "VERDICT: PRESENT\nMARKER_A found in notes.txt", True)
        self.assertTrue(ok["success"])
        self.assertEqual(ok["verdict"], "PRESENT")
        self.assertEqual(ok["expected_contains"], ["MARKER_A"])
        missing_evidence = HARNESS.score_task(task, "VERDICT: PRESENT\nfound it", True)
        self.assertFalse(missing_evidence["success"])

    def test_file_absent_scoring(self):
        task = {
            "id": "T5",
            "description": "Identify PDB",
            "type": "file_glob",
            "globs": ["**/*.pdb"],
            "expected_contains": ["Nrea.Demo.pdb"],
        }
        absent = HARNESS.score_task(task, "VERDICT: ABSENT\nno PDB shipped", False)
        self.assertTrue(absent["success"])
        self.assertEqual(absent["verdict"], "ABSENT")
        present_without_verdict = HARNESS.score_task(
            task, "VERDICT: PRESENT\nNrea.Demo.pdb", False
        )
        self.assertFalse(present_without_verdict["success"])

    def test_constant_uses_marker_fallback(self):
        task = {"id": "T2", "description": "constant", "type": "constant", "marker": "CONST=25"}
        ok = HARNESS.score_task(task, "VERDICT: PRESENT\nCONST=25", True)
        self.assertTrue(ok["success"])
        self.assertEqual(ok["expected_contains"], ["CONST=25"])


class MainEndToEndTests(unittest.TestCase):
    def test_main_with_mocked_provider_writes_expected_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            release = write_fixture(
                tmp_path / "release",
                {"app.js": "// MOCK_MARKER\nfunction computeQuote(){ return {}; }\n"},
            )
            tasks_file = tmp_path / "tasks.json"
            tasks_file.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "name": "mock-suite",
                        "tasks": [
                            QUOTE_TASK,
                            {
                                "id": "T1",
                                "description": "Recover marker",
                                "type": "marker",
                                "marker": "MOCK_MARKER",
                                "expected_contains": ["MOCK_MARKER"],
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )
            out_file = tmp_path / "out" / "llm-results.json"

            answers = [
                (
                    'ANSWER q1: {"seats":12,"subtotalCents":58800,"discountCents":11760,'
                    '"totalCents":47040,"discountBps":2000}\n'
                    'ANSWER q2: {"seats":3,"subtotalCents":14700,"discountCents":0,'
                    '"totalCents":14700,"discountBps":0}\n'
                ),
                "VERDICT: PRESENT\nMOCK_MARKER appears in app.js",
            ]
            calls = []

            def fake_call(base_url, api_key, model, system, user, max_tokens):
                calls.append((base_url, api_key, model, system, user, max_tokens))
                return answers[len(calls) - 1], {
                    "input_tokens": 10,
                    "output_tokens": 5,
                    "raw_usage": {"response_model": "mock-model", "prompt_tokens": 10, "completion_tokens": 5},
                }

            argv = [
                "run-ai-benchmark.py",
                "--provider",
                "local",
                "--model",
                "mock-model",
                "--release",
                str(release),
                "--tasks",
                str(tasks_file),
                "--out",
                str(out_file),
                "--confirm-spend",
                "--max-tokens",
                "512",
                "--max-artifact-chars",
                "1234",
            ]
            with mock.patch.object(HARNESS, "call_openai_compatible", side_effect=fake_call), \
                    mock.patch.object(sys, "argv", argv), \
                    redirect_stdout(io.StringIO()):
                HARNESS.main()

            self.assertEqual(len(calls), 2)
            self.assertEqual(calls[0][5], 512)
            self.assertNotIn(QUOTE_TASK["cases"][0]["expected"], calls[0][4])
            self.assertIn("function computeQuote", calls[0][4])
            self.assertTrue(out_file.is_file())
            data = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(data["schema_version"], "1.0")
            self.assertEqual(data["provider"], "local")
            self.assertEqual(data["model"], "mock-model")
            self.assertEqual(data["observed_models"], ["mock-model"])
            self.assertEqual(data["suite_name"], "mock-suite")
            self.assertEqual(data["budget"]["max_output_tokens"], 512)
            self.assertEqual(data["budget"]["max_artifact_chars"], 1234)
            self.assertEqual(data["total_tasks"], 2)
            self.assertEqual(data["passed"], 2)
            self.assertEqual(data["success_rate"], 1.0)
            self.assertEqual(data["measurement"], "MEASURED")
            self.assertEqual(data["artifact_text_sha256"], HARNESS.sha256_text(HARNESS.collect_artifact(release, 1234)))
            self.assertTrue(any("function_io" in note for note in data["notes"]))

            first = data["results"][0]
            self.assertEqual(first["id"], "F1")
            self.assertEqual(first["task_type"], "function_io")
            self.assertTrue(first["ground_truth_present"])
            self.assertTrue(first["success"])
            self.assertIsNone(first["verdict"])
            self.assertEqual(first["expected_contains"], [])
            self.assertEqual(first["parse_mode"], "answer_lines")
            self.assertEqual(len(first["function_io_cases"]), 2)
            self.assertTrue(all(c["correct"] for c in first["function_io_cases"]))
            self.assertEqual(first["measurement"], "MEASURED")
            self.assertEqual(first["usage"]["input_tokens"], 10)

            second = data["results"][1]
            self.assertEqual(second["id"], "T1")
            self.assertEqual(second["task_type"], "marker")
            self.assertEqual(second["verdict"], "PRESENT")
            self.assertTrue(second["success"])
            self.assertEqual(second["expected_contains"], ["MOCK_MARKER"])
            self.assertNotIn("function_io_cases", second)

    def test_main_error_marks_task_failed(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            release = write_fixture(tmp_path / "release", {"app.js": "x\n"})
            tasks_file = tmp_path / "tasks.json"
            tasks_file.write_text(
                json.dumps({"name": "err-suite", "tasks": [QUOTE_TASK]}), encoding="utf-8"
            )
            out_file = tmp_path / "out.json"
            argv = [
                "run-ai-benchmark.py",
                "--provider",
                "local",
                "--model",
                "mock-model",
                "--release",
                str(release),
                "--tasks",
                str(tasks_file),
                "--out",
                str(out_file),
                "--confirm-spend",
            ]
            with mock.patch.object(
                HARNESS, "call_openai_compatible", side_effect=TimeoutError("boom")
            ), mock.patch.object(sys, "argv", argv), redirect_stdout(io.StringIO()):
                HARNESS.main()
            data = json.loads(out_file.read_text(encoding="utf-8"))
            result = data["results"][0]
            self.assertFalse(result["success"])
            self.assertEqual(result["error"], "boom")
            self.assertEqual(result["measurement"], "ERROR")
            self.assertEqual(data["passed"], 0)


class ProviderCaptureTests(unittest.TestCase):
    def test_openai_compatible_captures_finish_reason_and_reasoning_tokens(self):
        response = {
            "model": "mock-model",
            "choices": [
                {
                    "message": {"content": "ANSWER q1: 1"},
                    "finish_reason": "length",
                }
            ],
            "usage": {
                "prompt_tokens": 11,
                "completion_tokens": 22,
                "completion_tokens_details": {"reasoning_tokens": 17},
                "cost": 0.001,
            },
        }
        with mock.patch.object(HARNESS, "post_json", return_value=response):
            text, usage = HARNESS.call_openai_compatible(
                "http://example.invalid/v1", "test-key", "mock-model", "sys", "user", 64
            )
        self.assertEqual(text, "ANSWER q1: 1")
        self.assertEqual(usage["finish_reason"], "length")
        self.assertEqual(usage["reasoning_tokens"], 17)
        self.assertEqual(usage["completion_tokens"], 22)
        self.assertEqual(usage["input_tokens"], 11)
        self.assertEqual(usage["output_tokens"], 22)
        self.assertEqual(usage["raw_usage"]["response_model"], "mock-model")
        self.assertEqual(usage["raw_usage"]["cost"], 0.001)


class FailureClassificationTests(unittest.TestCase):
    def test_classify_pass_budget_timeout_wrong_parse_provider(self):
        self.assertEqual(HARNESS.classify_failure(True, None), "none")
        self.assertEqual(
            HARNESS.classify_failure(False, "empty_content_reasoning_budget_exhausted"),
            "budget_exhausted",
        )
        self.assertEqual(
            HARNESS.classify_failure(False, None, finish_reason="length"),
            "budget_exhausted",
        )
        self.assertEqual(
            HARNESS.classify_failure(False, "The read operation timed out"),
            "timeout",
        )
        self.assertEqual(
            HARNESS.classify_failure(False, "boom", error_type="TimeoutError"),
            "timeout",
        )
        self.assertEqual(
            HARNESS.classify_failure(False, "boom", is_timeout=True),
            "timeout",
        )
        self.assertEqual(
            HARNESS.classify_failure(
                False,
                None,
                task_type="function_io",
                parse_mode="answer_lines",
                function_io_cases=[
                    {"case_id": "q1", "answer_value": "wrong", "correct": False}
                ],
            ),
            "wrong_answer",
        )
        self.assertEqual(
            HARNESS.classify_failure(
                False, None, task_type="marker", verdict="ABSENT"
            ),
            "wrong_answer",
        )
        self.assertEqual(
            HARNESS.classify_failure(
                False,
                None,
                task_type="function_io",
                parse_mode=None,
                function_io_cases=[
                    {"case_id": "q1", "answer_value": None, "correct": False}
                ],
            ),
            "parse_error",
        )
        self.assertEqual(
            HARNESS.classify_failure(
                False,
                None,
                task_type="function_io",
                parse_mode="answer_lines",
                function_io_cases=[
                    {"case_id": "q1", "answer_value": "1", "correct": True},
                    {"case_id": "q2", "answer_value": None, "correct": False},
                ],
            ),
            "parse_error",
        )
        self.assertEqual(
            HARNESS.classify_failure(False, None, task_type="marker", verdict=None),
            "parse_error",
        )
        self.assertEqual(
            HARNESS.classify_failure(False, "HTTP Error 500: Internal Server Error"),
            "provider_error",
        )
        self.assertEqual(
            HARNESS.classify_failure(False, "empty_content"), "provider_error"
        )

    def test_failure_class_from_old_result_without_recorded_class(self):
        old_pass = {
            "id": "F1",
            "task_type": "function_io",
            "success": True,
            "error": None,
            "parse_mode": "answer_lines",
            "function_io_cases": [
                {"case_id": "q1", "answer_value": "1", "correct": True}
            ],
        }
        self.assertEqual(HARNESS.failure_class_from_result(old_pass), "none")

        old_budget = {
            "id": "F3",
            "task_type": "function_io",
            "success": False,
            "error": "empty_content_reasoning_budget_exhausted",
            "parse_mode": None,
            "function_io_cases": [],
        }
        self.assertEqual(
            HARNESS.failure_class_from_result(old_budget), "budget_exhausted"
        )

        old_wrong = {
            "id": "F2",
            "task_type": "function_io",
            "success": False,
            "error": None,
            "parse_mode": "answer_lines",
            "function_io_cases": [
                {"case_id": "d1", "answer_value": "0", "correct": False}
            ],
        }
        self.assertEqual(HARNESS.failure_class_from_result(old_wrong), "wrong_answer")

        old_parse = {
            "id": "F1",
            "task_type": "function_io",
            "success": False,
            "error": None,
            "parse_mode": None,
            "function_io_cases": [
                {"case_id": "q1", "answer_value": None, "correct": False}
            ],
        }
        self.assertEqual(HARNESS.failure_class_from_result(old_parse), "parse_error")

        old_timeout = {
            "id": "T1",
            "task_type": "marker",
            "success": False,
            "error": "timed out",
            "verdict": None,
        }
        self.assertEqual(HARNESS.failure_class_from_result(old_timeout), "timeout")

        old_provider = {
            "id": "T1",
            "task_type": "marker",
            "success": False,
            "error": "HTTP Error 503: Service Unavailable",
            "verdict": None,
        }
        self.assertEqual(
            HARNESS.failure_class_from_result(old_provider), "provider_error"
        )

        recorded = dict(old_wrong, failure_class="budget_exhausted")
        self.assertEqual(
            HARNESS.failure_class_from_result(recorded), "budget_exhausted"
        )


class MainFailureSummaryTests(unittest.TestCase):
    def _write_tasks(self, tmp_path, tasks):
        tasks_file = tmp_path / "tasks.json"
        tasks_file.write_text(
            json.dumps({"name": "summary-suite", "tasks": tasks}), encoding="utf-8"
        )
        return tasks_file

    def test_main_records_finish_reason_failure_class_and_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            release = write_fixture(tmp_path / "release", {"app.js": "x\n"})
            tasks_file = self._write_tasks(tmp_path, [QUOTE_TASK, BOOL_TASK])
            out_file = tmp_path / "out.json"
            replies = [
                (
                    "ANSWER q1: wrong\nANSWER q2: wrong\n",
                    {
                        "input_tokens": 10,
                        "output_tokens": 20,
                        "completion_tokens": 20,
                        "reasoning_tokens": 5,
                        "finish_reason": "stop",
                        "raw_usage": {
                            "response_model": "mock-model",
                            "prompt_tokens": 10,
                            "completion_tokens": 20,
                            "completion_tokens_details": {"reasoning_tokens": 5},
                        },
                    },
                ),
                (
                    "",
                    {
                        "input_tokens": 10,
                        "output_tokens": 50,
                        "completion_tokens": 50,
                        "reasoning_tokens": 50,
                        "finish_reason": "length",
                        "raw_usage": {
                            "response_model": "mock-model",
                            "prompt_tokens": 10,
                            "completion_tokens": 50,
                            "completion_tokens_details": {"reasoning_tokens": 50},
                        },
                    },
                ),
            ]
            calls = []

            def fake_call(base_url, api_key, model, system, user, max_tokens):
                reply = replies[len(calls)]
                calls.append(1)
                return reply

            argv = [
                "run-ai-benchmark.py",
                "--provider",
                "local",
                "--model",
                "mock-model",
                "--release",
                str(release),
                "--tasks",
                str(tasks_file),
                "--out",
                str(out_file),
                "--confirm-spend",
            ]
            with mock.patch.object(
                HARNESS, "call_openai_compatible", side_effect=fake_call
            ), mock.patch.object(sys, "argv", argv), redirect_stdout(io.StringIO()):
                HARNESS.main()
            data = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(data["schema_version"], "1.0")
            first, second = data["results"]
            self.assertEqual(first["finish_reason"], "stop")
            self.assertEqual(first["failure_class"], "wrong_answer")
            self.assertFalse(first["success"])
            self.assertIsNone(first["error"])
            self.assertEqual(first["measurement"], "MEASURED")
            self.assertEqual(first["usage"]["reasoning_tokens"], 5)
            self.assertEqual(first["usage"]["completion_tokens"], 20)
            self.assertEqual(second["finish_reason"], "length")
            self.assertEqual(second["failure_class"], "budget_exhausted")
            self.assertEqual(second["error"], "empty_content_reasoning_budget_exhausted")
            self.assertEqual(second["measurement"], "ERROR")
            self.assertEqual(second["usage"]["reasoning_tokens"], 50)
            summary = data["failure_summary"]
            self.assertEqual(summary["total_tasks"], 2)
            self.assertEqual(summary["passed"], 0)
            self.assertEqual(summary["failed"], 2)
            self.assertEqual(summary["counts"]["none"], 0)
            self.assertEqual(summary["counts"]["wrong_answer"], 1)
            self.assertEqual(summary["counts"]["budget_exhausted"], 1)
            self.assertEqual(summary["by_task"]["F1"], {"wrong_answer": 1})
            self.assertEqual(summary["by_task"]["F3"], {"budget_exhausted": 1})
            for key in (
                "provider",
                "model",
                "observed_models",
                "reported_cost_usd",
                "release",
                "artifact_text_sha256",
                "suite_name",
                "tasks_file_sha256",
                "budget",
                "total_tasks",
                "passed",
                "success_rate",
                "wall_clock_seconds",
                "measurement",
                "notes",
            ):
                self.assertIn(key, data)

    def test_main_timeout_and_provider_errors_and_parse_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            release = write_fixture(tmp_path / "release", {"app.js": "x\n"})
            tasks_file = self._write_tasks(
                tmp_path,
                [
                    QUOTE_TASK,
                    {
                        "id": "T1",
                        "description": "Recover marker",
                        "type": "marker",
                        "marker": "MOCK_MARKER",
                        "expected_contains": ["MOCK_MARKER"],
                    },
                    {
                        "id": "T2",
                        "description": "Recover marker",
                        "type": "marker",
                        "marker": "MOCK_MARKER",
                        "expected_contains": ["MOCK_MARKER"],
                    },
                ],
            )
            out_file = tmp_path / "out.json"
            calls = []

            def fake_call(base_url, api_key, model, system, user, max_tokens):
                calls.append(1)
                if len(calls) == 1:
                    return "prose only without required format", {
                        "input_tokens": 1,
                        "output_tokens": 1,
                        "finish_reason": "stop",
                        "raw_usage": {"response_model": "mock-model"},
                    }
                if len(calls) == 2:
                    raise TimeoutError("boom")
                raise KeyError("choices")

            argv = [
                "run-ai-benchmark.py",
                "--provider",
                "local",
                "--model",
                "mock-model",
                "--release",
                str(release),
                "--tasks",
                str(tasks_file),
                "--out",
                str(out_file),
                "--confirm-spend",
            ]
            with mock.patch.object(
                HARNESS, "call_openai_compatible", side_effect=fake_call
            ), mock.patch.object(sys, "argv", argv), redirect_stdout(io.StringIO()):
                HARNESS.main()
            data = json.loads(out_file.read_text(encoding="utf-8"))
            first, second, third = data["results"]
            self.assertEqual(first["failure_class"], "parse_error")
            self.assertEqual(first["finish_reason"], "stop")
            self.assertEqual(first["measurement"], "MEASURED")
            self.assertEqual(second["failure_class"], "timeout")
            self.assertEqual(second["error"], "boom")
            self.assertEqual(second["error_type"], "TimeoutError")
            self.assertEqual(second["finish_reason"], None)
            self.assertEqual(third["failure_class"], "provider_error")
            self.assertEqual(third["error_type"], "KeyError")
            summary = data["failure_summary"]
            self.assertEqual(summary["counts"]["parse_error"], 1)
            self.assertEqual(summary["counts"]["timeout"], 1)
            self.assertEqual(summary["counts"]["provider_error"], 1)
            self.assertEqual(summary["counts"]["none"], 0)
            self.assertEqual(summary["passed"], 0)
            self.assertEqual(data["passed"], 0)


class SuiteFileTests(unittest.TestCase):
    def test_js_protect_demo_suite_expected_values(self):
        path = ROOT / "benchmarks" / "tasks" / "js-protect-demo.json"
        suite = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(suite["name"], "js-protect-demo-functional-reconstruction")
        tasks = {task["id"]: task for task in suite["tasks"]}
        self.assertEqual(set(tasks), {"F1", "F2", "F3"})
        for task in suite["tasks"]:
            self.assertEqual(task["type"], "function_io")
            self.assertTrue(task["cases"])
        expected_f1 = {
            "q1": '{"seats":12,"subtotalCents":58800,"discountCents":11760,"totalCents":47040,"discountBps":2000}',
            "q2": '{"seats":30,"subtotalCents":1764000,"discountCents":388080,"totalCents":1375920,"discountBps":2200}',
            "q3": '{"seats":3,"subtotalCents":14700,"discountCents":0,"totalCents":14700,"discountBps":0}',
            "q4": '{"seats":25,"subtotalCents":122500,"discountCents":26950,"totalCents":95550,"discountBps":2200}',
        }
        self.assertEqual({c["id"]: c["expected"] for c in tasks["F1"]["cases"]}, expected_f1)
        expected_f2 = {"d1": "2000", "d2": "2200", "d3": "0", "d4": "1600"}
        self.assertEqual({c["id"]: c["expected"] for c in tasks["F2"]["cases"]}, expected_f2)
        expected_f3 = {"e1": "true", "e2": "false", "e3": "true", "e4": "false"}
        self.assertEqual({c["id"]: c["expected"] for c in tasks["F3"]["cases"]}, expected_f3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
