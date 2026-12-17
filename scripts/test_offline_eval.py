#!/usr/bin/env python3
"""Tests for scripts/evaluate-offline.py (stdlib unittest only, no network).

Run from the repository root:
    python scripts/test_offline_eval.py
"""
import hashlib
import importlib.util
import io
import json
import os
import subprocess
import tempfile
import unittest
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "evaluate-offline.py"
SUMMARIZER_SCRIPT = ROOT / "scripts" / "summarize-ai-runs.py"


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


EVALUATOR = load_module("nrea_evaluate_offline", SCRIPT)
SUMMARIZER = load_module("nrea_summarize_for_offline_tests", SUMMARIZER_SCRIPT)
HARNESS = EVALUATOR.HARNESS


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

QUOTE_ANSWER = (
    'ANSWER q1: {"seats":12,"subtotalCents":58800,"discountCents":11760,'
    '"totalCents":47040,"discountBps":2000}\n'
    'ANSWER q2: {"seats":3,"subtotalCents":14700,"discountCents":0,'
    '"totalCents":14700,"discountBps":0}\n'
)
BOOL_ANSWER = "ANSWER e1: true\nANSWER e2: false\n"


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


def write_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return path


def stable_output(out):
    """Drop wall-clock fields for determinism comparisons."""
    copy = json.loads(json.dumps(out))
    copy.pop("generated_utc", None)
    copy.pop("wall_clock_seconds", None)
    return copy


class OfflineEvaluationTests(unittest.TestCase):
    def make_suite(self, tmp_path, tasks=None, name="offline-test-suite"):
        tasks_file = Path(tmp_path) / "tasks.json"
        write_json(tasks_file, {"name": name, "tasks": tasks or [QUOTE_TASK, BOOL_TASK]})
        return tasks_file

    def test_manifest_evaluation_records_hashes_metadata_and_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            tasks_file = self.make_suite(tmp_path)
            artifacts = write_fixture(
                tmp_path / "artifacts",
                {
                    "decompiled/F1.cs": "// decompiled output\n",
                    "notes.txt": "tool-assisted sample\n",
                },
            )
            manifest = {
                "schema_version": "1.0",
                "variant": "baseline",
                "tool": {"name": "mock-tool", "version": "1.0", "mode": "decompile"},
                "answers": {
                    "F1": QUOTE_ANSWER,
                    "F3": {"text": BOOL_ANSWER, "source": "answers/F3.txt"},
                },
            }
            answers_file = write_json(tmp_path / "answers.json", manifest)
            out = EVALUATOR.evaluate(
                tasks_file,
                answers_path=answers_file,
                artifacts_dir=artifacts,
            )
            self.assertEqual(out["schema_version"], "1.0")
            self.assertEqual(out["provider"], "offline")
            self.assertEqual(out["model"], "mock-tool 1.0")
            self.assertEqual(out["mode"], "offline-tool-assisted")
            self.assertEqual(out["variant"], "baseline")
            self.assertEqual(out["measurement"], "MEASURED")
            self.assertEqual(out["reported_cost_usd"], 0.0)
            self.assertEqual(out["observed_models"], [])
            self.assertEqual(out["total_tasks"], 2)
            self.assertEqual(out["passed"], 2)
            self.assertEqual(out["success_rate"], 1.0)
            self.assertEqual(out["failure_summary"]["total_tasks"], 2)
            self.assertEqual(out["failure_summary"]["passed"], 2)
            self.assertEqual(out["failure_summary"]["counts"]["none"], 2)
            self.assertEqual(out["tool"]["name"], "mock-tool")
            self.assertEqual(
                out["answers_manifest_sha256"],
                hashlib.sha256(answers_file.read_bytes()).hexdigest(),
            )
            self.assertEqual(
                out["tasks_file_sha256"],
                hashlib.sha256(tasks_file.read_bytes()).hexdigest(),
            )

            first, second = out["results"]
            self.assertEqual(first["id"], "F1")
            self.assertEqual(first["task_type"], "function_io")
            self.assertTrue(first["success"])
            self.assertEqual(first["failure_class"], "none")
            self.assertEqual(first["measurement"], "MEASURED")
            self.assertEqual(first["parse_mode"], "answer_lines")
            self.assertIsNone(first["verdict"])
            self.assertEqual(len(first["function_io_cases"]), 2)
            self.assertTrue(all(case["correct"] for case in first["function_io_cases"]))
            self.assertEqual(first["answer"], QUOTE_ANSWER)
            self.assertEqual(first["answer_sha256"], HARNESS.sha256_text(QUOTE_ANSWER))
            self.assertEqual(first["answer_chars"], len(QUOTE_ANSWER))
            self.assertEqual(first["answer_source"], "manifest")
            self.assertFalse(first["answer_truncated"])
            self.assertIsNone(first["error"])
            self.assertIsNone(first["finish_reason"])
            self.assertEqual(first["usage"]["completion_tokens"], 0)
            self.assertEqual(
                first["task_sha256"],
                HARNESS.sha256_text(
                    json.dumps(QUOTE_TASK, sort_keys=True, separators=(",", ":"))
                ),
            )
            self.assertEqual(second["answer_source"], "F3.txt")
            self.assertTrue(second["success"])

            meta = out["precomputed_artifacts"]
            self.assertTrue(meta["provided"])
            self.assertEqual(meta["file_count"], 2)
            self.assertEqual(
                [row["path"] for row in meta["files"]],
                ["decompiled/F1.cs", "notes.txt"],
            )
            self.assertFalse(meta["truncated"])
            expected_lines = []
            for rel in ("decompiled/F1.cs", "notes.txt"):
                data = (artifacts / rel).read_bytes()
                expected_lines.append(
                    f"{rel}\0{len(data)}\0{hashlib.sha256(data).hexdigest()}\n"
                )
            self.assertEqual(
                meta["aggregate_sha256"],
                hashlib.sha256("".join(expected_lines).encode("utf-8")).hexdigest(),
            )
            serialized = json.dumps(out)
            self.assertNotIn(str(tmp_path), serialized)
            self.assertNotIn(tmp_path.as_posix(), serialized)
            self.assertTrue(any("no network" in note for note in out["notes"]))
            self.assertTrue(any("does not prove" in note for note in out["notes"]))

    def test_deterministic_scoring_and_failure_classes(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            tasks = [
                QUOTE_TASK,
                BOOL_TASK,
                {
                    "id": "F9",
                    "description": "Missing task answer.",
                    "type": "function_io",
                    "cases": [{"id": "x1", "input": [1], "expected": "1"}],
                },
            ]
            tasks_file = self.make_suite(tmp_path, tasks=tasks)
            manifest = {
                "answers": {
                    # All cases present, one wrong -> wrong_answer.
                    "F1": (
                        'ANSWER q1: {"seats":12,"subtotalCents":58800,"discountCents":11760,'
                        '"totalCents":47041,"discountBps":2000}\n'
                        'ANSWER q2: {"seats":3,"subtotalCents":14700,"discountCents":0,'
                        '"totalCents":14700,"discountBps":0}\n'
                    ),
                    # One case missing -> parse_error.
                    "F3": "ANSWER e1: true\n",
                    # F9 intentionally absent -> input_error parse_error.
                }
            }
            answers_file = write_json(tmp_path / "answers.json", manifest)
            out1 = EVALUATOR.evaluate(tasks_file, answers_path=answers_file)
            out2 = EVALUATOR.evaluate(tasks_file, answers_path=answers_file)
            self.assertEqual(stable_output(out1), stable_output(out2))
            results = {row["id"]: row for row in out1["results"]}
            self.assertFalse(results["F1"]["success"])
            self.assertEqual(results["F1"]["failure_class"], "wrong_answer")
            self.assertEqual(results["F1"]["measurement"], "MEASURED")
            self.assertEqual(results["F1"]["parse_mode"], "answer_lines")
            self.assertEqual(
                [c["correct"] for c in results["F1"]["function_io_cases"]], [False, True]
            )
            self.assertFalse(results["F3"]["success"])
            self.assertEqual(results["F3"]["failure_class"], "parse_error")
            self.assertEqual(results["F3"]["measurement"], "MEASURED")
            self.assertFalse(results["F9"]["success"])
            self.assertEqual(results["F9"]["failure_class"], "parse_error")
            self.assertEqual(results["F9"]["error"], "missing_answer")
            self.assertEqual(results["F9"]["error_type"], "OfflineInputError")
            self.assertEqual(results["F9"]["measurement"], "ERROR")
            self.assertEqual(len(results["F9"]["function_io_cases"]), 1)
            self.assertIsNone(results["F9"]["function_io_cases"][0]["answer_value"])
            self.assertEqual(out1["passed"], 0)
            self.assertEqual(out1["total_tasks"], 3)
            self.assertEqual(
                out1["failure_summary"]["by_task"],
                {
                    "F1": {"wrong_answer": 1},
                    "F3": {"parse_error": 1},
                    "F9": {"parse_error": 1},
                },
            )
            self.assertEqual(out1["failure_summary"]["counts"]["wrong_answer"], 1)
            self.assertEqual(out1["failure_summary"]["counts"]["parse_error"], 2)

            # UNKNOWN with all cases present is wrong_answer, not parse_error.
            manifest_unknown = {
                "answers": {
                    "F1": "ANSWER q1: UNKNOWN\nANSWER q2: UNKNOWN\n",
                    "F3": BOOL_ANSWER,
                    "F9": "ANSWER x1: 1\n",
                }
            }
            answers_unknown = write_json(tmp_path / "answers-unknown.json", manifest_unknown)
            out_unknown = EVALUATOR.evaluate(tasks_file, answers_path=answers_unknown)
            unknown_results = {row["id"]: row for row in out_unknown["results"]}
            self.assertEqual(unknown_results["F1"]["failure_class"], "wrong_answer")
            self.assertTrue(unknown_results["F3"]["success"])
            self.assertTrue(unknown_results["F9"]["success"])

    def test_answers_dir_mode_bounds_and_malformed_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            tasks = [
                QUOTE_TASK,
                BOOL_TASK,
                {
                    "id": "F9",
                    "description": "Missing file.",
                    "type": "function_io",
                    "cases": [{"id": "x1", "input": [1], "expected": "1"}],
                },
                {
                    "id": "../evil",
                    "description": "Unsafe id.",
                    "type": "function_io",
                    "cases": [{"id": "x1", "input": [1], "expected": "1"}],
                },
            ]
            tasks_file = self.make_suite(tmp_path, tasks=tasks)
            answers_dir = tmp_path / "answers"
            write_fixture(
                answers_dir,
                {
                    "F1.txt": QUOTE_ANSWER,
                    # Invalid UTF-8 bytes on a separate line must not crash parsing.
                    "F3.md": b"\xff\xfe\n" + BOOL_ANSWER.encode("utf-8"),
                },
            )
            out = EVALUATOR.evaluate(tasks_file, answers_dir=answers_dir)
            results = {row["id"]: row for row in out["results"]}
            self.assertTrue(results["F1"]["success"])
            self.assertEqual(results["F1"]["answer_source"], "F1.txt")
            self.assertFalse(results["F1"]["answer_truncated"])
            self.assertTrue(results["F3"]["success"])
            self.assertEqual(results["F3"]["answer_source"], "F3.md")
            self.assertEqual(results["F9"]["error"], "missing_answer")
            self.assertEqual(results["F9"]["measurement"], "ERROR")
            self.assertEqual(results["../evil"]["error"], "unsafe_task_id")
            self.assertEqual(results["../evil"]["failure_class"], "parse_error")

            # Character bound: tiny max_answer_chars truncates and records it.
            bounded = EVALUATOR.evaluate(
                tasks_file, answers_dir=answers_dir, max_answer_chars=10
            )
            bounded_results = {row["id"]: row for row in bounded["results"]}
            self.assertTrue(bounded_results["F1"]["answer_truncated"])
            self.assertEqual(bounded_results["F1"]["answer_chars"], 10)
            self.assertFalse(bounded_results["F1"]["success"])
            self.assertEqual(bounded_results["F1"]["failure_class"], "parse_error")
            self.assertEqual(bounded["budget"]["max_artifact_chars"], 10)

            # Zero bound is accepted and yields empty truncated answers.
            zero = EVALUATOR.evaluate(
                tasks_file, answers_dir=answers_dir, max_answer_chars=0
            )
            zero_results = {row["id"]: row for row in zero["results"]}
            self.assertEqual(zero_results["F1"]["answer_chars"], 0)
            self.assertTrue(zero_results["F1"]["answer_truncated"])
            with self.assertRaises(ValueError):
                EVALUATOR.evaluate(
                    tasks_file, answers_dir=answers_dir, max_answer_chars=-1
                )

            # Non-string answer values become bounded input errors, not crashes.
            manifest = {"answers": {"F1": ["not", "a", "string"], "F3": 123}}
            answers_file = write_json(tmp_path / "bad-values.json", manifest)
            bad = EVALUATOR.evaluate(tasks_file, answers_path=answers_file)
            bad_results = {row["id"]: row for row in bad["results"]}
            self.assertEqual(bad_results["F1"]["error"], "invalid_answer_value")
            self.assertEqual(bad_results["F1"]["measurement"], "ERROR")
            self.assertEqual(bad_results["F3"]["failure_class"], "parse_error")

    def test_malformed_inputs_fail_cleanly_without_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            tasks_file = self.make_suite(tmp_path)
            out_file = tmp_path / "out" / "raw.json"

            # Invalid JSON manifest.
            bad_json = tmp_path / "bad.json"
            bad_json.write_text("{not json", encoding="utf-8")
            err = io.StringIO()
            with redirect_stderr(err):
                rc = EVALUATOR.main(
                    ["--tasks", str(tasks_file), "--answers", str(bad_json), "--out", str(out_file)]
                )
            self.assertEqual(rc, 2)
            self.assertIn("invalid JSON", err.getvalue())
            self.assertFalse(out_file.exists())

            # Manifest missing 'answers' object.
            no_answers = write_json(tmp_path / "no-answers.json", {"variant": "x"})
            err = io.StringIO()
            with redirect_stderr(err):
                rc = EVALUATOR.main(
                    ["--tasks", str(tasks_file), "--answers", str(no_answers), "--out", str(out_file)]
                )
            self.assertEqual(rc, 2)
            self.assertIn("answers", err.getvalue())
            self.assertFalse(out_file.exists())

            # Oversized manifest is rejected by the byte bound.
            big_manifest = write_json(
                tmp_path / "big.json",
                {"answers": {"F1": "x" * 200, "F3": "y"}},
            )
            with mock.patch.object(EVALUATOR, "MAX_MANIFEST_BYTES", 100):
                err = io.StringIO()
                with redirect_stderr(err):
                    rc = EVALUATOR.main(
                        [
                            "--tasks",
                            str(tasks_file),
                            "--answers",
                            str(big_manifest),
                            "--out",
                            str(out_file),
                        ]
                    )
            self.assertEqual(rc, 2)
            self.assertIn("exceeds", err.getvalue())
            self.assertFalse(out_file.exists())

            # Oversized tasks file is rejected by the byte bound.
            with mock.patch.object(EVALUATOR, "MAX_TASKS_BYTES", 10):
                with self.assertRaises(ValueError):
                    EVALUATOR.evaluate(tasks_file, answers_path=bad_json)

            # Duplicate task ids are rejected.
            dup_tasks = tmp_path / "dup-tasks.json"
            write_json(
                dup_tasks,
                {"name": "dup", "tasks": [QUOTE_TASK, QUOTE_TASK]},
            )
            with self.assertRaises(ValueError):
                EVALUATOR.evaluate(dup_tasks, answers_path=no_answers)

            # Verdict task without --release is rejected.
            verdict_tasks = tmp_path / "verdict-tasks.json"
            write_json(
                verdict_tasks,
                {
                    "name": "verdict",
                    "tasks": [
                        {
                            "id": "T1",
                            "description": "marker",
                            "type": "marker",
                            "marker": "MOCK_MARKER",
                            "expected_contains": ["MOCK_MARKER"],
                        }
                    ],
                },
            )
            manifest = write_json(
                tmp_path / "verdict-answers.json",
                {"answers": {"T1": "VERDICT: PRESENT\nMOCK_MARKER"}},
            )
            with self.assertRaises(ValueError):
                EVALUATOR.evaluate(verdict_tasks, answers_path=manifest)

    def test_artifact_metadata_bounds(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifacts = write_fixture(
                Path(tmp) / "artifacts",
                {
                    "a.txt": "aaaa",
                    "b.txt": "bbbbbbbb",
                    "c.txt": "cc",
                },
            )
            meta = EVALUATOR.collect_artifacts_metadata(
                artifacts, max_files=10, max_file_bytes=5, max_total_bytes=4
            )
            rows = {row["path"]: row for row in meta["files"]}
            self.assertIsNotNone(rows["a.txt"]["sha256"])
            self.assertNotIn("skipped_reason", rows["a.txt"])
            self.assertIsNone(rows["b.txt"]["sha256"])
            self.assertEqual(rows["b.txt"]["skipped_reason"], "file_too_large")
            self.assertIsNone(rows["c.txt"]["sha256"])
            self.assertEqual(rows["c.txt"]["skipped_reason"], "total_byte_limit")
            self.assertEqual(meta["total_bytes_hashed"], 4)
            self.assertFalse(meta["truncated"])
            limited = EVALUATOR.collect_artifacts_metadata(artifacts, max_files=1)
            self.assertTrue(limited["truncated"])
            self.assertEqual(limited["file_count"], 1)
            with self.assertRaises(ValueError):
                EVALUATOR.collect_artifacts_metadata(Path(tmp) / "missing")

    def test_artifact_metadata_skips_links_and_bounds_entries(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "artifacts"
            outside = Path(tmp) / "outside"
            (root / "sub").mkdir(parents=True)
            outside.mkdir()
            (root / "a.txt").write_text("a", encoding="utf-8")
            (root / "sub" / "b.txt").write_text("bb", encoding="utf-8")
            (outside / "secret.txt").write_text("secret", encoding="utf-8")
            link = root / "linked"
            linked = False
            if os.name == "nt":
                res = subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(link), str(outside)],
                    capture_output=True,
                    text=True,
                )
                linked = res.returncode == 0 and link.exists()
            else:
                try:
                    os.symlink(outside, link, target_is_directory=True)
                    linked = True
                except OSError:
                    linked = False
            if not linked:
                try:
                    os.symlink(outside, link, target_is_directory=True)
                    linked = True
                except OSError:
                    self.skipTest("directory link creation unavailable")
            meta = EVALUATOR.collect_artifacts_metadata(root)
            self.assertEqual(
                [row["path"] for row in meta["files"]],
                ["a.txt", "sub/b.txt"],
            )
            self.assertFalse(meta["truncated"])
            self.assertEqual(meta["limits"]["max_entries"], EVALUATOR.MAX_ARTIFACT_ENTRIES)
            self.assertEqual(meta["listing_errors"], 0)
            self.assertEqual(meta["entry_errors"], 0)
            with self.assertRaises(ValueError):
                EVALUATOR.collect_artifacts_metadata(link)
            bounded = EVALUATOR.collect_artifacts_metadata(root, max_entries=1)
            self.assertTrue(bounded["truncated"])
            self.assertEqual(bounded["file_count"], 0)

    def test_artifact_metadata_unlistable_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "artifacts"
            locked = root / "locked"
            locked.mkdir(parents=True)
            (root / "ok.txt").write_text("ok", encoding="utf-8")
            (locked / "hidden.txt").write_text("hidden", encoding="utf-8")
            restore = None
            if os.name == "nt":
                deny = subprocess.run(
                    ["icacls", str(locked), "/deny", "*S-1-1-0:(RD)"],
                    capture_output=True,
                    text=True,
                )
                if deny.returncode != 0:
                    self.skipTest("icacls deny setup unavailable")

                def restore():
                    result = subprocess.run(
                        ["icacls", str(locked), "/remove:d", "*S-1-1-0"],
                        capture_output=True,
                        text=True,
                    )
                    if result.returncode != 0:
                        raise RuntimeError(
                            "icacls restore failed with exit code "
                            f"{result.returncode}: {result.stderr.strip()}"
                        )

            else:
                if hasattr(os, "geteuid") and os.geteuid() == 0:
                    self.skipTest("root can list mode-000 directories")
                original_mode = locked.stat().st_mode & 0o777
                try:
                    locked.chmod(0)
                except OSError:
                    self.skipTest("chmod 000 setup unavailable")

                def restore():
                    locked.chmod(original_mode)

            try:
                meta = EVALUATOR.collect_artifacts_metadata(root)
            finally:
                if restore is not None:
                    restore()
            self.assertGreaterEqual(meta["listing_errors"], 1)
            self.assertTrue(meta["truncated"])
            self.assertEqual([row["path"] for row in meta["files"]], ["ok.txt"])

    def test_artifact_metadata_entry_errors_are_counted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "artifacts"
            root.mkdir()
            (root / "ok.txt").write_text("ok", encoding="utf-8")
            (root / "bad.txt").write_text("bad", encoding="utf-8")
            original = EVALUATOR._is_link_like

            def fake(path):
                if str(path).endswith("bad.txt"):
                    raise OSError("simulated stat failure")
                return original(path)

            with mock.patch.object(EVALUATOR, "_is_link_like", side_effect=fake):
                meta = EVALUATOR.collect_artifacts_metadata(root)
            self.assertGreaterEqual(meta["entry_errors"], 1)
            self.assertTrue(meta["truncated"])
            self.assertEqual([row["path"] for row in meta["files"]], ["ok.txt"])

    def verdict_run(self, root, tasks=None):
        tasks = tasks or [{"id": "R", "type": "marker", "marker": "ABCDEF", "description": "literal"}]
        suite = self.make_suite(root, tasks=tasks)
        answers = write_json(root / "answers.json", {"answers": {"R": "VERDICT: ABSENT"}})
        return EVALUATOR.evaluate(suite, answers_path=answers, release_dir=root / "release")

    def test_exact_byte_controls(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            release = root / "release"
            for name, data, present in [
                ("large", b"." * 200000 + b"ABCDEF", True),
                ("gap", b"ABC\xffDEF", False),
                ("nrea-app", b"ABCDEF", True),
            ]:
                with self.subTest(name=name):
                    write_fixture(release, {name: data})
                    row = self.verdict_run(root)["results"][0]
                    (release / name).unlink()
                    self.assertEqual(row["ground_truth_present"], present)
                    self.assertEqual(row["success"], not present)
            with self.assertRaisesRegex(ValueError, "empty release"):
                self.verdict_run(root)

    def test_inventory_hash_and_chunk_boundaries(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            release = write_fixture(root / "release", {"a": b"ABC", "b": b"DEF"})
            before = self.verdict_run(root)
            self.assertFalse(before["results"][0]["ground_truth_present"])
            (release / "a").write_bytes(b"ABCDEF")
            with mock.patch.object(EVALUATOR, "HASH_CHUNK_BYTES", 2):
                after = self.verdict_run(root)
            self.assertTrue(after["results"][0]["ground_truth_present"])
            meta = after["release_inventory"]
            self.assertTrue(meta["complete"])
            self.assertEqual(meta["file_count"], 2)
            self.assertEqual(meta["total_bytes"], 9)
            self.assertNotEqual(before["release_inventory"]["aggregate_sha256"], meta["aggregate_sha256"])
            lines = "".join(f"{name}\0{len(data)}\0{hashlib.sha256(data).hexdigest()}\n"
                            for name, data in [("a", b"ABCDEF"), ("b", b"DEF")])
            self.assertEqual(meta["aggregate_sha256"], hashlib.sha256(lines.encode()).hexdigest())

    def test_path_and_marker_tasks_share_one_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            release = write_fixture(root / "release", {"app/notes.TXT": "aé日b"})
            tasks = [
                {"id": "C", "description": "constant", "type": "constant", "marker": "é日"},
                {"id": "S", "description": "extension", "type": "source_extension", "extensions": [".txt"]},
                {"id": "G", "description": "glob", "type": "file_glob", "globs": ["**/*.txt"]},
                {"id": "N", "description": "missing", "type": "file_glob", "globs": ["**/*.map"]},
                QUOTE_TASK,
            ]
            suite = self.make_suite(root, tasks=tasks)
            answers = write_json(root / "answers.json", {"answers": {"F1": QUOTE_ANSWER}})
            with mock.patch.object(EVALUATOR, "HASH_CHUNK_BYTES", 3), mock.patch.object(
                EVALUATOR, "_hash_and_match", wraps=EVALUATOR._hash_and_match
            ) as reader:
                run = EVALUATOR.evaluate(suite, answers_path=answers, release_dir=release, artifacts_dir=release)
            self.assertEqual(reader.call_count, 1)
            observed = [row["ground_truth_present"] for row in run["results"]]
            self.assertEqual(observed, [True, True, True, False, True])
            digest = run["release_inventory"]["aggregate_sha256"]
            self.assertEqual(digest, run["precomputed_artifacts"]["aggregate_sha256"])

    def test_incomplete_release_never_scores_absence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            release = write_fixture(root / "release", {"a": b"a", "b": b"b"})
            original = EVALUATOR.collect_artifacts_metadata
            for limit in ["max_files", "max_entries", "max_file_bytes", "max_total_bytes"]:
                with self.subTest(limit=limit), mock.patch.object(
                    EVALUATOR, "collect_artifacts_metadata",
                    side_effect=lambda *args, **opts: original(*args, **opts, **{limit: 0}),
                ), self.assertRaisesRegex(ValueError, "incomplete release"):
                    self.verdict_run(root)
            for target in ["_hash_and_match", "os.scandir"]:
                module = EVALUATOR.os if target.startswith("os.") else EVALUATOR
                with mock.patch.object(module, target.split(".")[-1], side_effect=OSError), self.assertRaisesRegex(
                    ValueError, "incomplete release"
                ):
                    self.verdict_run(root)
            for size in [0, 2]:
                with self.assertRaises(OSError):
                    EVALUATOR._hash_and_match(release / "a", size, set())

    def test_linked_release_inputs_are_not_scored(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            release = write_fixture(root / "release", {"a": "a"})
            outside = write_fixture(root / "other", {"b": "ABCDEF"})
            try:
                (release / "b").symlink_to(outside / "b")
                (root / "alias").symlink_to(root, target_is_directory=True)
            except OSError:
                self.skipTest("symlink creation unavailable")
            with self.assertRaisesRegex(ValueError, "link"):
                self.verdict_run(root)
            (release / "b").unlink()
            with self.assertRaisesRegex(ValueError, "linked parent"):
                self.verdict_run(root / "alias")

    def test_invalid_selectors_and_duplicate_json_fail_before_scoring(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            release = write_fixture(root / "release", {"app": b"x"})
            for spec in [{"type": "other"}, {"type": "marker", "marker": ""},
                         {"type": "constant", "marker": "a" * 4097}, {"type": "file_glob", "globs": []},
                         {"type": "source_extension", "extensions": ".js"}]:
                with self.subTest(kind=spec["type"]), self.assertRaises(ValueError):
                    self.verdict_run(root, [{"id": "R", "description": "invalid", **spec}])
            with mock.patch.object(EVALUATOR, "MAX_RELEASE_MARKERS", 0), self.assertRaises(ValueError):
                self.verdict_run(root)
            answers = root / "answers.json"
            answers.write_text('{"answers":{"R":"ok","R":"wrong"}}')
            with self.assertRaisesRegex(ValueError, "duplicate JSON"):
                EVALUATOR.evaluate(root / "tasks.json", answers_path=answers, release_dir=release)

    def test_cli_refuses_empty_release_without_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            release = write_fixture(root / "release", {"empty": b""})
            suite = self.make_suite(root, tasks=[{"id": "R", "description": "marker", "type": "marker", "marker": "M"}])
            answers = write_json(root / "answers.json", {"answers": {"R": "VERDICT: ABSENT"}})
            report = root / "out.json"
            with redirect_stderr(io.StringIO()):
                status = EVALUATOR.main([
                    "--tasks", str(suite), "--answers", str(answers),
                    "--release", str(release), "--out", str(report),
                ])
            self.assertEqual(status, 2)
            self.assertFalse(report.exists())

    def test_verdict_task_oracle_with_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            release = write_fixture(
                tmp_path / "release", {"notes.txt": "MOCK_MARKER appears here\n"}
            )
            tasks_file = tmp_path / "tasks.json"
            write_json(
                tasks_file,
                {
                    "name": "verdict-suite",
                    "tasks": [
                        {
                            "id": "T1",
                            "description": "Recover marker",
                            "type": "marker",
                            "marker": "MOCK_MARKER",
                            "expected_contains": ["MOCK_MARKER"],
                        },
                        {
                            "id": "T2",
                            "description": "Missing marker",
                            "type": "marker",
                            "marker": "MISSING_MARKER",
                            "expected_contains": ["MISSING_MARKER"],
                        },
                    ],
                },
            )
            answers_file = write_json(
                tmp_path / "answers.json",
                {
                    "answers": {
                        "T1": "VERDICT: PRESENT\nMOCK_MARKER in notes.txt",
                        "T2": "VERDICT: ABSENT\nnot found",
                    }
                },
            )
            out = EVALUATOR.evaluate(
                tasks_file, answers_path=answers_file, release_dir=release
            )
            first, second = out["results"]
            self.assertTrue(first["ground_truth_present"])
            self.assertTrue(first["success"])
            self.assertEqual(first["verdict"], "PRESENT")
            self.assertEqual(first["failure_class"], "none")
            self.assertFalse(second["ground_truth_present"])
            self.assertTrue(second["success"])
            self.assertEqual(second["verdict"], "ABSENT")
            self.assertEqual(out["passed"], 2)
            self.assertEqual(out["release"], "release")

    def test_summarizer_compatibility(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            tasks_file = self.make_suite(tmp_path)
            manifest = write_json(
                tmp_path / "answers.json",
                {
                    "variant": "baseline",
                    "tool": "mock-tool 1.0",
                    "answers": {
                        "F1": QUOTE_ANSWER,
                        "F3": "ANSWER e1: true\nANSWER e2: true\n",
                    },
                },
            )
            raw_dir = tmp_path / "raw"
            out_file = raw_dir / "offline-baseline.json"
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                rc = EVALUATOR.main(
                    [
                        "--tasks",
                        str(tasks_file),
                        "--answers",
                        str(manifest),
                        "--out",
                        str(out_file),
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertTrue(out_file.is_file())

            err = io.StringIO()
            with redirect_stderr(err):
                summary = SUMMARIZER.summarize(str(raw_dir))
            self.assertEqual(err.getvalue(), "")
            self.assertEqual(summary["overall"]["runs"], 1)
            self.assertEqual(summary["overall"]["skipped_files"], [])
            self.assertEqual(summary["overall"]["total_tasks"], 2)
            self.assertEqual(summary["overall"]["passed"], 1)
            self.assertEqual(summary["overall"]["failed"], 1)
            self.assertEqual(summary["overall"]["cases_total"], 4)
            self.assertEqual(summary["overall"]["cases_passed"], 3)
            self.assertEqual(summary["overall"]["cases_failed"], 1)
            self.assertEqual(summary["overall"]["case_success_rate"], 0.75)
            self.assertEqual(summary["overall"]["providers"], ["offline"])
            self.assertEqual(summary["overall"]["models"], ["mock-tool 1.0"])
            self.assertEqual(summary["overall"]["reported_cost_usd"], 0.0)
            self.assertEqual(
                summary["overall"]["failure_counts"],
                {
                    "none": 1,
                    "budget_exhausted": 0,
                    "timeout": 0,
                    "wrong_answer": 1,
                    "parse_error": 0,
                    "provider_error": 0,
                    "other": 0,
                },
            )
            self.assertEqual(summary["overall"]["per_task"]["F1"]["passed"], 1)
            self.assertEqual(summary["overall"]["per_task"]["F3"]["failed"], 1)
            self.assertEqual(
                summary["overall"]["per_task"]["F3"]["failure_counts"]["wrong_answer"], 1
            )
            run = summary["runs"][0]
            self.assertEqual(run["variant"], "baseline")
            self.assertEqual(run["failure_class_source"], "recorded")
            self.assertEqual(run["provider"], "offline")
            self.assertIsNone(run["max_tokens"])
            self.assertEqual(run["results"][0]["failure_class"], "none")
            self.assertEqual(run["results"][1]["failure_class"], "wrong_answer")
            self.assertEqual(summary["statistics"]["method"], "clopper-pearson-exact")
            self.assertIn(
                "variant=baseline;provider=offline;model=mock-tool 1.0;max_tokens=unknown",
                summary["groups"],
            )
            markdown = SUMMARIZER.render_markdown(summary)
            self.assertIn("Failure classes", markdown)
            self.assertIn("offline-baseline.json", markdown)
            self.assertIn("3/4", markdown)
            summary_text = json.dumps(summary)
            self.assertNotIn(str(tmp_path), summary_text)
            self.assertNotIn(tmp_path.as_posix(), summary_text)
            self.assertNotIn(str(tmp_path), markdown)
            self.assertNotIn(tmp_path.as_posix(), markdown)

    def test_evaluation_makes_no_network_calls(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            tasks_file = self.make_suite(tmp_path)
            manifest = write_json(
                tmp_path / "answers.json",
                {"answers": {"F1": QUOTE_ANSWER, "F3": BOOL_ANSWER}},
            )
            with mock.patch.object(
                urllib.request,
                "urlopen",
                side_effect=AssertionError("network call attempted"),
            ):
                out = EVALUATOR.evaluate(tasks_file, answers_path=manifest)
            self.assertEqual(out["passed"], 2)
            self.assertEqual(out["reported_cost_usd"], 0.0)


class ClientExposureRegression(unittest.TestCase):
    fixtures = ROOT / "fixtures/server-isolation-demo"
    suite = ROOT / "benchmarks/tasks/server-isolation.json"
    rules = {"R1", "R2", "R3", "R4", "R5", "R6"}
    shared = {"P1", "P2"}

    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)
        self.markers = {task["id"]: task["marker"].encode("utf-8")
                        for task in json.loads(self.suite.read_bytes())["tasks"]}

    def replay(self, root, expected_status, *, variant="client", gate=True, artifacts=None, answers=None, extra=()):
        output = self.work / "report.json"
        output.unlink(missing_ok=True)
        args = ["--tasks", str(self.suite), "--answers", str(answers or self.suite.with_suffix("") / (variant + ".json")),
                "--release", str(root), "--artifacts", str(artifacts or root), "--out", str(output), *extra]
        if gate:
            args.append("--require-match")
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors:
            status = EVALUATOR.main(args)
        self.assertEqual(status, expected_status, errors.getvalue())
        if status == 2:
            self.assertFalse(output.exists())
            return None
        return json.loads(output.read_bytes())

    def test_real_clients_match_independent_byte_probes_and_recorded_inputs(self):
        for variant, module, expected in [("client", "client.mjs", self.shared),
                                          ("client-insecure-example", "app.mjs", self.shared | self.rules)]:
            with self.subTest(variant=variant):
                root = self.fixtures / variant
                data = (root / module).read_bytes()
                report = self.replay(root, 0, variant=variant)
                previous = ROOT / "benchmarks/raw/server-isolation-demo/markers" / (variant + ".json")
                recorded = json.loads(previous.read_bytes())
                for field in ("tasks_file_sha256", "answers_manifest_sha256"):
                    self.assertEqual(report[field], recorded[field])
                inventory = report["release_inventory"]
                self.assertIs(inventory["complete"], True)
                self.assertEqual(inventory["scope"], "all-regular-files-utf8-literals-v1")
                self.assertEqual(inventory["file_count"], 1)
                self.assertEqual(inventory["total_bytes"], len(data))
                self.assertEqual(inventory["aggregate_sha256"], recorded["precomputed_artifacts"]["aggregate_sha256"])
                self.assertEqual(report["precomputed_artifacts"]["files"], [{
                    "path": module, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                }])
                self.assertEqual(report["passed"], 9)
                self.assertEqual(report["total_tasks"], 9)
                self.assertEqual(set(self.markers), self.rules | self.shared | {"N1"})
                self.assertEqual({key for key, marker in self.markers.items() if marker in data}, expected)
                self.assertEqual({row["id"]: row["ground_truth_present"] for row in report["results"]},
                                 {key: key in expected for key in self.markers})

    def test_thin_client_regressions_write_failed_reports(self):
        root = self.work / "client"
        root.mkdir()
        data = (self.fixtures / "client/client.mjs").read_bytes()
        for marker in sorted(self.rules | {"N1"}):
            with self.subTest(marker=marker):
                (root / "client.mjs").write_bytes(data + b"\n" + self.markers[marker])
                report = self.replay(root, 1)
                self.assertEqual([row["id"] for row in report["results"] if not row["success"]], [marker])
                self.assertEqual(report["passed"], 8)
        self.assertEqual(self.replay(root, 0, gate=False)["passed"], 8)

    def test_empty_or_unrelated_input_is_not_improvement(self):
        root = self.work / "client"
        root.mkdir()
        (root / "client.mjs").write_bytes(b"")
        self.replay(root, 2)
        (root / "client.mjs").write_bytes(b"unrelated")
        report = self.replay(root, 1)
        self.assertEqual({row["id"] for row in report["results"] if not row["success"]}, self.shared)

    def test_complete_score_does_not_override_missing_evidence(self):
        root = self.fixtures / "client"
        empty = self.work / "empty"
        empty.mkdir()
        self.assertEqual(self.replay(root, 1, artifacts=empty)["passed"], 9)
        manifest = json.loads((self.suite.with_suffix("") / "client.json").read_bytes())
        manifest["answers"]["R1"] += " " * 128
        answers = self.work / "answers.json"
        answers.write_text(json.dumps(manifest), encoding="utf-8")
        report = self.replay(root, 1, answers=answers, extra=("--max-answer-chars", "64"))
        self.assertEqual(report["passed"], 9)
        self.assertTrue(any(row["answer_truncated"] for row in report["results"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
