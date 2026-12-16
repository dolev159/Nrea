#!/usr/bin/env python3
"""Tests for scripts/human-benchmark.py (stdlib unittest only).

Run from the repository root:
    python benchmarks/human/test_human_harness.py
"""
import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
SCRIPT = ROOT / "scripts" / "human-benchmark.py"


def load_harness():
    spec = importlib.util.spec_from_file_location("nrea_human_benchmark", SCRIPT)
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


def run_cli(args, input_text=None, timeout=30):
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        input=input_text,
        text=True,
        capture_output=True,
        timeout=timeout,
    )


class OracleTests(unittest.TestCase):
    def test_oracle_ground_truth_types_and_root_metadata_exclusion(self):
        with tempfile.TemporaryDirectory() as tmp:
            release = write_fixture(
                Path(tmp) / "artifact",
                {
                    "src/main.c": "int level_score(void) { return 7; }\n",
                    "web/app.js.map": '{"version": 3}\n',
                    "docs/design-notes.md": "Economy tuning lives in config/economy.json\n",
                    "nrea-manifest.json": "ROOT-METADATA-MARKER\n",
                    "big/oversized.txt": ("x" * 200_001) + "OVERSIZED-MARKER",
                },
            )
            self.assertTrue(
                HARNESS.oracle_present(
                    release,
                    {"type": "source_extension", "extensions": [".c"]},
                )
            )
            self.assertFalse(
                HARNESS.oracle_present(
                    release,
                    {"type": "source_extension", "extensions": [".cs"]},
                )
            )
            self.assertTrue(
                HARNESS.oracle_present(release, {"type": "file_glob", "globs": ["**/*.map"]})
            )
            self.assertTrue(
                HARNESS.oracle_present(
                    release, {"type": "file_glob", "globs": ["src/**/*.c"]}
                )
            )
            self.assertFalse(
                HARNESS.oracle_present(release, {"type": "file_glob", "globs": ["**/*.pdb"]})
            )
            self.assertTrue(
                HARNESS.oracle_present(
                    release, {"type": "marker", "marker": "Economy tuning lives in"}
                )
            )
            self.assertTrue(
                HARNESS.oracle_present(
                    release, {"type": "constant", "marker": "level_score"}
                )
            )
            # Root nrea-* metadata is excluded, like the LLM harness oracle.
            self.assertFalse(
                HARNESS.oracle_present(
                    release, {"type": "marker", "marker": "ROOT-METADATA-MARKER"}
                )
            )
            # Files larger than MAX_FILE_BYTES are skipped for marker/constant tasks.
            self.assertFalse(
                HARNESS.oracle_present(
                    release, {"type": "marker", "marker": "OVERSIZED-MARKER"}
                )
            )

    def test_artifact_sha256_matches_nrea_aggregate_algorithm(self):
        with tempfile.TemporaryDirectory() as tmp:
            release = write_fixture(
                Path(tmp) / "artifact",
                {
                    "b.txt": "beta\n",
                    "a/file.bin": b"\x00\x01\x02",
                    "nrea-manifest.json": '{"ignored": true}\n',
                },
            )
            expected_lines = []
            for rel in ("a/file.bin", "b.txt"):
                data = (release / rel).read_bytes()
                expected_lines.append(
                    f"{rel}\0{len(data)}\0{hashlib.sha256(data).hexdigest()}\n"
                )
            expected = hashlib.sha256("".join(expected_lines).encode("utf-8")).hexdigest()
            self.assertEqual(HARNESS.artifact_aggregate_sha256(release), expected)
            # Root nrea-* metadata changes must not affect the aggregate.
            (release / "nrea-manifest.json").write_text('{"changed": true}\n', encoding="utf-8")
            self.assertEqual(HARNESS.artifact_aggregate_sha256(release), expected)

    def test_actual_task_hashes_and_fixture_hashes_match_recorded_evidence(self):
        # The task hash formula matches scripts/run-ai-benchmark.py (recorded LLM evidence).
        tasks_path = ROOT / "benchmarks" / "tasks" / "generic-release.json"
        doc = json.loads(tasks_path.read_text(encoding="utf-8"))
        self.assertEqual(
            HARNESS.task_sha256(doc["tasks"][0]),
            "087f94dce03ad6e5e3424c0f36857bcef93bf93ede39741e4860de29028c08e4",
        )
        # The artifact aggregate hash matches NREA's recorded baseline hashes.
        generic = ROOT / "fixtures" / "generic-release"
        js = ROOT / "fixtures" / "javascript-demo"
        if generic.is_dir():
            self.assertEqual(
                HARNESS.artifact_aggregate_sha256(generic),
                "6a487e34cb7c7cca0a3deb91ca68dc5cbc3419682f498fb4ac3ab0ebd9182039",
            )
        if js.is_dir():
            self.assertEqual(
                HARNESS.artifact_aggregate_sha256(js),
                "6dc2c2f77dbc76a905a08621cb460e2c26505947ffcd5ed07434e50e5722289d",
            )


class ScoringTests(unittest.TestCase):
    def test_present_scoring(self):
        task = {"expected_contains": ["main.c", "Level_Score"]}
        self.assertEqual(
            HARNESS.score_answer(task, "Found src/main.c with level_score", True, False),
            (True, True, False),
        )
        self.assertEqual(
            HARNESS.score_answer(task, "only main.c", True, False), (False, False, False)
        )
        self.assertEqual(
            HARNESS.score_answer(task, "SKIP", True, False), (False, False, True)
        )
        self.assertEqual(
            HARNESS.score_answer(task, "main.c level_score", True, True),
            (False, False, False),
        )

    def test_absent_scoring(self):
        task = {"type": "file_glob", "globs": ["**/*.pdb"], "expected_contains": ["app.pdb"]}
        self.assertEqual(HARNESS.score_answer(task, "ABSENT", False, False), (True, False, False))
        self.assertEqual(
            HARNESS.score_answer(task, "  absent - no PDB file", False, False),
            (True, False, False),
        )
        self.assertEqual(
            HARNESS.score_answer(task, "No, app.pdb is not present", False, False),
            (False, False, False),
        )
        self.assertEqual(
            HARNESS.score_answer(task, "ABSENT", False, True), (False, False, False)
        )
        self.assertEqual(
            HARNESS.score_answer(task, "SKIP", False, False), (False, False, True)
        )


class SessionCliTests(unittest.TestCase):
    def make_suite(self, tmp):
        release = write_fixture(
            Path(tmp) / "artifact-a",
            {
                "src/main.c": "int level_score(void) { return 7; }\n",
                "docs/notes.md": "MARKER-XYZ-999 lives here\n",
                "nrea-manifest.json": "ROOT-METADATA-MARKER\n",
            },
        )
        tasks_doc = {
            "schema_version": "1.0",
            "name": "unit-test-suite",
            "tasks": [
                {
                    "id": "T1",
                    "description": "Identify whether C source code is shipped",
                    "type": "source_extension",
                    "extensions": [".c"],
                    "expected_contains": ["main.c"],
                },
                {
                    "id": "T2",
                    "description": "Identify whether a source map is shipped",
                    "type": "file_glob",
                    "globs": ["**/*.map"],
                    "expected_contains": ["app.js.map"],
                },
                {
                    "id": "T3",
                    "description": "Recover the synthetic marker",
                    "type": "marker",
                    "marker": "MARKER-XYZ-999",
                    "expected_contains": ["MARKER-XYZ-999"],
                },
                {
                    "id": "T4",
                    "description": "Recover the marker stored only in root metadata",
                    "type": "marker",
                    "marker": "ROOT-METADATA-MARKER",
                    "expected_contains": ["ROOT-METADATA-MARKER"],
                },
                {
                    "id": "T5",
                    "description": "Identify the synthetic scoring function name",
                    "type": "constant",
                    "marker": "level_score",
                    "expected_contains": ["level_score"],
                },
            ],
        }
        tasks_path = Path(tmp) / "tasks.json"
        tasks_path.write_text(json.dumps(tasks_doc, indent=2) + "\n", encoding="utf-8")
        return release, tasks_path, tasks_doc

    def test_session_output_schema_scoring_and_no_prompt_leak(self):
        with tempfile.TemporaryDirectory() as tmp:
            release, tasks_path, tasks_doc = self.make_suite(tmp)
            out_path = Path(tmp) / "result.json"
            hidden = "secret-variant-label-42"
            answers = [
                "src/main.c contains the application source.\n.\n",
                "ABSENT\n.\n",
                "marker-xyz-999 found in docs/notes.md\n.\n",
                "ABSENT: only root nrea metadata has it\n.\n",
                "SKIP\n",
            ]
            proc = run_cli(
                [
                    "--release",
                    str(release),
                    "--tasks",
                    str(tasks_path),
                    "--participant",
                    "P-UNIT-01",
                    "--out",
                    str(out_path),
                    "--per-task-seconds",
                    "5",
                    "--hidden-variant",
                    hidden,
                ],
                input_text="".join(answers),
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(out_path.is_file())
            data = json.loads(out_path.read_text(encoding="utf-8"))

            required_top = {
                "schema_version",
                "generated_utc",
                "participant",
                "release",
                "artifact_sha256",
                "suite_name",
                "tasks_file_sha256",
                "hidden_variant",
                "budget",
                "total_tasks",
                "passed",
                "success_rate",
                "total_elapsed_seconds",
                "measurement",
                "results",
                "notes",
            }
            self.assertTrue(required_top.issubset(data.keys()))
            self.assertEqual(data["schema_version"], "1.0")
            self.assertEqual(data["participant"], "P-UNIT-01")
            self.assertEqual(data["release"], "artifact-a")
            self.assertEqual(data["hidden_variant"], hidden)
            self.assertEqual(data["suite_name"], "unit-test-suite")
            self.assertEqual(data["budget"], {"per_task_seconds": 5.0})
            self.assertEqual(data["total_tasks"], 5)
            self.assertEqual(data["passed"], 4)
            self.assertEqual(data["success_rate"], 4 / 5)
            self.assertEqual(data["measurement"], "MEASURED (human participant session)")
            self.assertEqual(
                data["artifact_sha256"], HARNESS.artifact_aggregate_sha256(release)
            )
            self.assertEqual(
                data["tasks_file_sha256"],
                hashlib.sha256(tasks_path.read_text(encoding="utf-8").encode("utf-8")).hexdigest(),
            )

            results = data["results"]
            self.assertEqual([r["id"] for r in results], ["T1", "T2", "T3", "T4", "T5"])
            self.assertEqual(
                [r["ground_truth_present"] for r in results],
                [True, False, True, False, True],
            )
            self.assertEqual([r["success"] for r in results], [True, True, True, True, False])
            self.assertEqual([r["timed_out"] for r in results], [False] * 5)
            self.assertEqual(results[0]["recovered"], True)
            self.assertEqual(results[4]["answer"], "SKIP")
            self.assertEqual(results[4]["skipped"], True)
            required_result = {
                "id",
                "description",
                "task_sha256",
                "ground_truth_present",
                "answer",
                "success",
                "elapsed_seconds",
                "timed_out",
                "measurement",
            }
            for result in results:
                self.assertTrue(required_result.issubset(result.keys()))
                self.assertEqual(result["measurement"], "MEASURED (human participant session)")
                self.assertGreaterEqual(result["elapsed_seconds"], 0)
                self.assertLessEqual(result["elapsed_seconds"], 5.0)
            self.assertAlmostEqual(
                data["total_elapsed_seconds"],
                round(sum(r["elapsed_seconds"] for r in results), 3),
                places=3,
            )

            # Prompts shown to the participant must not leak expected_contains, marker,
            # ground truth, or the hidden variant label.
            prompt_text = proc.stdout
            self.assertNotIn(hidden, prompt_text)
            for task in tasks_doc["tasks"]:
                for secret in (task.get("expected_contains") or []) + (
                    [task["marker"]] if task.get("marker") else []
                ):
                    self.assertNotIn(secret, prompt_text)

    def test_timeout_with_tiny_budget_and_piped_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            release, tasks_path, _ = self.make_suite(tmp)
            out_path = Path(tmp) / "timeout.json"
            budget = 0.1
            proc = subprocess.Popen(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--release",
                    str(release),
                    "--tasks",
                    str(tasks_path),
                    "--participant",
                    "P-UNIT-TIMEOUT",
                    "--out",
                    str(out_path),
                    "--per-task-seconds",
                    str(budget),
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                # Send an unterminated partial answer and keep the pipe open:
                # no "." terminator arrives within the tiny budget.
                proc.stdin.write("partial answer without terminator\n")
                proc.stdin.flush()
                proc.wait(timeout=15)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
                if proc.stdin and not proc.stdin.closed:
                    proc.stdin.close()
            stdout = proc.stdout.read() if proc.stdout else ""
            stderr = proc.stderr.read() if proc.stderr else ""
            for stream in (proc.stdout, proc.stderr):
                if stream:
                    stream.close()
            self.assertEqual(proc.returncode, 0, stderr)
            self.assertIn("Task 1/5: T1", stdout)
            data = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(data["passed"], 0)
            self.assertEqual(data["total_tasks"], 5)
            self.assertEqual(data["measurement"], "MEASURED (human participant session)")
            for result in data["results"]:
                self.assertTrue(result["timed_out"])
                self.assertFalse(result["success"])
                self.assertLessEqual(result["elapsed_seconds"], budget + 1e-9)
            self.assertLessEqual(data["total_elapsed_seconds"], budget * 5 + 1e-9)

    def test_self_test_mode_is_labeled_and_guarded(self):
        before = (
            sorted(p.name for p in (ROOT / "benchmarks" / "raw" / "human").glob("*"))
            if (ROOT / "benchmarks" / "raw" / "human").exists()
            else []
        )
        proc = run_cli(["--self-test"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("SELF-TEST (not human)", proc.stdout)
        self.assertIn("self-test OK", proc.stdout)
        after = (
            sorted(p.name for p in (ROOT / "benchmarks" / "raw" / "human").glob("*"))
            if (ROOT / "benchmarks" / "raw" / "human").exists()
            else []
        )
        self.assertEqual(before, after)

        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "self-test.json"
            proc = run_cli(["--self-test", "--out", str(out_path)])
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(data["measurement"], "SELF-TEST (not human)")
            self.assertTrue(all(r["measurement"] == "SELF-TEST (not human)" for r in data["results"]))
            self.assertEqual(data["total_tasks"], 5)
            self.assertEqual(data["passed"], 2)
            self.assertEqual(
                [r["success"] for r in data["results"]], [True, True, False, False, False]
            )
            self.assertEqual(
                [r["timed_out"] for r in data["results"]], [False, False, False, False, True]
            )

        blocked = ROOT / "benchmarks" / "raw" / "human" / "_selftest-should-not-exist.json"
        proc = run_cli(["--self-test", "--out", str(blocked)])
        self.assertEqual(proc.returncode, 2)
        self.assertIn("refuses to write under benchmarks/raw/human", proc.stderr)
        self.assertFalse(blocked.exists())

    def test_participant_label_validation_rejects_email_or_name_with_spaces(self):
        with tempfile.TemporaryDirectory() as tmp:
            release, tasks_path, _ = self.make_suite(tmp)
            out_path = Path(tmp) / "bad.json"
            for bad_label in ("someone" + "@" + "example.invalid", "Real Name"):
                proc = run_cli(
                    [
                        "--release",
                        str(release),
                        "--tasks",
                        str(tasks_path),
                        "--participant",
                        bad_label,
                        "--out",
                        str(out_path),
                    ]
                )
                self.assertEqual(proc.returncode, 2)
                self.assertIn("invalid participant label", proc.stderr)
                self.assertFalse(out_path.exists())


class AggregateTests(unittest.TestCase):
    def make_session_doc(self, participant, variant, measurement, results):
        return {
            "schema_version": "1.0",
            "generated_utc": "2026-01-01T00:00:00Z",
            "participant": participant,
            "release": "artifact-a",
            "artifact_sha256": "0" * 64,
            "suite_name": "unit-test-suite",
            "tasks_file_sha256": "1" * 64,
            "hidden_variant": variant,
            "budget": {"per_task_seconds": 900},
            "total_tasks": len(results),
            "passed": sum(1 for r in results if r["success"]),
            "success_rate": sum(1 for r in results if r["success"]) / len(results),
            "total_elapsed_seconds": round(sum(r["elapsed_seconds"] for r in results), 3),
            "measurement": measurement,
            "results": results,
            "notes": [],
        }

    def make_result(self, task_id, success, elapsed, measurement):
        return {
            "id": task_id,
            "description": "unit test task",
            "task_sha256": "2" * 64,
            "ground_truth_present": True,
            "answer": "answer",
            "success": success,
            "recovered": success,
            "skipped": False,
            "elapsed_seconds": elapsed,
            "timed_out": False,
            "measurement": measurement,
        }

    def test_aggregate_per_variant_rates_and_elapsed_stats(self):
        human = "MEASURED (human participant session)"
        self_test = "SELF-TEST (not human)"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            f1 = tmp_path / "p01.json"
            f2 = tmp_path / "p02.json"
            f1.write_text(
                json.dumps(
                    self.make_session_doc(
                        "P01",
                        "baseline",
                        human,
                        [
                            self.make_result("T1", True, 10.0, human),
                            self.make_result("T2", False, 20.0, human),
                        ],
                    )
                ),
                encoding="utf-8",
            )
            f2.write_text(
                json.dumps(
                    self.make_session_doc(
                        "P02",
                        "protected",
                        human,
                        [self.make_result("T1", True, 30.0, human)],
                    )
                ),
                encoding="utf-8",
            )
            out_path = tmp_path / "combined.json"
            proc = run_cli(["--aggregate", str(f1), str(f2), "--out", str(out_path)])
            self.assertEqual(proc.returncode, 0, proc.stderr)
            combined = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(combined["measurement"], human)
            self.assertEqual(combined["total_files"], 2)
            self.assertEqual(combined["total_tasks"], 3)
            self.assertEqual(combined["passed"], 2)
            self.assertAlmostEqual(combined["success_rate"], 2 / 3)
            self.assertEqual(combined["mean_elapsed_seconds"], 20.0)
            self.assertEqual(combined["median_elapsed_seconds"], 20.0)
            base = combined["variants"]["baseline"]
            self.assertEqual(base["sessions"], 1)
            self.assertEqual(base["tasks"], 2)
            self.assertEqual(base["passed"], 1)
            self.assertAlmostEqual(base["success_rate"], 0.5)
            self.assertEqual(base["mean_elapsed_seconds"], 15.0)
            self.assertEqual(base["median_elapsed_seconds"], 15.0)
            prot = combined["variants"]["protected"]
            self.assertEqual(prot["sessions"], 1)
            self.assertEqual(prot["tasks"], 1)
            self.assertEqual(prot["passed"], 1)
            self.assertEqual(prot["success_rate"], 1.0)
            self.assertEqual(prot["mean_elapsed_seconds"], 30.0)
            self.assertEqual(prot["median_elapsed_seconds"], 30.0)

            # Self-test files are rejected and no combined output is written.
            self_file = tmp_path / "selftest.json"
            self_file.write_text(
                json.dumps(
                    self.make_session_doc(
                        "self-test-mock",
                        "self-test",
                        self_test,
                        [self.make_result("S1", True, 0.1, self_test)],
                    )
                ),
                encoding="utf-8",
            )
            bad_out = tmp_path / "bad-combined.json"
            proc = run_cli(
                ["--aggregate", str(f1), str(self_file), "--out", str(bad_out)]
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("rejected self-test file", proc.stderr)
            self.assertFalse(bad_out.exists())

            # A file labelled human at top level but self-test per result is rejected too.
            mixed = tmp_path / "mixed.json"
            mixed.write_text(
                json.dumps(
                    self.make_session_doc(
                        "P03",
                        "baseline",
                        human,
                        [self.make_result("T1", True, 1.0, self_test)],
                    )
                ),
                encoding="utf-8",
            )
            proc = run_cli(["--aggregate", str(mixed), "--out", str(bad_out)])
            self.assertEqual(proc.returncode, 2)
            self.assertIn("rejected self-test file", proc.stderr)
            self.assertFalse(bad_out.exists())

    def test_aggregate_rejects_real_self_test_cli_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            self_out = Path(tmp) / "selftest.json"
            proc = run_cli(["--self-test", "--out", str(self_out)])
            self.assertEqual(proc.returncode, 0, proc.stderr)
            combined = Path(tmp) / "combined.json"
            proc = run_cli(["--aggregate", str(self_out), "--out", str(combined)])
            self.assertEqual(proc.returncode, 2)
            self.assertIn("rejected self-test file", proc.stderr)
            self.assertFalse(combined.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
