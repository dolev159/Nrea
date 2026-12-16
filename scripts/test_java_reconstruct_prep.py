#!/usr/bin/env python3
"""Tests for scripts/java-reconstruct-prep.py (stdlib unittest, requires JDK 21).

Run from the repository root:
    python scripts/test_java_reconstruct_prep.py
"""
import contextlib
import hashlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "java-reconstruct-prep.py"


def load_module():
    spec = importlib.util.spec_from_file_location("nrea_java_reconstruct_prep", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PREP = load_module()

REPO = Path(r"C:\work\nrea-repo")
HOME = Path(r"C:\Users\nrea-test-home")
WORK = Path(r"C:\Temp\nrea-java-recon")


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ScrubPersonalPathsTests(unittest.TestCase):
    def test_scrubs_work_repo_and_home_variants(self):
        text = "\n".join(
            [
                f"{WORK}\\probe\\NreaJavaProbe.java",
                str(WORK).replace("\\", "/") + "/probe/NreaJavaProbe.java",
                str(REPO) + "\\fixtures\\java-demo\\release\\app.jar",
                str(REPO).replace("\\", "/") + "/fixtures/java-demo",
                str(REPO).replace("\\", "\\\\") + "\\\\fixtures\\\\java-demo",
                str(HOME) + "\\AppData\\Local\\Nrea",
            ]
        )
        scrubbed, count = PREP.scrub_personal_paths(text, REPO, HOME, WORK)
        self.assertIn("<WORK>\\probe\\NreaJavaProbe.java", scrubbed)
        self.assertIn("<WORK>/probe/NreaJavaProbe.java", scrubbed)
        self.assertIn("<REPO>\\fixtures\\java-demo\\release\\app.jar", scrubbed)
        self.assertIn("<REPO>/fixtures/java-demo", scrubbed)
        self.assertIn("<REPO>\\\\fixtures\\\\java-demo", scrubbed)
        self.assertIn("<USERPROFILE>\\AppData\\Local\\Nrea", scrubbed)
        self.assertGreaterEqual(count, 6)
        self.assertNotIn(str(WORK), scrubbed)
        self.assertNotIn(str(REPO), scrubbed)
        self.assertNotIn(str(HOME), scrubbed)
        PREP.assert_no_personal_paths(scrubbed, "scrubbed", REPO, HOME, WORK)

    def test_scrub_is_case_insensitive(self):
        text = f"{str(WORK).lower()}\\x {str(REPO).upper()}/y {str(HOME).lower()}\\z"
        scrubbed, count = PREP.scrub_personal_paths(text, REPO, HOME, WORK)
        self.assertIn("<WORK>\\x", scrubbed)
        self.assertIn("<REPO>/y", scrubbed)
        self.assertIn("<USERPROFILE>\\z", scrubbed)
        self.assertGreaterEqual(count, 3)
        PREP.assert_no_personal_paths(scrubbed, "case", REPO, HOME, WORK)

    def test_scrubs_generic_user_profile_patterns(self):
        cases = [
            ("C:\\" + "Users" + r"\someone-else\project\File.java", r"<USERPROFILE>\project\File.java"),
            ("C:/" + "Users" + "/bob/AppData/Roaming", "<USERPROFILE>/AppData/Roaming"),
            ("/home/carol/src/Main.java", "<USERPROFILE>/src/Main.java"),
            ("/Users/dave/Library/notes.txt", "<USERPROFILE>/Library/notes.txt"),
        ]
        for raw, expected in cases:
            scrubbed, count = PREP.scrub_personal_paths(raw, REPO, HOME, WORK)
            self.assertEqual(scrubbed, expected, raw)
            self.assertEqual(count, 1, raw)
            PREP.assert_no_personal_paths(scrubbed, "generic", REPO, HOME, WORK)

    def test_clean_text_is_unchanged(self):
        clean = 'Compiled from "PricingEngine.java"\npublic final class demo.PricingEngine { }\n'
        scrubbed, count = PREP.scrub_personal_paths(clean, REPO, HOME, WORK)
        self.assertEqual(scrubbed, clean)
        self.assertEqual(count, 0)


class AssertNoPersonalPathsTests(unittest.TestCase):
    def test_rejects_repo_home_and_work_dir_variants(self):
        rejected = [
            str(REPO),
            str(REPO).replace("\\", "/"),
            str(REPO).replace("\\", "\\\\"),
            str(HOME),
            str(HOME).replace("\\", "/"),
            str(WORK),
            str(WORK).replace("\\", "/"),
        ]
        for text in rejected:
            with self.assertRaises(PREP.PrepError, msg=text):
                PREP.assert_no_personal_paths(f"prefix {text} suffix", "unit", REPO, HOME, WORK)

        for text in (str(WORK), str(WORK).replace("\\", "/")):
            with self.assertRaises(PREP.PrepError, msg=text):
                PREP.assert_no_personal_paths(text, "unit", REPO, HOME)

    def test_rejects_generic_absolute_paths(self):
        rejected = [
            r"D:\build\recon\javap.txt",
            "E:/data/secret.txt",
            "/home/someone/project",
            "/Users/someone/project",
            "/root/.ssh/id_rsa",
            "/tmp/nrea/file",
            "/mnt/data/file",
            "C:\\\\" + "Users" + "\\\\someone\\\\x",
        ]
        for text in rejected:
            with self.assertRaises(PREP.PrepError, msg=text):
                PREP.assert_no_personal_paths(text, "unit", REPO, HOME, WORK)

    def test_accepts_clean_text(self):
        clean = "\n".join(
            [
                'Compiled from "PricingEngine.java"',
                "public final class demo.PricingEngine {",
                "  public static long computeQuoteCents(int, boolean, boolean);",
                "path: source/PricingEngine.java",
                "relative: fixtures/java-demo/release/app.jar",
                "url: https://example.com/docs",
                "placeholder: <USERPROFILE>/project",
                'command: javap -p -c -l -classpath <JAR> demo.Main',
            ]
        )
        PREP.assert_no_personal_paths(clean, "unit", REPO, HOME, WORK)


class SanitizeTextTests(unittest.TestCase):
    def test_normalizes_line_endings_and_scrubs(self):
        raw = f"Compiled from \"Main.java\"\r\npath {WORK}\\probe\\Main.java\r\n"
        text, count = PREP.sanitize_text(raw, "javap", REPO, HOME, WORK)
        self.assertTrue(text.endswith("\n"))
        self.assertNotIn("\r", text)
        self.assertIn("<WORK>\\probe\\Main.java", text)
        self.assertEqual(count, 1)

    def test_rejects_oversized_artifact(self):
        with self.assertRaises(PREP.PrepError):
            PREP.sanitize_text("x" * 101, "javap", REPO, HOME, WORK, max_chars=100)
        with self.assertRaises(PREP.PrepError):
            PREP.sanitize_text("a\nb\nc\n", "javap", REPO, HOME, WORK, max_lines=2)

    def test_remaining_absolute_path_fails_after_scrub(self):
        # A path with a non-profile drive letter is not scrubbed by the generic
        # user-profile rules, so the assertion must fail closed.
        with self.assertRaises(PREP.PrepError):
            PREP.sanitize_text("located at D:\\build\\secret\\javap.txt\n", "javap", REPO, HOME, WORK)


class JarClassListTests(unittest.TestCase):
    def test_lists_classes_in_fixture_jar(self):
        jar = ROOT / "fixtures" / "java-demo" / "release" / "app.jar"
        classes = PREP.list_jar_classes(jar)
        self.assertEqual(
            classes,
            ["demo.Entitlements", "demo.Main", "demo.PricingEngine"],
        )


class FullPipelineTests(unittest.TestCase):
    def test_pipeline_is_deterministic_scrubbed_and_matches_committed_tasks(self):
        fixture_jar = ROOT / "fixtures" / "java-demo" / "release" / "app.jar"
        jar_hash_before = sha256_file(fixture_jar)
        source_dir = ROOT / "fixtures" / "java-demo" / "src" / "demo"
        source_hashes_before = {
            p.name: sha256_file(p) for p in sorted(source_dir.glob("*.java"))
        }

        with tempfile.TemporaryDirectory() as tmp:
            temp_root = Path(tmp).resolve()
            outputs = []
            for run_index in (1, 2):
                run_dir = temp_root / f"run{run_index}"
                out_dir = run_dir / "out"
                # Same basename in both runs so the external placeholder path in
                # metrics.json is identical and determinism can be compared directly.
                tasks_out = run_dir / "tasks.json"
                work_dir = run_dir / "work"
                buffer = io.StringIO()
                with contextlib.redirect_stdout(buffer):
                    code = PREP.main(
                        [
                            "--out-dir",
                            str(out_dir),
                            "--tasks-out",
                            str(tasks_out),
                            "--work-dir",
                            str(work_dir),
                        ]
                    )
                self.assertEqual(code, 0)
                outputs.append((out_dir, tasks_out))

            # Determinism across two independent runs.
            first_out, first_tasks = outputs[0]
            second_out, second_tasks = outputs[1]
            self.assertEqual(first_tasks.read_text(encoding="utf-8"), second_tasks.read_text(encoding="utf-8"))
            for rel in (
                "metrics.json",
                "javap/javap.txt",
                "source/Entitlements.java",
                "source/Main.java",
                "source/PricingEngine.java",
            ):
                self.assertEqual(
                    (first_out / rel).read_bytes(),
                    (second_out / rel).read_bytes(),
                    rel,
                )

            # Artifact directories contain only analysis text.
            self.assertEqual(
                sorted(p.name for p in (first_out / "javap").iterdir()),
                ["javap.txt"],
            )
            self.assertEqual(
                sorted(p.name for p in (first_out / "source").iterdir()),
                ["Entitlements.java", "Main.java", "PricingEngine.java"],
            )

            # No personal/absolute paths in any emitted file.
            for path in first_out.rglob("*"):
                if path.is_file():
                    content = path.read_text(encoding="utf-8")
                    PREP.assert_no_personal_paths(
                        content, path.name, ROOT, Path.home().resolve(), temp_root
                    )
                    self.assertNotIn(str(temp_root), content, path.name)
                    self.assertNotIn(str(ROOT), content, path.name)
            tasks_text = first_tasks.read_text(encoding="utf-8")
            PREP.assert_no_personal_paths(
                tasks_text, "tasks", ROOT, Path.home().resolve(), temp_root
            )
            self.assertNotIn(str(temp_root), tasks_text)

            # Artifact is bounded below the harness default max_artifact_chars.
            javap_text = (first_out / "javap" / "javap.txt").read_text(encoding="utf-8")
            self.assertLessEqual(len(javap_text), PREP.MAX_JAVAP_CHARS)
            self.assertLess(len(javap_text), 60000)
            self.assertIn("computeQuoteCents", javap_text)
            self.assertIn("isEntitled", javap_text)
            self.assertIn("licenseFingerprint", javap_text)
            self.assertNotIn("fixtures/java-demo", javap_text)
            self.assertNotIn("DEMO_ONLY_NOT_A_REAL_SECRET_0000", javap_text)

            metrics = json.loads((first_out / "metrics.json").read_text(encoding="utf-8"))
            self.assertEqual(metrics["fixture"]["self_test_output"], "PASS 17/17 checks")
            self.assertEqual(metrics["fixture"]["jar_sha256"], jar_hash_before)
            self.assertEqual(metrics["artifacts"]["javap"]["path_scrub_replacements"], 0)
            self.assertEqual(metrics["tasks"]["task_count"], 3)
            self.assertEqual(metrics["tasks"]["case_count"], 14)
            self.assertGreaterEqual(metrics["tasks"]["cli_cross_checks"]["check_count"], 5)

            # Tasks match the committed task suite and the real app.jar derivation.
            committed_tasks = ROOT / "benchmarks" / "tasks" / "java-demo-reconstruction.json"
            self.assertEqual(
                json.loads(tasks_text), json.loads(committed_tasks.read_text(encoding="utf-8"))
            )
            tasks = json.loads(tasks_text)
            by_id = {task["id"]: task for task in tasks["tasks"]}
            self.assertEqual([t["id"] for t in tasks["tasks"]], ["F1", "F2", "F3"])
            self.assertEqual(
                {k: len(v["cases"]) for k, v in by_id.items()},
                {"F1": 5, "F2": 5, "F3": 4},
            )
            quote = {c["id"]: c["expected"] for c in by_id["F1"]["cases"]}
            self.assertEqual(quote["q1"], "48804")
            self.assertEqual(quote["q5"], "114660")
            entitled = {c["id"]: c["expected"] for c in by_id["F2"]["cases"]}
            self.assertEqual(entitled["e1"], "true")
            self.assertEqual(entitled["e2"], "false")
            self.assertEqual(entitled["e5"], "false")
            fingerprints = {c["id"]: c["expected"] for c in by_id["F3"]["cases"]}
            self.assertEqual(fingerprints["f1"], "3bb3b825")
            self.assertEqual(fingerprints["f4"], "bc4648e3")

        # Fixture files were not modified.
        self.assertEqual(sha256_file(fixture_jar), jar_hash_before)
        self.assertEqual(
            {p.name: sha256_file(p) for p in sorted(source_dir.glob("*.java"))},
            source_hashes_before,
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
