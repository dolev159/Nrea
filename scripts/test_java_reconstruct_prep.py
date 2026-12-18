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
import re
import shutil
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


def normalized_bytes(path: Path) -> bytes:
    """Return committed-file bytes with CRLF normalized to LF.

    Committed blobs use LF; Windows checkouts may materialize CRLF. Metrics and
    docs record hashes/sizes of the committed LF bytes.
    """
    return path.read_bytes().replace(b"\r\n", b"\n")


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


def require_jdk():
    missing = [tool for tool in ("java", "javac", "javap") if not shutil.which(tool)]
    if missing:
        raise AssertionError("Full JDK required on PATH; missing: " + ", ".join(missing))


class FullPipelineTests(unittest.TestCase):
    def test_pipeline_is_deterministic_scrubbed_and_matches_committed_tasks(self):
        require_jdk()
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


class ArtifactHygieneTests(unittest.TestCase):
    """Regression checks for committed Java reconstruction evidence hygiene."""

    ARTIFACT_DIR = ROOT / "benchmarks" / "raw" / "java-reconstruction"
    TASKS_PATH = ROOT / "benchmarks" / "tasks" / "java-demo-reconstruction.json"
    DOCS_PATH = ROOT / "docs" / "java-reconstruction.md"
    EXPECTED_SOURCE_FILES = ["Entitlements.java", "Main.java", "PricingEngine.java"]
    EXPECTED_ROOT_ENTRIES = {
        "javap",
        "llm-javap-run2.json",
        "llm-javap-run3.json",
        "llm-javap.json",
        "llm-source-run2.json",
        "llm-source-run3.json",
        "llm-source.json",
        "metrics.json",
        "source",
        "summary.json",
        "summary.md",
    }

    def test_artifact_directories_contain_only_expected_files(self):
        root_entries = {p.name: p for p in self.ARTIFACT_DIR.iterdir()}
        self.assertEqual(set(root_entries), self.EXPECTED_ROOT_ENTRIES)
        self.assertTrue(root_entries["source"].is_dir())
        self.assertTrue(root_entries["javap"].is_dir())
        for name, path in root_entries.items():
            if name not in {"source", "javap"}:
                self.assertTrue(path.is_file(), name)

        source_dir = self.ARTIFACT_DIR / "source"
        self.assertEqual(
            sorted(p.name for p in source_dir.iterdir()),
            self.EXPECTED_SOURCE_FILES,
        )
        for path in source_dir.iterdir():
            self.assertTrue(path.is_file(), path.name)

        javap_dir = self.ARTIFACT_DIR / "javap"
        self.assertEqual(sorted(p.name for p in javap_dir.iterdir()), ["javap.txt"])
        self.assertTrue((javap_dir / "javap.txt").is_file())

    def test_no_provenance_or_metrics_files_inside_analysis_dirs(self):
        for dirname in ("source", "javap"):
            directory = self.ARTIFACT_DIR / dirname
            for path in directory.rglob("*"):
                self.assertTrue(path.is_file(), f"unexpected directory entry: {path}")
                relative = path.relative_to(directory).as_posix()
                self.assertNotIn("/", relative, relative)
                lower = path.name.lower()
                for token in ("metrics", "provenance", "summary", "tasks"):
                    self.assertNotIn(token, lower, path.name)
                self.assertFalse(lower.startswith("llm-"), path.name)
                self.assertNotIn(
                    path.suffix.lower(),
                    {".json", ".md", ".log", ".env", ".sha256"},
                    path.name,
                )
        self.assertEqual(
            sorted(p.name for p in (self.ARTIFACT_DIR / "source").iterdir()),
            self.EXPECTED_SOURCE_FILES,
        )
        self.assertEqual(
            sorted(p.name for p in (self.ARTIFACT_DIR / "javap").iterdir()),
            ["javap.txt"],
        )

    def test_artifact_sizes_hashes_and_docs_match_metrics(self):
        metrics = json.loads(
            normalized_bytes(self.ARTIFACT_DIR / "metrics.json").decode("utf-8")
        )
        docs_text = normalized_bytes(self.DOCS_PATH).decode("utf-8")

        source_items = metrics["artifacts"]["source"]["files"]
        self.assertEqual(
            [item["path"] for item in source_items],
            [f"source/{name}" for name in self.EXPECTED_SOURCE_FILES],
        )
        self.assertEqual(metrics["artifacts"]["source"]["total_scrub_replacements"], 0)
        for item in source_items:
            path = self.ARTIFACT_DIR / item["path"]
            data = normalized_bytes(path)
            text = data.decode("utf-8")
            self.assertNotIn(b"\r", data, item["path"])
            self.assertEqual(len(data), item["bytes"], item["path"])
            self.assertEqual(hashlib.sha256(data).hexdigest(), item["sha256"], item["path"])
            self.assertEqual(len(text.splitlines()), item["lines"], item["path"])
            self.assertEqual(item["scrub_replacements"], 0, item["path"])

            fixture_source = ROOT / metrics["fixture"]["source_dir"] / path.name
            self.assertEqual(
                data,
                normalized_bytes(fixture_source),
                f"{item['path']} differs from fixture source",
            )

        javap_metrics = metrics["artifacts"]["javap"]
        self.assertEqual(javap_metrics["path"], "javap/javap.txt")
        javap_path = self.ARTIFACT_DIR / javap_metrics["path"]
        javap_data = normalized_bytes(javap_path)
        javap_text = javap_data.decode("utf-8")
        self.assertNotIn(b"\r", javap_data)
        self.assertEqual(len(javap_data), javap_metrics["bytes"])
        self.assertEqual(hashlib.sha256(javap_data).hexdigest(), javap_metrics["sha256"])
        self.assertEqual(len(javap_text), javap_metrics["characters"])
        self.assertEqual(len(javap_text.splitlines()), javap_metrics["lines"])
        self.assertEqual(javap_metrics["path_scrub_replacements"], 0)
        self.assertLessEqual(len(javap_text), javap_metrics["bounds"]["max_chars"])
        self.assertLessEqual(len(javap_text.splitlines()), javap_metrics["bounds"]["max_lines"])

        jar_path = ROOT / metrics["fixture"]["jar"]
        jar_bytes = jar_path.read_bytes()
        self.assertEqual(len(jar_bytes), metrics["fixture"]["jar_size_bytes"])
        self.assertEqual(hashlib.sha256(jar_bytes).hexdigest(), metrics["fixture"]["jar_sha256"])
        self.assertIn(metrics["fixture"]["jar_sha256"], docs_text)
        self.assertIn(f"{metrics['fixture']['jar_size_bytes']:,} bytes", docs_text)

        tasks_data = normalized_bytes(self.TASKS_PATH)
        tasks_sha = hashlib.sha256(tasks_data).hexdigest()
        self.assertEqual(tasks_sha, metrics["tasks"]["sha256"])
        task_doc_match = re.search(r"Task suite SHA-256:\s*`([0-9a-f]{64})`", docs_text)
        self.assertIsNotNone(task_doc_match, "docs task suite SHA-256 line missing")
        self.assertEqual(task_doc_match.group(1), tasks_sha)

        row_pattern = re.compile(
            r"^\|\s*(source|javap)\s*\|\s*`([^`]+)`[^|]*\|\s*([\d,]+) bytes\s*\|\s*"
            r"([\d,]+)\s*\|\s*`([0-9a-f]{64})`\s*\|$",
            re.MULTILINE,
        )
        doc_rows = {
            (match.group(1), match.group(2)): (
                int(match.group(3).replace(",", "")),
                int(match.group(4).replace(",", "")),
                match.group(5),
            )
            for match in row_pattern.finditer(docs_text)
        }
        expected_rows = {
            ("source", item["path"]): (item["bytes"], item["lines"], item["sha256"])
            for item in source_items
        }
        expected_rows[("javap", javap_metrics["path"])] = (
            javap_metrics["bytes"],
            javap_metrics["lines"],
            javap_metrics["sha256"],
        )
        self.assertEqual(doc_rows, expected_rows)

    def test_no_personal_paths_or_secrets_in_committed_artifacts(self):
        home = Path.home().resolve()
        extra_path_patterns = [
            r"(?i)[A-Z]:\\{1,2}Users\\{1,2}",
            r"(?i)[A-Z]:/{1,2}Users/{1,2}",
            r"(?i)(?<![A-Za-z0-9_])/(?:home|Users|root|tmp|mnt|var/folders)/",
            r"(?i)\\AppData\\",
        ]
        secret_patterns = [
            r"fw_[A-Za-z0-9]{16,}",
            r"sk-[A-Za-z0-9_-]{20,}",
            r"ghp_[A-Za-z0-9]{20,}",
            r"AKIA[0-9A-Z]{16}",
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
            r"(?i)(?:api[_-]?key|access[_-]?token|client[_-]?secret)\s*[:=]\s*"
            r"[\"'][A-Za-z0-9_\-]{12,}[\"']",
            r"(?i)FIREWORKS_API_KEY\s*=",
        ]

        files = sorted(p for p in self.ARTIFACT_DIR.rglob("*") if p.is_file())
        files.append(self.TASKS_PATH)
        for path in files:
            text = normalized_bytes(path).decode("utf-8")
            label = path.relative_to(ROOT).as_posix()
            PREP.assert_no_personal_paths(text, label, ROOT, home)
            self.assertNotIn(str(ROOT), text, label)
            self.assertNotIn(str(home), text, label)
            for pattern in extra_path_patterns:
                self.assertIsNone(re.search(pattern, text), f"{label}: {pattern}")
            for pattern in secret_patterns:
                self.assertIsNone(re.search(pattern, text), f"{label}: {pattern}")

        for relative in (
            "javap/javap.txt",
            "source/Entitlements.java",
            "source/Main.java",
            "source/PricingEngine.java",
        ):
            text = normalized_bytes(self.ARTIFACT_DIR / relative).decode("utf-8")
            for placeholder in ("<USERPROFILE>", "<WORK>", "<REPO>"):
                self.assertNotIn(placeholder, text, relative)

    def test_self_test_literal_overlap_is_present_and_disclosed(self):
        main_java = normalized_bytes(
            self.ARTIFACT_DIR / "source" / "Main.java"
        ).decode("utf-8")
        javap_text = normalized_bytes(
            self.ARTIFACT_DIR / "javap" / "javap.txt"
        ).decode("utf-8")
        docs_text = normalized_bytes(self.DOCS_PATH).decode("utf-8")

        self.assertIn("private static void selfTest()", main_java)
        self.assertIn(
            "check(PricingEngine.computeQuoteCents(12, true, true) == 48804L",
            main_java,
        )
        self.assertIn("48804", main_java)
        self.assertRegex(javap_text, r"(?i)\b48804l\b")
        self.assertIn("48804", javap_text)

        self.assertIn("fixture self-test literals", docs_text)
        self.assertRegex(docs_text, r"`48804`\s+in\s+`Main\.java`/`javap\.txt`")
        self.assertIn("self-test bytecode remains visible in `javap.txt`", docs_text)

    def test_prep_rerun_reproduces_committed_artifacts_without_modifying_them(self):
        committed_files = [
            self.ARTIFACT_DIR / "source" / "Entitlements.java",
            self.ARTIFACT_DIR / "source" / "Main.java",
            self.ARTIFACT_DIR / "source" / "PricingEngine.java",
            self.ARTIFACT_DIR / "javap" / "javap.txt",
            self.ARTIFACT_DIR / "metrics.json",
            self.TASKS_PATH,
        ]
        before = {path: normalized_bytes(path) for path in committed_files}
        committed_metrics = json.loads(before[self.ARTIFACT_DIR / "metrics.json"].decode("utf-8"))

        require_jdk()

        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp).resolve() / "run"
            out_dir = run_dir / "out"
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
            self.assertEqual(code, 0, buffer.getvalue())

            for relative in (
                "source/Entitlements.java",
                "source/Main.java",
                "source/PricingEngine.java",
            ):
                self.assertEqual(
                    normalized_bytes(out_dir / relative),
                    before[self.ARTIFACT_DIR / relative],
                    relative,
                )
            self.assertEqual(
                normalized_bytes(tasks_out),
                before[self.TASKS_PATH],
                "tasks.json",
            )

            generated_metrics = json.loads(
                normalized_bytes(out_dir / "metrics.json").decode("utf-8")
            )
            if generated_metrics["tools"] == committed_metrics["tools"]:
                self.assertEqual(
                    normalized_bytes(out_dir / "javap" / "javap.txt"),
                    before[self.ARTIFACT_DIR / "javap" / "javap.txt"],
                    "javap/javap.txt",
                )
                expected_metrics = json.loads(json.dumps(committed_metrics))
                expected_metrics["tasks"]["path"] = generated_metrics["tasks"]["path"]
                self.assertEqual(generated_metrics, expected_metrics)

        after = {path: normalized_bytes(path) for path in committed_files}
        self.assertEqual(after, before, "committed artifacts changed during test")


if __name__ == "__main__":
    unittest.main(verbosity=2)
