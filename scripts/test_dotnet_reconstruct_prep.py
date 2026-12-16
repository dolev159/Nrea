#!/usr/bin/env python3
"""Tests for scripts/dotnet-reconstruct-prep.py (stdlib unittest only, no ilspycmd).

Run from the repository root:
    python scripts/test_dotnet_reconstruct_prep.py
"""
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "dotnet-reconstruct-prep.py"


def load_module():
    spec = importlib.util.spec_from_file_location("nrea_dotnet_reconstruct_prep", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PREP = load_module()

REPO = Path(r"C:\work\nrea-repo")
HOME = Path(r"C:\Users\nrea-test-home")
WORK = Path(r"C:\Temp\nrea-recon-build")

DECOMPILER = {
    "tool": "ilspycmd",
    "version": "test-version",
    "library": "ICSharpCode.Decompiler",
    "library_version": "test-version",
    "license": "MIT",
    "package": "ilspycmd (test double)",
}


class ScrubPersonalPathsTests(unittest.TestCase):
    def test_scrubs_work_repo_and_home_variants(self):
        text = "\n".join(
            [
                f"{WORK}\\protected\\Nrea.Demo.dll",
                str(WORK).replace("\\", "/") + "/protected/Nrea.Demo.dll",
                str(REPO) + "\\fixtures\\dotnet-demo",
                str(REPO).replace("\\", "/") + "/fixtures/dotnet-demo",
                str(REPO).replace("\\", "\\\\") + "\\\\fixtures\\\\dotnet-demo",
                str(HOME) + "\\AppData\\Local\\Nrea",
            ]
        )
        scrubbed, count = PREP.scrub_personal_paths(text, REPO, HOME, WORK)
        self.assertIn("<WORK>\\protected\\Nrea.Demo.dll", scrubbed)
        self.assertIn("<WORK>/protected/Nrea.Demo.dll", scrubbed)
        self.assertIn("<REPO>\\fixtures\\dotnet-demo", scrubbed)
        self.assertIn("<REPO>/fixtures/dotnet-demo", scrubbed)
        self.assertIn("<REPO>\\\\fixtures\\\\dotnet-demo", scrubbed)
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
            ("C:\\" + "Users" + r"\someone-else\project\file.cs", r"<USERPROFILE>\project\file.cs"),
            ("C:/" + "Users" + "/bob/AppData/Roaming", "<USERPROFILE>/AppData/Roaming"),
            ("/home/carol/src/Program.cs", "<USERPROFILE>/src/Program.cs"),
            ("/Users/dave/Library/notes.txt", "<USERPROFILE>/Library/notes.txt"),
        ]
        for raw, expected in cases:
            scrubbed, count = PREP.scrub_personal_paths(raw, REPO, HOME, WORK)
            self.assertEqual(scrubbed, expected, raw)
            self.assertEqual(count, 1, raw)
            PREP.assert_no_personal_paths(scrubbed, "generic", REPO, HOME, WORK)

    def test_clean_text_is_unchanged(self):
        clean = "public class Program { static void Main() { } }\n"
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

        # Without an explicit work_dir, the generic drive-path rule still rejects it.
        for text in (str(WORK), str(WORK).replace("\\", "/")):
            with self.assertRaises(PREP.PrepError, msg=text):
                PREP.assert_no_personal_paths(text, "unit", REPO, HOME)

    def test_rejects_generic_absolute_paths(self):
        rejected = [
            r"D:\build\recon\Decompiled.cs",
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
                "namespace Nrea.Demo;",
                "public static class PricingEngine { }",
                "path: src/Program.cs",
                "relative: fixtures/dotnet-demo/artifacts/release",
                "url: https://example.com/docs",
                "placeholder: <USERPROFILE>/project",
                'command: ilspycmd "<WORK>/protected/Nrea.Demo.dll" > Decompiled.cs',
            ]
        )
        PREP.assert_no_personal_paths(clean, "unit", REPO, HOME, WORK)


class BuildVariantStderrScrubTests(unittest.TestCase):
    def test_decompile_info_stderr_and_output_are_scrubbed(self):
        # Use the Python interpreter as a fake ilspycmd and a script named
        # Nrea.Demo.dll as the fake assembly, so no real ilspycmd is required.
        with tempfile.TemporaryDirectory() as tmp:
            temp_root = Path(tmp).resolve()
            work_dir = temp_root / "work"
            assembly_dir = work_dir / "protected"
            out_dir = temp_root / "out"
            assembly_dir.mkdir(parents=True)
            out_dir.mkdir(parents=True)

            stdout_text = (
                f"// decompiled source: {work_dir}\\protected\\Nrea.Demo.dll\n"
                "public class Program { }\n"
            )
            stderr_text = f"warning: could not resolve {work_dir}\\protected\\Nrea.Demo.dll\n"
            fake_assembly_source = (
                "import sys\n"
                f"sys.stdout.write({json.dumps(stdout_text)})\n"
                f"sys.stderr.write({json.dumps(stderr_text)})\n"
            )
            assembly = assembly_dir / PREP.TARGET_ASSEMBLY
            assembly.write_text(fake_assembly_source, encoding="utf-8")

            repo_root = temp_root / "fake-repo"
            home = temp_root / "fake-home"
            repo_root.mkdir()
            home.mkdir()

            raw_text, raw_info = PREP.decompile_assembly(Path(sys.executable), assembly)
            self.assertIn(str(work_dir), raw_text)
            self.assertIn(str(work_dir), raw_info["stderr"])

            metrics, info = PREP.build_variant(
                variant="protected",
                assembly_dir=assembly_dir,
                out_dir=out_dir,
                work_dir=work_dir,
                repo_root=repo_root,
                home=home,
                ilspy=Path(sys.executable),
                ilspy_display="ilspycmd",
                decompiler=DECOMPILER,
                source_variant="unit-test",
                description="Unit-test variant.",
                commands={"decompile_protected": "ilspycmd <WORK>/protected/Nrea.Demo.dll > Decompiled.cs"},
                mapping_path=None,
            )
            self.assertGreater(metrics["decompiled"]["path_scrub_replacements"], 0)
            stderr = metrics["decompilation"]["stderr"]
            self.assertIn("<WORK>", stderr)
            self.assertNotIn(str(work_dir), stderr)

            written_files = [
                out_dir / "protected" / "Decompiled.cs",
                out_dir / "protected" / "metadata.json",
                out_dir / "protected" / "README.md",
            ]
            for path in written_files:
                content = path.read_text(encoding="utf-8")
                self.assertNotIn(str(work_dir), content, path.name)
                self.assertNotIn(str(work_dir).replace("\\", "/"), content, path.name)
                self.assertNotIn(str(work_dir).replace("\\", "\\\\"), content, path.name)
                PREP.assert_no_personal_paths(content, path.name, repo_root, home, work_dir)

            metadata = json.loads(written_files[1].read_text(encoding="utf-8"))
            self.assertIn("<WORK>", metadata["decompilation"]["stderr"])
            self.assertEqual(metadata["decompilation"]["stderr"], stderr)
            decompiled = written_files[0].read_text(encoding="utf-8")
            self.assertIn("// decompiled source: <WORK>\\protected\\Nrea.Demo.dll", decompiled)
            self.assertIn("public class Program { }", decompiled)
            self.assertEqual(set(info["files"]), {"Decompiled.cs", "README.md", "metadata.json"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
