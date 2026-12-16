#!/usr/bin/env python3
"""Tests for scripts/check-docs-links.py (stdlib unittest only, no network).

Run from the repository root:
    python scripts/test_check_docs_links.py
"""
import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check-docs-links.py"


def load_module():
    spec = importlib.util.spec_from_file_location("check_docs_links", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CDL = load_module()


class CheckDocsLinksTests(unittest.TestCase):
    def test_valid_links_anchors_and_ignored_external_or_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            docs = root / "docs"
            docs.mkdir()
            (docs / "target.md").write_text(
                "# Target Heading\n\n<a id=\"explicit\"></a>\n\n"
                "<A id=\"upper\"></A>\n\n<a id=\"first\" name=\"second\"></a>\n\n"
                "## Duplicate\n\n## Duplicate\n",
                encoding="utf-8",
            )
            (docs / "index.md").write_text(
                "\n".join(
                    [
                        "# Index",
                        "[target](target.md#target-heading)",
                        "[explicit](target.md#explicit)",
                        "[upper](target.md#upper)",
                        "[first](target.md#first)",
                        "[second](target.md#second)",
                        "[dup](target.md#duplicate-1)",
                        "[self](#index)",
                        "![image](target.md)",
                        "[external](https://example.invalid/x)",
                        "[mail](mailto:test@example.invalid)",
                        "`[code](missing-inline.md)`",
                        "```",
                        "[fenced](missing-fenced.md)",
                        "```",
                    ]
                ),
                encoding="utf-8",
            )
            result = CDL.check_files(
                [docs / "index.md", docs / "target.md"], root
            )
            self.assertEqual(result["files_checked"], 2)
            self.assertEqual(result["broken"], [])
            self.assertGreaterEqual(result["local_links"], 8)
            self.assertGreaterEqual(result["anchors_checked"], 7)

    def test_missing_escape_unc_and_nul_targets_are_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            docs = root / "docs"
            docs.mkdir()
            (root / "outside.md").write_text("# Outside\n", encoding="utf-8")
            (docs / "target.md").write_text("# Present\n", encoding="utf-8")
            (docs / "index.md").write_text(
                "\n".join(
                    [
                        "[missing](nope.md)",
                        "[anchor](target.md#missing-anchor)",
                        "[escape](../../outside.md)",
                        "[unc](\\\\server\\share\\file.md)",
                        "[nul](bad%00name.md)",
                        "[nul2](%00)",
                    ]
                ),
                encoding="utf-8",
            )
            result = CDL.check_files([docs / "index.md"], root)
            broken = result["broken"]
            self.assertEqual(len(broken), 6, broken)
            joined = "\n".join(broken)
            self.assertIn("missing target nope.md", joined)
            self.assertIn("missing anchor #missing-anchor", joined)
            self.assertIn("target escapes repository root", joined)
            self.assertIn("unsupported UNC/network target", joined)
            self.assertEqual(joined.count("target contains NUL byte"), 2)

    def test_slugify_markdown_links_and_inline_code_stripping(self):
        self.assertEqual(CDL.slugify("[Foo](bar.md) Baz"), "foo-baz")
        self.assertEqual(CDL.slugify("![Alt](img.png) Heading"), "alt-heading")
        self.assertEqual(CDL.slugify("`Code` Heading"), "code-heading")
        stripped = CDL.strip_inline_code("a `b [x](y.md)` c [real](real.md)")
        self.assertNotIn("[x](y.md)", stripped)
        self.assertIn("[real](real.md)", stripped)
        # Linear bounded pass on hostile input (no catastrophic backtracking).
        hostile = "[" * 50000 + "`" + "x" * 50000
        self.assertIsInstance(CDL.strip_inline_code(hostile), str)
        self.assertEqual(CDL.slugify("a" * 100000), "a" * CDL.MAX_SLUG_INPUT)

    def test_linear_scanners_on_hostile_lines_and_anchor_variants(self):
        self.assertEqual(CDL.extract_markdown_targets("[" * 200000), [])
        self.assertEqual(CDL.extract_markdown_targets("[a]" * 50000), [])
        self.assertEqual(CDL.extract_html_href_targets('href="a"' * 20000), ["a"] * 20000)
        self.assertEqual(CDL.extract_html_anchor_ids("<a " * 8000), [])
        self.assertEqual(CDL.extract_html_anchor_ids("<a" * 100000), [])
        self.assertEqual(
            CDL.extract_html_anchor_ids('<A ID="Upper" name="Legacy"></A>'),
            ["Upper", "Legacy"],
        )
        self.assertEqual(
            CDL.extract_html_anchor_ids('\u0130 <a id="x"></a>'),
            ["x"],
        )
        self.assertEqual(CDL.strip_markdown_links("[" * 100000), "[" * 100000)
        self.assertEqual(CDL.slugify("[" * 100000), "")

    def test_unicode_prefix_does_not_shift_html_anchor_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            docs = root / "docs"
            docs.mkdir()
            (docs / "target.md").write_text(
                'abc \u0130 <a id="x"></a>\n', encoding="utf-8"
            )
            (docs / "index.md").write_text(
                "[link](target.md#x)\n", encoding="utf-8"
            )
            result = CDL.check_files([docs / "index.md"], root)
            self.assertEqual(result["broken"], [])
            self.assertEqual(result["anchors_checked"], 1)

    def test_oserror_guards_report_broken_entries_instead_of_skipping(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            docs = root / "docs"
            docs.mkdir()
            a = docs / "a.md"
            b = docs / "b.md"
            a.write_text("# A\n", encoding="utf-8")
            b.write_text("# B\n", encoding="utf-8")
            real_stat = Path.stat

            def deny_a(self):
                if self.name == "a.md":
                    raise PermissionError("denied")
                return real_stat(self)

            with mock.patch.object(Path, "stat", deny_a):
                result = CDL.check_files([a, b], root)
            self.assertEqual(result["files_checked"], 1)
            self.assertEqual(len(result["broken"]), 1)
            self.assertIn("cannot stat file", result["broken"][0])

            missing = docs / "missing.md"
            result = CDL.check_files([a, missing], root)
            self.assertEqual(result["files_checked"], 1)
            self.assertEqual(len(result["broken"]), 1)
            self.assertIn("cannot stat file", result["broken"][0])

            def enoent_a(self):
                if self.name == "a.md":
                    raise FileNotFoundError("gone")
                return real_stat(self)

            with mock.patch.object(Path, "stat", enoent_a):
                result = CDL.check_files([a], root)
            self.assertEqual(result["files_checked"], 0)
            self.assertEqual(len(result["broken"]), 1)
            self.assertIn("cannot stat file", result["broken"][0])

            with mock.patch.object(Path, "read_text", side_effect=OSError("denied")):
                result = CDL.check_files([a], root)
            self.assertEqual(len(result["broken"]), 1)
            self.assertIn("cannot read file", result["broken"][0])

            index = docs / "index.md"
            index.write_text("[link](a.md#a)\n", encoding="utf-8")
            with mock.patch.object(Path, "stat", deny_a):
                result = CDL.check_files([index], root)
            self.assertEqual(len(result["broken"]), 1)
            self.assertIn("cannot stat target a.md#a", result["broken"][0])

            with mock.patch.object(Path, "open", side_effect=OSError("denied")):
                self.assertEqual(CDL.anchors_for(a, {}), set())
            result = CDL.check_files([index], root)
            self.assertEqual(result["broken"], [])

            directory_md = docs / "dir.md"
            directory_md.mkdir()
            result = CDL.check_files([directory_md], root)
            self.assertEqual(result["files_checked"], 0)
            self.assertEqual(len(result["broken"]), 1)
            self.assertIn("not a regular file", result["broken"][0])

    def test_missing_anchor_for_external_md_is_not_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            docs = root / "docs"
            docs.mkdir()
            (docs / "index.md").write_text(
                "[external anchor](../../outside.md#missing)\n", encoding="utf-8"
            )
            result = CDL.check_files([docs / "index.md"], root)
            self.assertEqual(len(result["broken"]), 1)
            self.assertIn("target escapes repository root", result["broken"][0])


if __name__ == "__main__":
    unittest.main()
