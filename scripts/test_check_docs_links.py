#!/usr/bin/env python3
"""Tests for scripts/check-docs-links.py (stdlib unittest only, no network).

Run from the repository root:
    python scripts/test_check_docs_links.py
"""
import importlib.util
import tempfile
import unittest
from pathlib import Path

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
                "# Target Heading\n\n<a id=\"explicit\"></a>\n\n## Duplicate\n\n## Duplicate\n",
                encoding="utf-8",
            )
            (docs / "index.md").write_text(
                "\n".join(
                    [
                        "# Index",
                        "[target](target.md#target-heading)",
                        "[explicit](target.md#explicit)",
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
            self.assertGreaterEqual(result["local_links"], 5)
            self.assertGreaterEqual(result["anchors_checked"], 4)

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
